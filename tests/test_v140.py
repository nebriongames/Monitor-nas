# -*- coding: utf-8 -*-
import json
import os
import threading
from http.server import ThreadingHTTPServer

import nas_colors
import runtime_cfg
from i18n import locale_key_sets


def _boot(data_dir, monkeypatch, port_env=None, password="senha-teste-123", user="admin"):
    monkeypatch.setenv("DATA_DIR", data_dir)
    monkeypatch.setenv("ADMIN_USER", user)
    monkeypatch.setenv("ADMIN_PASSWORD", password)
    monkeypatch.delenv("ADMIN_PASS", raising=False)
    if port_env:
        monkeypatch.setenv("PORT", str(port_env))
    import importlib
    import paths
    import server
    paths.bootstrap(data_dir)
    importlib.reload(server)
    paths.apply_to_server(server)
    server.load_config()
    server._ensure_auth_file()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return server, srv


def _login(port, password="senha-teste-123", username="admin"):
    import urllib.request
    req = urllib.request.Request(
        "http://127.0.0.1:%d/api/auth/login" % port,
        data=json.dumps({"username": username, "password": password}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        cookie = r.headers.get("Set-Cookie")
        body = json.loads(r.read().decode())
    return cookie, body["csrf_token"]


def _req(port, path, cookie=None, csrf=None, payload=None, method=None, headers=None):
    import urllib.request
    import urllib.error
    data = None if payload is None else json.dumps(payload).encode()
    hdrs = dict(headers or {})
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
    if cookie:
        hdrs["Cookie"] = cookie.split(";", 1)[0]
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (port, path),
        data=data,
        headers=hdrs,
        method=method or ("POST" if payload is not None else "GET"),
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            raw = r.read()
            ctype = r.headers.get("Content-Type") or ""
            if "json" in ctype:
                return r.status, json.loads(raw.decode())
            return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw.decode())
        except Exception:
            return e.code, raw


def test_local_server_rename_persists(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port)
        st, body = _req(port, "/api/alias", cookie, csrf, {
            "kind": "host", "ip": server.LOCAL_IP, "label": "NAS-Principal",
        })
        assert st == 200 and body.get("ok") is True
        cfg = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
        local = [s for s in cfg.get("servers") or [] if s.get("local") or s.get("ip") == server.LOCAL_IP]
        assert local and local[0]["name"] == "NAS-Principal"
        assert cfg.get("host_aliases", {}).get(server.LOCAL_IP) == "NAS-Principal"
        loaded = server.load_config()
        local2 = [s for s in loaded.get("servers") or [] if s.get("ip") == server.LOCAL_IP]
        assert local2 and local2[0]["name"] == "NAS-Principal"
        st, state = _req(port, "/api/state", cookie)
        host = [h for h in state.get("hosts") or [] if h.get("ip") == server.LOCAL_IP][0]
        assert host.get("alias") == "NAS-Principal"
        st, body = _req(port, "/api/config", cookie, csrf, {
            "servers": [
                {"name": "NAS-Settings", "ip": server.LOCAL_IP, "ports": "9184", "local": True},
            ]
        })
        assert st == 200
        cfg = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
        local = [s for s in cfg.get("servers") or [] if s.get("ip") == server.LOCAL_IP][0]
        assert local["name"] == "NAS-Settings"
        loaded = server.load_config()
        assert loaded["servers"][0]["name"] == "NAS-Settings"
        assert loaded["servers"][0]["name"] != "Server"
    finally:
        srv.shutdown()


def test_admin_pass_startup_sync_and_settings_change(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch, password="senha-teste-123")
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port, password="senha-teste-123")
        st, body = _req(port, "/api/account", cookie, csrf, {
            "username": "admin",
            "current_password": "senha-teste-123",
            "new_password": "senha-nova-456",
        })
        assert st == 200 and body.get("ok") is True
        cookie2, _csrf2 = _login(port, password="senha-nova-456")
        assert cookie2
        srv.shutdown()

        monkeypatch.setenv("ADMIN_PASS", "senha-env-789")
        monkeypatch.setenv("ADMIN_PASSWORD", "senha-antiga-ignorada")
        server._sync_admin_from_env()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        cookie3, csrf3 = _login(port, password="senha-env-789")
        assert cookie3
        st, body = _req(port, "/api/account", cookie3, csrf3, {
            "username": "operador",
            "current_password": "senha-env-789",
            "new_password": "senha-settings-000",
        })
        assert st == 200 and body.get("ok") is True
        cookie4, _ = _login(port, username="operador", password="senha-settings-000")
        assert cookie4
    finally:
        srv.shutdown()


def test_admin_password_legacy_env_still_syncs(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch, password="senha-teste-123")
    srv.shutdown()
    monkeypatch.delenv("ADMIN_PASS", raising=False)
    monkeypatch.setenv("ADMIN_PASSWORD", "senha-legado-321")
    server._ensure_auth_file()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        cookie, _ = _login(port, password="senha-legado-321")
        assert cookie
    finally:
        srv.shutdown()


def test_telegram_saved_in_data_dir_and_excluded_from_export(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port)
        st, body = _req(port, "/api/config", cookie, csrf, {
            "telegram": {
                "bot_token": "123456:ABC-DEF_token",
                "chat_id": "-100111,-100222",
                "enabled": True,
            }
        })
        assert st == 200
        tg_path = os.path.join(data_dir, "telegram.json")
        assert os.path.isfile(tg_path)
        saved = json.loads(open(tg_path, encoding="utf-8").read())
        assert saved["bot_token"] == "123456:ABC-DEF_token"
        assert "-100111" in str(saved.get("chat_id"))
        assert saved.get("enabled") is True
        st, cfg = _req(port, "/api/config", cookie)
        assert st == 200
        assert cfg["telegram"]["configured"] is True
        assert cfg["telegram"]["bot_token_configured"] is True
        assert "ABC-DEF_token" not in json.dumps(cfg["telegram"])
        st, exported = _req(port, "/api/config/export", cookie)
        raw = exported.decode() if isinstance(exported, (bytes, bytearray)) else json.dumps(exported)
        assert "123456:ABC-DEF_token" not in raw
        assert "telegram.json" not in raw
        dumped = json.loads(raw)
        assert "telegram" not in dumped or not dumped.get("telegram")
        cfg_json = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
        assert "bot_token" not in json.dumps(cfg_json)
    finally:
        srv.shutdown()


def test_mesh_url_normalization(monkeypatch):
    monkeypatch.setenv("PORT", "9185")
    n = runtime_cfg.normalize_mesh_target
    assert n("10.0.0.93") == "http://10.0.0.93:9185/api/remote/push"
    assert n("10.0.0.93:9185") == "http://10.0.0.93:9185/api/remote/push"
    assert n("11.8.0.3") == "http://11.8.0.3:9185/api/remote/push"
    assert n("rede.example.test") == "https://rede.example.test/api/remote/push"
    assert n("monitor.example.test") == "https://monitor.example.test/api/remote/push"
    assert n("http://10.0.0.93:9185/") == "http://10.0.0.93:9185/api/remote/push"
    assert n("https://monitor.example.test/api/remote/push") == "https://monitor.example.test/api/remote/push"
    assert n("https://monitor.example.test/api/remote/push/") == "https://monitor.example.test/api/remote/push"
    doubled = n("http://10.0.0.93:9185//api/remote/push")
    assert doubled == "http://10.0.0.93:9185/api/remote/push"
    assert "//api/remote/push" not in doubled
    assert runtime_cfg.display_mesh_url(n("10.0.0.93:9185")) == "http://10.0.0.93:9185"
    unreg = runtime_cfg.mesh_unregister_url("10.0.0.93")
    assert unreg.endswith("/api/remote/unregister")
    assert "/api/remote/push" not in unreg


def _spawn_panel(data_dir, port):
    import subprocess
    import sys
    import time
    import urllib.request
    env = os.environ.copy()
    env["DATA_DIR"] = data_dir
    env["PORT"] = str(port)
    env["BIND"] = "127.0.0.1"
    env["ADMIN_USER"] = "admin"
    env["ADMIN_PASSWORD"] = "senha-teste-123"
    env["LOCAL_IP"] = "10.0.0.%d" % (10 if port % 2 == 0 else 11)
    env["SCAN_INTERVAL_SEC"] = "3600"
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    proc = subprocess.Popen(
        [sys.executable, os.path.join(root, "app", "server.py")],
        cwd=root,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 12
    last_err = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/health" % port, timeout=1) as r:
                if r.status == 200:
                    return proc
        except Exception as e:
            last_err = e
            time.sleep(0.15)
    proc.kill()
    raise RuntimeError("panel did not start on %s: %s" % (port, last_err))


def test_mesh_push_peer_appears_and_unregister_removes(tmp_path):
    import socket
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()

    def free_port():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    port_a = free_port()
    port_b = free_port()
    proc_b = _spawn_panel(str(dir_b), port_b)
    proc_a = _spawn_panel(str(dir_a), port_a)
    try:
        cookie_b, csrf_b = _login(port_b)
        st, cfg_b = _req(port_b, "/api/config", cookie_b)
        token_b = cfg_b["incoming_agent_key"]
        cookie, csrf = _login(port_a)
        st, body = _req(port_a, "/api/config", cookie, csrf, {
            "push_destinations": [{
                "url": "127.0.0.1:%d" % port_b,
                "agent_key": token_b,
            }]
        })
        assert st == 200, body
        st, state_b = _req(port_b, "/api/state", cookie_b)
        remotes = state_b.get("remote_nas") or []
        assert remotes, "peer card should appear immediately after save: %s" % body
        peer = remotes[0]
        assert peer.get("nas_name")
        st, body = _req(port_a, "/api/config", cookie, csrf, {"push_destinations": []})
        assert st == 200
        st, state_b = _req(port_b, "/api/state", cookie_b)
        assert not (state_b.get("remote_nas") or [])
        payload = {
            "nas_id": "nas-peer-z",
            "nas_name": "Peer Z",
            "nas_ip": "10.0.0.9",
            "metrics": {"temp_c": 40.0, "hostname": "peer-z"},
        }
        st, body = _req(port_b, "/api/remote/push", payload=payload, headers={
            "Authorization": "Bearer " + token_b,
        })
        assert st == 200
        st, state_b = _req(port_b, "/api/state", cookie_b)
        assert state_b.get("remote_nas")
        st, body = _req(port_b, "/api/remote/unregister", payload={
            "nas_id": "nas-peer-z", "nas_name": "Peer Z", "nas_ip": "10.0.0.9",
        }, headers={"Authorization": "Bearer " + token_b})
        assert st == 200 and body.get("ok") is True
        st, state_b = _req(port_b, "/api/state", cookie_b)
        assert not (state_b.get("remote_nas") or [])
        st, body = _req(port_b, "/api/remote/unregister", payload={"nas_id": "nas-peer-z"}, headers={
            "Authorization": "Bearer wrong-token-value-xxxxxxxxxxxx",
        })
        assert st == 401
    finally:
        proc_a.terminate()
        proc_b.terminate()
        proc_a.wait(timeout=5)
        proc_b.wait(timeout=5)


def test_palette_order_white_rose_red():
    schemes = nas_colors.default_schemes()
    assert schemes[0]["accent"] == "#f3f4f6"
    assert schemes[0]["bg"] == "#1a1d24"
    assert schemes[1]["accent"] == "#fb7185"
    assert schemes[2]["accent"] == "#ef4444"
    html = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "index.html"), encoding="utf-8").read()
    assert '{bg: "#1a1d24", accent: "#f3f4f6"}' in html
    assert '{bg: "#2a1220", accent: "#fb7185"}' in html
    assert '{bg: "#241111", accent: "#ef4444"}' in html


def test_i18n_key_parity_and_ui_markers():
    sets = locale_key_sets()
    base = sets["en"]
    for code, keys in sets.items():
        assert keys == base, "chaves diferentes em %s: %s" % (code, sorted(base.symmetric_difference(keys)))
    html = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "index.html"), encoding="utf-8").read()
    assert 'id="cfgDevicesPerRow"' in html
    assert 'id="cfgTgToken"' in html
    assert 'id="cfgTgChat"' in html
    assert 'id="cfgTgEnabled"' in html
    assert "cfgSub" in html
    assert 'data-i18n="settings.subnets"' not in html
    assert 'data-i18n="settings.extraPorts"' not in html
    assert 'data-i18n="home.dedicated"' in html
    assert "Monitored Servers" in html
    assert 'class="unmon"' in html
    assert "v1.4.1" in html
