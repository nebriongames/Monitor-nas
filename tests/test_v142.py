# -*- coding: utf-8 -*-
import json
import os
import threading
import time
from http.server import ThreadingHTTPServer

import i18n
import mesh
from i18n import load_locale, locale_key_sets

i18n._CACHE.clear()

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML_PATH = os.path.join(ROOT, "app", "index.html")


def _html():
    return open(HTML_PATH, encoding="utf-8").read()


def _boot(data_dir, monkeypatch, password="senha-teste-123", user="admin"):
    monkeypatch.setenv("DATA_DIR", data_dir)
    monkeypatch.setenv("ADMIN_USER", user)
    monkeypatch.setenv("ADMIN_PASS", password)
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.setenv("SCAN_INTERVAL_SEC", "3600")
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


def test_fresh_install_defaults_to_english_even_with_pt_browser(data_dir, monkeypatch):
    html = _html()
    assert 'lang="en"' in html
    assert "navigator.language" not in html
    assert 'return "en"' in html
    assert "monitor_nas_lang" in html
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        import urllib.request
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/i18n" % port,
            headers={"Accept-Language": "pt-BR,pt;q=0.9"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            body = json.loads(r.read().decode())
        assert body["lang"] == "en"
        assert body["default"] == "en"
        assert body["strings"]["nav"]["login"] == "Sign in"
        st, body_pt = _req(port, "/api/i18n?lang=pt-BR")
        assert st == 200 and body_pt["lang"] == "pt-BR"
    finally:
        srv.shutdown()


def test_port_bingo_includes_service_names_locally_and_in_mesh(data_dir, monkeypatch):
    html = _html()
    assert "portServiceName" in html
    assert 'class="badge used"' in html
    assert "home.portInUse" in html
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port)
        st, body = _req(port, "/api/config", cookie, csrf, {
            "servers": [{
                "name": "NAS-Core",
                "ip": server.LOCAL_IP,
                "ports": "9100-9102,9184",
                "local": True,
            }],
        })
        assert st == 200, body
        deadline = time.time() + 15
        ports = []
        host = None
        state = {}
        while time.time() < deadline:
            st, state = _req(port, "/api/state", cookie)
            found = [h for h in (state.get("hosts") or []) if h.get("ip") == server.LOCAL_IP]
            host = found[0] if found else None
            ports = (host or {}).get("ports") or []
            if ports:
                break
            time.sleep(0.25)
        assert host, state
        assert ports, "local scan should expose listening ports"
        assert any(p.get("service") or p.get("name") or p.get("process") or (p.get("docker") or {}).get("container") for p in ports)
        payload = mesh.build_push_payload(server)
        mesh_ports = payload.get("ports") or []
        assert mesh_ports
        assert any(p.get("service") or p.get("name") for p in mesh_ports)
        token = server._remote_load_token(create=True)
        push = dict(payload)
        push["nas_id"] = "nas-peer-bingo"
        push["nas_name"] = "Peer Bingo"
        push["ports"] = [{
            "port": 9100, "proto": "TCP", "name": "App", "service": "media-app",
            "process": "python3", "source": "processo",
        }]
        push["free"] = {
            "start": 9100, "end": 9102, "total": 3, "free_count": 2, "used_count": 1,
            "free": [9101, 9102], "used": [9100], "reliable": True,
        }
        st, pushed = _req(port, "/api/remote/push", payload=push, headers={
            "Authorization": "Bearer " + token,
        })
        assert st == 200, pushed
        st, state = _req(port, "/api/state", cookie)
        peer = [r for r in (state.get("remote_nas") or []) if r.get("nas_id") == "nas-peer-bingo"][0]
        rec = [p for p in (peer.get("ports") or []) if p.get("port") == 9100][0]
        assert rec.get("service") == "media-app" or rec.get("name")
    finally:
        srv.shutdown()


def test_unified_monitored_servers_keep_insertion_order_and_origin_badges(data_dir, monkeypatch):
    html = _html()
    assert "originBadgeHtml" in html
    assert "LOCAL" in html and "API" in html
    assert 'data-i18n="home.dedicated"' in html
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port)
        st, body = _req(port, "/api/config", cookie, csrf, {
            "servers": [
                {"name": "Alpha", "ip": server.LOCAL_IP, "ports": "9184", "local": True},
                {"name": "Bravo", "ip": "10.0.0.21", "ports": "9200-9201"},
                {"name": "Charlie", "ip": "10.0.0.22", "ports": "9300-9301"},
            ],
        })
        assert st == 200, body
        st, state = _req(port, "/api/state", cookie)
        dedicated = [h for h in (state.get("hosts") or []) if h.get("dedicated")]
        names = [h.get("server_name") or h.get("alias") for h in dedicated]
        assert names[:3] == ["Alpha", "Bravo", "Charlie"]
        assert all(h.get("added_via") == "LOCAL" for h in dedicated)
        token = server._remote_load_token(create=True)
        for nid, name, ip in (
            ("nas-one", "Remote One", "10.0.0.31"),
            ("nas-two", "Remote Two", "10.0.0.32"),
            ("nas-three", "Remote Three", "10.0.0.33"),
        ):
            st, pushed = _req(port, "/api/remote/push", payload={
                "nas_id": nid, "nas_name": name, "nas_ip": ip,
                "metrics": {"hostname": name, "temp_c": 40.0},
            }, headers={"Authorization": "Bearer " + token})
            assert st == 200, pushed
            time.sleep(0.02)
        st, state = _req(port, "/api/state", cookie)
        remotes = state.get("remote_nas") or []
        assert [r.get("nas_id") for r in remotes] == ["nas-one", "nas-two", "nas-three"]
        assert all(r.get("added_via") == "API" for r in remotes)
        assert server.remote_delete("nas-two")
        st, state = _req(port, "/api/state", cookie)
        remotes = state.get("remote_nas") or []
        assert [r.get("nas_id") for r in remotes] == ["nas-one", "nas-three"]
        st, body = _req(port, "/api/config", cookie, csrf, {
            "servers": [
                {"name": "Alpha", "ip": server.LOCAL_IP, "ports": "9184", "local": True},
                {"name": "Charlie", "ip": "10.0.0.22", "ports": "9300-9301"},
            ],
        })
        assert st == 200, body
        st, state = _req(port, "/api/state", cookie)
        dedicated = [h for h in (state.get("hosts") or []) if h.get("dedicated")]
        names = [h.get("server_name") or h.get("alias") for h in dedicated]
        assert names == ["Alpha", "Charlie"]
    finally:
        srv.shutdown()


def test_mesh_command_lifecycle_does_not_hang_at_25(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        token = server._remote_load_token(create=True)
        st, pushed = _req(port, "/api/remote/push", payload={
            "nas_id": "nas-cmd-peer",
            "nas_name": "Cmd Peer",
            "nas_ip": "10.0.0.44",
            "metrics": {"hostname": "cmd-peer", "temp_c": 39.0},
        }, headers={"Authorization": "Bearer " + token})
        assert st == 200, pushed
        cookie, csrf = _login(port)
        code, queued = server.remote_enqueue_command("nas-cmd-peer", "reboot", {}, requested_by="admin")
        assert code == 200, queued
        cmd_id = queued["cmd_id"]
        st, state = _req(port, "/api/state", cookie)
        peer = [r for r in (state.get("remote_nas") or []) if r.get("nas_id") == "nas-cmd-peer"][0]
        lc = peer.get("last_command") or {}
        assert lc.get("status") == "queued"
        assert lc.get("message_key") == "cmd.queued"
        st, pulled = _req(port, "/api/remote/commands?id=nas-cmd-peer", headers={
            "Authorization": "Bearer " + token,
        })
        assert st == 200, pulled
        cmds = pulled.get("commands") or []
        assert any(c.get("id") == cmd_id for c in cmds)
        st, state = _req(port, "/api/state", cookie)
        peer = [r for r in (state.get("remote_nas") or []) if r.get("nas_id") == "nas-cmd-peer"][0]
        lc = peer.get("last_command") or {}
        assert lc.get("status") == "dispatched"
        assert int(lc.get("progress") or 0) == 25
        st, reported = _req(port, "/api/remote/command-result", payload={
            "id": "nas-cmd-peer",
            "cmd_id": cmd_id,
            "ok": True,
            "status": "running",
            "progress": 55,
            "message": "running",
        }, headers={"Authorization": "Bearer " + token})
        assert st == 200, reported
        st, reported = _req(port, "/api/remote/command-result", payload={
            "id": "nas-cmd-peer",
            "cmd_id": cmd_id,
            "ok": True,
            "status": "done",
            "progress": 100,
            "message": "done",
        }, headers={"Authorization": "Bearer " + token})
        assert st == 200, reported
        st, state = _req(port, "/api/state", cookie)
        peer = [r for r in (state.get("remote_nas") or []) if r.get("nas_id") == "nas-cmd-peer"][0]
        lc = peer.get("last_command") or {}
        assert lc.get("status") in ("ok", "done")
        assert int(lc.get("progress") or 0) == 100
        assert lc.get("message_key") in ("cmd.done", "cmd.running")
    finally:
        srv.shutdown()


def test_mesh_peer_picks_up_remote_reboot_quickly(tmp_path):
    import socket
    import subprocess
    import sys
    import urllib.request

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

    def spawn(data_dir, port, local_ip):
        env = os.environ.copy()
        env["DATA_DIR"] = data_dir
        env["PORT"] = str(port)
        env["BIND"] = "127.0.0.1"
        env["ADMIN_USER"] = "admin"
        env["ADMIN_PASS"] = "senha-teste-123"
        env["LOCAL_IP"] = local_ip
        env["SCAN_INTERVAL_SEC"] = "3600"
        env["MESH_CMD_POLL_SEC"] = "1"
        proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "app", "server.py")],
            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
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
        raise RuntimeError("panel did not start: %s" % last_err)

    port_a = free_port()
    port_b = free_port()
    proc_b = spawn(str(dir_b), port_b, "10.0.0.52")
    proc_a = spawn(str(dir_a), port_a, "10.0.0.51")
    try:
        cookie_a, csrf_a = _login(port_a)
        st, cfg_a = _req(port_a, "/api/config", cookie_a)
        token_a = cfg_a["incoming_agent_key"]
        cookie_b, csrf_b = _login(port_b)
        st, body = _req(port_b, "/api/config", cookie_b, csrf_b, {
            "push_destinations": [{"url": "127.0.0.1:%d" % port_a, "agent_key": token_a}],
        })
        assert st == 200, body
        peer = None
        deadline = time.time() + 8
        while time.time() < deadline:
            st, state_a = _req(port_a, "/api/state", cookie_a)
            remotes = state_a.get("remote_nas") or []
            if remotes:
                peer = remotes[0]
                break
            time.sleep(0.2)
        assert peer, "peer should appear on A after B pushes"
        rid = peer["nas_id"]
        st, reboot = _req(port_a, "/api/nas/reboot", cookie_a, csrf_a, {
            "remote_id": rid, "confirm": True,
        })
        assert st == 200, reboot
        deadline = time.time() + 12
        last = None
        while time.time() < deadline:
            st, state_a = _req(port_a, "/api/state", cookie_a)
            remotes = state_a.get("remote_nas") or []
            last = (remotes[0].get("last_command") if remotes else None) or {}
            st_name = str(last.get("status") or "")
            progress = int(last.get("progress") or 0)
            if st_name in ("running", "ok", "done", "error") or progress > 25:
                break
            time.sleep(0.3)
        assert last, "command status missing"
        assert last.get("status") != "queued"
        assert not (last.get("status") == "dispatched" and int(last.get("progress") or 0) == 25), last
        assert last.get("message_key")
    finally:
        proc_a.terminate()
        proc_b.terminate()
        proc_a.wait(timeout=5)
        proc_b.wait(timeout=5)


def test_command_banner_i18n_keys_in_all_languages():
    html = _html()
    assert "cmdMessageText" in html
    assert "message_key" in html
    sets = locale_key_sets()
    needed = [
        "cmd.queued", "cmd.dispatched", "cmd.running", "cmd.expired",
        "cmd.done", "cmd.error", "cmd.reboot", "cmd.upgrade", "cmd.rescan",
        "home.originLocal", "home.originApi", "home.portInUse",
    ]
    expected_expired = {
        "en": "Command timed out without response from the remote agent.",
        "pt-BR": "Comando expirou sem resposta do agente remoto.",
        "es": "El comando expiró sin respuesta del agente remoto.",
    }
    for code, keys in sets.items():
        for key in needed:
            assert key in keys, "%s missing %s" % (code, key)
        loc = load_locale(code)
        assert loc["cmd"]["expired"] == expected_expired[code]
        assert loc["home"]["dedicated"] in (
            "Monitored Servers", "Servidores Monitorados", "Servidores Monitoreados",
        )


def test_ui_markers_for_v142_fixes():
    html = _html()
    assert "v1.4.2" in html
    assert ".dot{width:12px;height:12px" in html
    assert "background:#ef4444" in html
    assert "scopePluginCss" in html
    assert "pluginMountHtml(p.id, fe.frontend.html || \"\", fe.frontend.css || \"\")" in html
    assert "downOnBackdrop" in html
    assert "ta.focus({preventScroll: true})" in html
    assert 'ta.style.width = "2em"' in html
    assert "host.appendChild(ta)" in html
    assert "window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText" in html
    assert "origin-pill" in html
    assert "ch-top.rem-top" in html
    version = open(os.path.join(ROOT, "VERSION"), encoding="utf-8").read().strip()
    assert version == "1.4.2"


def test_port_env_30085_is_respected(data_dir, monkeypatch):
    monkeypatch.setenv("PORT", "30085")
    import importlib
    import paths
    import server
    paths.bootstrap(data_dir)
    importlib.reload(server)
    assert server.PORT == 30085
    monkeypatch.setenv("PORT", "9184")
    importlib.reload(server)
