# -*- coding: utf-8 -*-
import json
import os
import threading
from http.server import ThreadingHTTPServer

import runtime_cfg


def test_clamp_scan_interval_and_tabs():
    assert runtime_cfg.clamp_scan_interval_min(None) == 1
    assert runtime_cfg.clamp_scan_interval_min(0) == 1
    assert runtime_cfg.clamp_scan_interval_min(121) == 120
    assert runtime_cfg.clamp_scan_interval_min(15) == 15
    assert runtime_cfg.clamp_max_plugin_tabs(None) == 5
    assert runtime_cfg.clamp_max_plugin_tabs(0) == 5
    assert runtime_cfg.clamp_max_plugin_tabs(11) == 5
    assert runtime_cfg.clamp_servers_per_row(None) == 3
    assert runtime_cfg.clamp_servers_per_row(9) == 3
    assert runtime_cfg.clamp_servers_per_row(1) == 1


def test_role_legacy_compat(monkeypatch):
    monkeypatch.delenv("ROLE", raising=False)
    monkeypatch.setenv("MODE", "host")
    assert runtime_cfg.resolve_role() == "central"
    monkeypatch.setenv("ROLE", "peer")
    assert runtime_cfg.resolve_role() == "peer"
    monkeypatch.setenv("ROLE", "weird")
    assert runtime_cfg.resolve_role() == "central"


def test_parse_ports_spec_mixed():
    spec, ports = runtime_cfg.parse_ports_spec("9700-9799, 11500, 10450, 21000-21010")
    assert "9700-9799" in spec
    assert 11500 in ports and 10450 in ports
    assert 9700 in ports and 9799 in ports
    assert 21000 in ports and 21010 in ports
    empty, none = runtime_cfg.parse_ports_spec("")
    assert empty == "" and none == []


def test_plugins_env_and_sanitize():
    parsed = runtime_cfg.parse_plugins_env("Hello=hello.html,Weather=weather.py")
    assert parsed[0] == {"title": "Hello", "file": "hello.html"}
    assert parsed[1]["file"] == "weather.py"
    bad = runtime_cfg.sanitize_plugins([{"title": "X", "file": "../etc/passwd"}, {"title": "Ok", "file": "ok.py"}], fallback_env=False)
    assert bad == [{"title": "Ok", "file": "ok.py"}]


def test_parse_ip_port_range_colon():
    import server
    parsed = server.parse_ip_ranges("10.0.0.10:9100-9199\n10.0.0.11 9200-9299")
    assert parsed["10.0.0.10"] == [9100, 9199]
    mixed = server.parse_servers_payload([
        {"name": "Lab", "ip": "10.0.0.12", "ports": "9700-9799, 11500, 10450, 21000-21010"}
    ])
    assert mixed[0]["name"] == "Lab"
    assert 11500 in mixed[0]["port_list"]


def test_config_clamp_persist_and_state_filter(data_dir, monkeypatch):
    import importlib
    import paths
    import server
    paths.bootstrap(data_dir)
    importlib.reload(server)
    paths.apply_to_server(server)
    cfg = server.load_config()
    cfg["scan_interval_min"] = 0
    cfg["max_plugin_tabs"] = 99
    server.save_config(cfg)
    loaded = server.load_config()
    assert loaded["scan_interval_min"] == 1
    assert loaded["max_plugin_tabs"] == 5
    assert any(s.get("local") for s in loaded["servers"])
    assert loaded["servers"][0]["name"] in ("Server", runtime_cfg.derive_node_name())
    assert server.current_scan_interval_sec() == 60
    with server._lock:
        cfg = server.load_config()
        servers = [s for s in cfg["servers"] if not s.get("local")]
        servers.append({"name": "Lab", "ip": "10.0.0.10", "ports": "9100-9199", "local": False})
        server._apply_servers_to_cfg(cfg, servers)
        server.save_config(cfg)
        server._state["hosts"] = [
            {"ip": "10.0.0.10", "dedicated": True, "ports": [], "online": True},
            {"ip": "10.0.0.50", "dedicated": False, "ports": [], "online": True},
        ]
        server._state["last_scan_at"] = "24/12/2026 00:00:00"
    st = server.build_state(authenticated=True)
    ips = [h["ip"] for h in st["hosts"]]
    assert "10.0.0.10" in ips
    assert "10.0.0.50" not in ips
    loaded = server.load_config()
    loaded["monitored_devices"] = ["10.0.0.50"]
    server.save_config(loaded)
    st = server.build_state(authenticated=True)
    ips = [h["ip"] for h in st["hosts"]]
    assert "10.0.0.10" in ips
    assert "10.0.0.50" in ips


def _boot(data_dir, monkeypatch):
    monkeypatch.setenv("DATA_DIR", data_dir)
    monkeypatch.setenv("ADMIN_USER", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "senha-teste-123")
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


def _login(port):
    import urllib.request
    req = urllib.request.Request(
        "http://127.0.0.1:%d/api/auth/login" % port,
        data=json.dumps({"username": "admin", "password": "senha-teste-123"}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        cookie = r.headers.get("Set-Cookie")
        body = json.loads(r.read().decode())
    return cookie, body["csrf_token"]


def _req(port, path, cookie=None, csrf=None, payload=None, method=None):
    import urllib.request
    import urllib.error
    data = None if payload is None else json.dumps(payload).encode()
    headers = {}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = cookie.split(";", 1)[0]
    if csrf:
        headers["X-CSRF-Token"] = csrf
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (port, path),
        data=data,
        headers=headers,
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


def test_single_user_config_mesh_and_ui_api(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port)
        st, body = _req(port, "/api/users", cookie)
        assert st == 200 and body.get("single_user") is True
        st, body = _req(port, "/api/users", cookie, csrf, {"action": "add", "username": "operador", "password": "senha-forte"})
        assert st == 400
        st, body = _req(port, "/api/config/export", cookie)
        assert st == 200
        exported = json.loads(body.decode() if isinstance(body, (bytes, bytearray)) else json.dumps(body))
        assert "scan_interval_min" in exported
        dumped = json.dumps(exported)
        assert "auth.json" not in dumped
        assert "session_secret" not in dumped
        st, body = _req(port, "/api/config", cookie, csrf, {
            "scan_interval_min": 2000,
            "servers_per_row": 2,
            "servers": [
                {"name": "Server", "ip": server.LOCAL_IP, "ports": "", "local": True},
                {"name": "Lab", "ip": "10.0.0.10", "ports": "9700-9799, 11500"},
            ],
            "plugins": [{"title": "Hello", "file": "hello.html"}],
        })
        assert st == 200
        assert body["scan_interval_min"] == 120
        assert body["servers_per_row"] == 2
        assert body["max_plugin_tabs"] == 5
        st, body = _req(port, "/api/config", cookie)
        assert st == 200
        assert body["incoming_agent_key"]
        assert any(s["ip"] == "10.0.0.10" for s in body["servers"])
        st, body = _req(port, "/api/monitor-device", cookie, csrf, {"ip": "10.0.0.77"})
        assert st == 200
        cfg = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
        assert "10.0.0.77" in cfg["monitored_devices"]
        st, body = _req(port, "/api/unmonitor-device", cookie, csrf, {"ip": "10.0.0.77"})
        assert st == 200
        st, body = _req(port, "/api/config/import", cookie, csrf, {"scan_interval_min": 3, "servers_per_row": 1})
        assert st == 200
        cfg = server.load_config()
        assert cfg["scan_interval_min"] == 3
        assert cfg["servers_per_row"] == 1
        html = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "index.html"), encoding="utf-8").read()
        assert 'id="cfgScanMin"' in html
        assert 'id="btnDiscover"' in html
        assert 'id="cfgServers"' in html
        assert 'id="cfgServersPerRow"' in html
        assert 'id="q"' not in html
        assert "cfgMaxTabs" not in html
        assert "cfgUsers" not in html
        assert 'id="btnPdf"' in html and 'id="btnCfg"' in html
        assert "activateEmbeddedAssets" in html
        assert "popover" in html
        st, body = _req(port, "/api/i18n")
        assert st == 200
        assert body["default"] == "en" or body["lang"] in ("en", "pt-BR", "es")
    finally:
        srv.shutdown()


def test_mesh_push_records_remote(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        token = server._remote_load_token(create=True)
        import urllib.request
        payload = {
            "nas_id": "nas-peer-a",
            "nas_name": "Peer A",
            "metrics": {"temp_c": 41.0, "cpu_pct": 12.0, "hostname": "peer-a"},
            "agent_version": "1.3.0",
        }
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/remote/push" % port,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            body = json.loads(r.read().decode())
        assert body.get("ok") is True
        listed = server.remote_list(include_metrics=True)
        assert any(x.get("nas_id") == "nas-peer-a" for x in listed)
    finally:
        srv.shutdown()


def test_pdf_respects_language(data_dir, monkeypatch):
    import importlib
    import paths
    import server
    paths.bootstrap(data_dir)
    importlib.reload(server)
    paths.apply_to_server(server)
    server.load_config()
    pdf_en, _ = server.build_diagnostics_pdf(generated_by="admin", lang="en")
    pdf_pt, _ = server.build_diagnostics_pdf(generated_by="admin", lang="pt-BR")
    assert b"Diagnostics Report" in pdf_en or b"Monitor NAS" in pdf_en
    assert pdf_en != pdf_pt


def test_version_is_140():
    import paths
    assert paths.MONITOR_VERSION == "1.4.1" or os.environ.get("MONITOR_VERSION") == "1.4.1"
    readme = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "README.md"), encoding="utf-8").read()
    assert "1.4.1" in readme
    assert "English" in readme
    html = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "index.html"), encoding="utf-8").read()
    assert 'lang="en"' in html
    assert 'value="en"' in html
