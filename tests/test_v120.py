# -*- coding: utf-8 -*-
import json
import os
import threading
from http.server import ThreadingHTTPServer

import runtime_cfg


def test_clamp_scan_interval_and_tabs():
    assert runtime_cfg.clamp_scan_interval_min(None) == 1
    assert runtime_cfg.clamp_scan_interval_min(0) == 1
    assert runtime_cfg.clamp_scan_interval_min(-4) == 1
    assert runtime_cfg.clamp_scan_interval_min(1001) == 1000
    assert runtime_cfg.clamp_scan_interval_min(15) == 15
    assert runtime_cfg.clamp_max_plugin_tabs(None) == 5
    assert runtime_cfg.clamp_max_plugin_tabs(0) == 1
    assert runtime_cfg.clamp_max_plugin_tabs(11) == 10
    assert runtime_cfg.clamp_max_plugin_tabs(7) == 7


def test_role_and_node_id_compat(monkeypatch):
    monkeypatch.delenv("ROLE", raising=False)
    monkeypatch.setenv("MODE", "host")
    assert runtime_cfg.resolve_role() == "central"
    monkeypatch.setenv("ROLE", "peer")
    monkeypatch.setenv("MODE", "host")
    assert runtime_cfg.resolve_role() == "peer"
    monkeypatch.delenv("NODE_ID", raising=False)
    monkeypatch.delenv("NAS_ID", raising=False)
    monkeypatch.setenv("NODE_IP", "10.0.0.11")
    assert runtime_cfg.derive_node_id() == "nas-10.0.0.11"
    monkeypatch.setenv("NODE_ID", "legado")
    assert runtime_cfg.derive_node_id() == "legado"
    monkeypatch.setenv("NODE_NAME", "NAS-SALA")
    assert runtime_cfg.derive_node_name(node_id="legado") == "NAS-SALA"


def test_plugins_env_and_sanitize():
    parsed = runtime_cfg.parse_plugins_env("Contas Storj=storj.py,Extra=extra.py")
    assert parsed[0] == {"title": "Contas Storj", "file": "storj.py"}
    assert parsed[1]["file"] == "extra.py"
    bad = runtime_cfg.sanitize_plugins([{"title": "X", "file": "../etc/passwd"}, {"title": "Ok", "file": "ok.py"}], fallback_env=False)
    assert bad == [{"title": "Ok", "file": "ok.py"}]


def test_parse_ip_port_range_colon():
    import server
    parsed = server.parse_ip_ranges("10.0.0.10:9100-9199\n10.0.0.11 9200-9299")
    assert parsed["10.0.0.10"] == [9100, 9199]
    assert parsed["10.0.0.11"] == [9200, 9299]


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
    assert loaded["max_plugin_tabs"] == 10
    assert server.current_scan_interval_sec() == 60
    with server._lock:
        cfg = server.load_config()
        cfg["ip_ranges"] = {"10.0.0.10": [9100, 9199]}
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
    loaded["ip_ranges"] = {"10.0.0.10": [9100, 9199]}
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


def test_users_export_import_and_monitor_api(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port)
        st, body = _req(port, "/api/users", cookie)
        assert st == 200 and any(u["username"] == "admin" for u in body["users"])
        st, body = _req(port, "/api/users", cookie, csrf, {"action": "add", "username": "operador", "password": "senha-forte"})
        assert st == 200
        assert any(u["username"] == "operador" for u in body["users"])
        st, body = _req(port, "/api/config/export", cookie)
        assert st == 200
        exported = json.loads(body.decode() if isinstance(body, (bytes, bytearray)) else json.dumps(body))
        assert "scan_interval_min" in exported
        dumped = json.dumps(exported)
        assert "auth.json" not in dumped
        assert "session_secret" not in dumped
        st, body = _req(port, "/api/config", cookie, csrf, {"scan_interval_min": 2000, "max_plugin_tabs": 0, "plugins": [{"title": "Contas Storj", "file": "storj.py"}]})
        assert st == 200
        assert body["scan_interval_min"] == 1000
        assert body["max_plugin_tabs"] == 1
        st, body = _req(port, "/api/monitor-device", cookie, csrf, {"ip": "10.0.0.77"})
        assert st == 200
        cfg = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
        assert "10.0.0.77" in cfg["monitored_devices"]
        st, body = _req(port, "/api/unmonitor-device", cookie, csrf, {"ip": "10.0.0.77"})
        assert st == 200
        cfg = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
        assert "10.0.0.77" not in cfg["monitored_devices"]
        st, body = _req(port, "/api/config/import", cookie, csrf, {"scan_interval_min": 3, "max_plugin_tabs": 4})
        assert st == 200
        cfg = server.load_config()
        assert cfg["scan_interval_min"] == 3
        assert cfg["max_plugin_tabs"] == 4
        st, body = _req(port, "/api/users", cookie, csrf, {"action": "remove", "username": "operador"})
        assert st == 200
        html = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "index.html"), encoding="utf-8").read()
        assert "Verificação automática a cada" not in html or 't("home.autoScan"' not in html
        assert 'id="cfgScanMin"' in html
        assert 'id="btnDiscover"' in html
        assert "repeat(3,minmax(0,1fr))" in html
        assert "10.0.0.10:9100-9199" in html
    finally:
        srv.shutdown()


def test_version_is_120():
    import paths
    assert paths.MONITOR_VERSION == "1.2.0" or os.environ.get("MONITOR_VERSION") == "1.2.0"
    readme = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "README.md"), encoding="utf-8").read()
    assert "1.2.0" in readme
    assert "`ROLE`" in readme
