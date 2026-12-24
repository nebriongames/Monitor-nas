# -*- coding: utf-8 -*-
import json
import os
import threading
from http.server import ThreadingHTTPServer

import lan_devices


MIKROTIK = "D4:CA:6D:11:22:33"
PRIVATE_PHONE = "5B:75:8C:22:D0:11"
APPLE = "00:1B:63:00:11:22"


def test_oui_lookup_mikrotik_and_known_vendors():
    import server
    vend = server.oui_lookup(MIKROTIK)
    assert vend is not None
    assert vend[0] == "MikroTik"
    assert vend[1] == "router"
    apple = server.oui_lookup(APPLE)
    assert apple is not None
    assert apple[0] == "Apple"
    intelbras = server.oui_lookup("00:1A:3F:aa:bb:cc")
    assert intelbras is not None
    assert intelbras[0] == "Intelbras"


def test_private_mac_detection():
    import server
    assert lan_devices.mac_is_private(PRIVATE_PHONE) is True
    assert server.mac_is_random(PRIVATE_PHONE) is True
    assert lan_devices.mac_is_private(MIKROTIK) is False
    info = server.classify_device({"ip": "10.10.10.104", "mac": PRIVATE_PHONE, "ports": []})
    assert info["mac_private"] is True
    assert info["device_vendor"] == "MAC privado"
    assert info["device_type"] == "phone"


def test_device_link_cycle_and_sanitize():
    hosts = [
        {"ip": "10.10.10.1", "mac": MIKROTIK},
        {"ip": "10.10.10.169", "mac": "CC:2D:E0:00:00:01"},
        {"ip": "10.10.10.104", "mac": PRIVATE_PHONE},
    ]
    links, err = lan_devices.apply_device_link({}, "10.10.10.169", "10.10.10.1", hosts)
    assert err is None
    links, err = lan_devices.apply_device_link(links, "10.10.10.104", "10.10.10.169", hosts)
    assert err is None
    links, err = lan_devices.apply_device_link(links, "10.10.10.1", "10.10.10.104", hosts)
    assert err
    assert "ciclo" in err.lower()
    links, err = lan_devices.apply_device_link(links, "10.10.10.104", None, hosts)
    assert err is None
    child_key = lan_devices.device_link_key(hosts[2])
    assert child_key not in links


def _boot_server(data_dir, monkeypatch):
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
    assert server._load_auth()
    hosts = [
        {"ip": "10.10.10.1", "mac": MIKROTIK, "hostname": "gw", "online": True, "ports": [], "dedicated": False},
        {"ip": "10.10.10.169", "mac": "CC:2D:E0:00:00:01", "hostname": "ap-sala", "online": True, "ports": [], "dedicated": False},
        {"ip": "10.10.10.104", "mac": PRIVATE_PHONE, "hostname": None, "online": True, "ports": [], "dedicated": False},
    ]
    with server._lock:
        server._state["hosts"] = hosts
        server._state["last_scan_at"] = "24/12/2026 00:00:00"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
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


def _post(port, path, payload, cookie, csrf):
    import urllib.request
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (port, path),
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "Cookie": cookie.split(";", 1)[0],
            "X-CSRF-Token": csrf,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def test_device_link_api_persists_and_blocks_cycle(data_dir, monkeypatch):
    import urllib.error
    server, srv = _boot_server(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port)
        st, body = _post(port, "/api/device-link", {"child": "10.10.10.169", "parent": "10.10.10.1"}, cookie, csrf)
        assert st == 200 and body.get("ok") is True
        st, body = _post(port, "/api/device-link", {"child": "10.10.10.104", "parent": "10.10.10.169"}, cookie, csrf)
        assert st == 200 and body.get("ok") is True
        cfg = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
        assert cfg.get("device_links")
        assert len(cfg["device_links"]) == 2

        st, body = _post(port, "/api/device-link", {"child": "10.10.10.1", "parent": "10.10.10.104"}, cookie, csrf)
        assert st == 400
        assert body.get("ok") is False

        st, body = _post(port, "/api/device-link", {"child": "10.10.10.104", "parent": None}, cookie, csrf)
        assert st == 200 and body.get("ok") is True
        cfg = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
        child_key = lan_devices.device_link_key({"ip": "10.10.10.104", "mac": PRIVATE_PHONE})
        assert child_key not in (cfg.get("device_links") or {})

        server.load_config()
        loaded = server.load_config()
        assert isinstance(loaded.get("device_links"), dict)
        assert len(loaded["device_links"]) == 1
    finally:
        srv.shutdown()
