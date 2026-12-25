# -*- coding: utf-8 -*-
import hashlib
import json
import os
import threading
from http.server import ThreadingHTTPServer

import i18n
import mesh
import nas_colors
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


def _login_fails(port, password, username="admin"):
    import urllib.error
    import urllib.request
    req = urllib.request.Request(
        "http://127.0.0.1:%d/api/auth/login" % port,
        data=json.dumps({"username": username, "password": password}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=5)
        return False
    except urllib.error.HTTPError as e:
        return e.code in (401, 403)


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


def test_admin_pass_settings_change_survives_restart_when_env_unchanged(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch, password="senha-env-aaa")
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port, password="senha-env-aaa")
        st, body = _req(port, "/api/account", cookie, csrf, {
            "username": "operador",
            "current_password": "senha-env-aaa",
            "new_password": "senha-ui-bbb",
        })
        assert st == 200 and body.get("ok") is True
        srv.shutdown()

        auth = json.loads(open(os.path.join(data_dir, "config", "auth.json"), encoding="utf-8").read())
        assert auth.get("env_user") == "admin"
        assert auth.get("env_pass_sha256") == hashlib.sha256(b"senha-env-aaa").hexdigest()

        server._ensure_auth_file()
        server._sync_admin_from_env()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        cookie2, _ = _login(port, username="operador", password="senha-ui-bbb")
        assert cookie2
        assert _login_fails(port, "senha-env-aaa", username="operador")
        assert _login_fails(port, "senha-env-aaa", username="admin")
    finally:
        srv.shutdown()


def test_admin_pass_env_change_updates_password_on_restart(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch, password="senha-env-aaa")
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port, password="senha-env-aaa")
        st, body = _req(port, "/api/account", cookie, csrf, {
            "username": "admin",
            "current_password": "senha-env-aaa",
            "new_password": "senha-ui-bbb",
        })
        assert st == 200 and body.get("ok") is True
        srv.shutdown()

        monkeypatch.setenv("ADMIN_PASS", "senha-yaml-ccc")
        server._sync_admin_from_env()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        cookie3, _ = _login(port, password="senha-yaml-ccc")
        assert cookie3
        assert _login_fails(port, "senha-ui-bbb")
        auth = json.loads(open(os.path.join(data_dir, "config", "auth.json"), encoding="utf-8").read())
        assert auth.get("env_pass_sha256") == hashlib.sha256(b"senha-yaml-ccc").hexdigest()
    finally:
        srv.shutdown()


def test_mesh_payload_includes_ports_bingo_and_custom_palette(data_dir, monkeypatch):
    server, srv = _boot(data_dir, monkeypatch)
    port = srv.server_address[1]
    try:
        cookie, csrf = _login(port)
        custom = nas_colors.default_schemes()
        custom[0] = {"bg": "#112233", "accent": "#abcdef"}
        st, body = _req(port, "/api/config", cookie, csrf, {
            "servers": [{
                "name": "NAS-Core",
                "ip": server.LOCAL_IP,
                "ports": "9100-9102,9184",
                "local": True,
            }],
            "nas_color_schemes": custom,
            "nas_color_map": {server.LOCAL_IP: 0},
        })
        assert st == 200, body
        payload = mesh.build_push_payload(server)
        assert payload.get("ports_spec")
        assert "9100-9102" in str(payload.get("ports_spec"))
        assert isinstance(payload.get("ports"), list)
        assert isinstance(payload.get("configured_ports"), list)
        assert 9100 in payload["configured_ports"]
        assert payload.get("colors", {}).get("bg") == "#112233"
        assert payload.get("colors", {}).get("accent") == "#abcdef"
        assert payload.get("palette", {}).get("primary") == "#112233"
        assert payload.get("palette", {}).get("secondary") == "#abcdef"
        assert "ports_breakdown" in payload

        token = server._remote_load_token(create=True)
        push = dict(payload)
        push["nas_id"] = "nas-peer-colors"
        push["nas_name"] = "Peer Colors"
        push["free"] = {
            "start": 9100, "end": 9102, "total": 3, "free_count": 2, "used_count": 1,
            "free": [9101, 9102], "used": [9100], "reliable": True,
        }
        push["ports"] = [
            {"port": 22, "proto": "TCP", "name": "SSH", "source": "padrao"},
            {"port": 9100, "proto": "TCP", "name": "App", "source": "manual"},
        ]
        st, body = _req(port, "/api/remote/push", payload=push, headers={
            "Authorization": "Bearer " + token,
        })
        assert st == 200, body
        st, state = _req(port, "/api/state", cookie)
        remotes = state.get("remote_nas") or []
        peer = [r for r in remotes if r.get("nas_id") == "nas-peer-colors"]
        assert peer, remotes
        card = peer[0]
        assert card.get("ports_spec")
        assert card.get("colors", {}).get("bg") == "#112233"
        assert card.get("colors", {}).get("accent") == "#abcdef"
        assert card.get("free", {}).get("start") == 9100
        assert card.get("free", {}).get("end") == 9102
        ports = card.get("ports") or []
        assert any(p.get("port") == 9100 for p in ports)
        assert any(p.get("port") == 22 for p in ports)
        assert card.get("ports_breakdown")
    finally:
        srv.shutdown()


def test_ports_footer_i18n_single_line_keys():
    expected = {
        "en": {
            "summary": "{total} Ports = {system} System + {scanned} Scanned",
            "system": "{n} System Ports",
        },
        "pt-BR": {
            "summary": "{total} Portas = {system} Sistema + {scanned} Escaneadas",
            "system": "{n} Portas do Sistema",
        },
        "es": {
            "summary": "{total} Puertos = {system} Sistema + {scanned} Escaneados",
            "system": "{n} Puertos del Sistema",
        },
    }
    sets = locale_key_sets()
    for code, keys in sets.items():
        assert "home.portsSummary" in keys
        assert "home.systemPortsOnly" in keys
        loc = load_locale(code)
        assert loc["home"]["portsSummary"] == expected[code]["summary"]
        assert loc["home"]["systemPortsOnly"] == expected[code]["system"]
        assert loc["settings"]["pluginTitle"] in ("Title", "Título")
        assert loc["settings"]["copyAddress"]
        assert loc["settings"]["copyKey"]
        assert "ADMIN_PASS" not in loc["settings"]["accountHint"]
    html = _html()
    assert 'placeholder="Title"' not in html
    assert "<span>Portas</span>" not in html
    assert "pa-cnt" not in html or "portsAccHtml" in html
    assert 't("home.portsSummary"' in html or "home.portsSummary" in html
    assert "portsSummaryText" in html
    assert "function portsAccHtml(key, label, open)" in html
    assert "settings.pluginTitle" in html
    assert "copyTextToClipboard" in html
    assert "document.execCommand" in html
    assert "isSecureContext" in html
    assert 'data-i18n="settings.copyAddress"' in html
    assert 'data-i18n="settings.copyKey"' in html
    assert 'id="dvScheme"' in html
    assert "__monitorPluginCleanup" in html
    assert "monitor:plugin-unmount" in html
    assert "v1.4.2" in html


def test_color_scheme_localized_names_for_all_palettes():
    expected = {
        "en": ["White/Gray", "Rose", "Red", "Orange/Amber", "Lime", "Green", "Teal", "Blue", "Indigo", "Purple"],
        "pt-BR": ["Branco/Cinza", "Rosa", "Vermelho", "Laranja/Âmbar", "Lima", "Verde", "Turquesa", "Azul", "Índigo", "Roxo"],
        "es": ["Blanco/Gris", "Rosa", "Rojo", "Naranja/Ámbar", "Lima", "Verde", "Turquesa", "Azul", "Índigo", "Morado"],
    }
    for code, names in expected.items():
        loc = load_locale(code)
        got = loc["colors"]["names"]
        for i, name in enumerate(names):
            assert got[str(i)] == name, "%s scheme %d" % (code, i)
    html = _html()
    assert "schemeLabel" in html
    assert "scheme-pill" in html
    assert "colors.names." in html
    pal = nas_colors.card_palette({"nas_color_map": {"10.0.0.8": 2}}, "Peer", "10.0.0.8")
    assert pal["index"] == 2
    assert pal["accent"] == "#ef4444"
    custom = nas_colors.default_schemes()
    custom[1] = {"bg": "#010101", "accent": "#fefefe"}
    pal2 = nas_colors.card_palette({"nas_color_schemes": custom, "nas_color_map": {"NAS-X": 1}}, "NAS-X", "10.0.0.9")
    assert pal2["bg"] == "#010101"
    assert pal2["accent"] == "#fefefe"


def test_account_hint_matches_requested_copy():
    assert load_locale("en")["settings"]["accountHint"] == "Change the access username and/or password and click Update Account."
    assert load_locale("pt-BR")["settings"]["accountHint"] == "Altere o usuário e/ou a senha de acesso e clique em Atualizar Conta."
    assert load_locale("es")["settings"]["accountHint"] == "Cambia el usuario y/o la contraseña de acceso y haz clic en Actualizar Cuenta."
