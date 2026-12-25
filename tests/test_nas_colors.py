# -*- coding: utf-8 -*-
import json
import os

import nas_colors
import paths


def test_defaults_when_missing():
    payload = nas_colors.public_payload({})
    assert payload["schemes"] == nas_colors.default_schemes()
    assert payload["customized"] is False
    assert len(payload["schemes"]) == 10
    assert payload["schemes"][0]["accent"] == "#f3f4f6"
    assert payload["schemes"][1]["accent"] == "#fb7185"
    assert payload["schemes"][2]["accent"] == "#ef4444"
    assert payload["schemes"][7]["accent"] == "#38bdf8"
    assert payload["schemes"][9]["bg"] == "#17112e"
    assert payload["schemes"][9]["accent"] == "#a855f7"


def test_invalid_hex_falls_back_to_default():
    cfg = {"nas_color_schemes": [{"bg": "nope", "accent": "#zzzzzz"}, {"bg": "#112233", "accent": "aabbcc"}]}
    schemes = nas_colors.effective_schemes(cfg)
    assert schemes[0] == nas_colors.DEFAULT_NAS_COLOR_SCHEMES[0]
    assert schemes[1]["bg"] == "#112233"
    assert schemes[1]["accent"] == "#aabbcc"


def test_parse_rejects_bad_payload():
    try:
        nas_colors.parse_schemes_payload([{"bg": "#111111", "accent": "#222222"}])
        assert False, "deveria falhar"
    except ValueError:
        pass
    try:
        nas_colors.parse_color_map({"nas-a": 12})
        assert False, "deveria falhar"
    except ValueError:
        pass


def test_persist_custom_colors_and_restore(data_dir):
    import importlib
    import server
    importlib.reload(server)
    paths.apply_to_server(server)
    cfg = server.load_config()
    custom = nas_colors.default_schemes()
    custom[0] = {"bg": "#101820", "accent": "#22d3ee"}
    cfg["nas_color_schemes"] = custom
    cfg["nas_color_map"] = {"nas-a": 4}
    server.save_config(cfg)
    saved = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
    assert saved["nas_color_schemes"][0]["accent"] == "#22d3ee"
    assert saved["nas_color_map"]["nas-a"] == 4
    loaded = server.load_config()
    pub = nas_colors.public_payload(loaded)
    assert pub["schemes"][0]["bg"] == "#101820"
    assert pub["map"]["nas-a"] == 4
    assert pub["customized"] is True
    loaded["nas_color_schemes"] = None
    loaded["nas_color_map"] = {}
    server.save_config(loaded)
    restored = nas_colors.public_payload(server.load_config())
    assert restored["schemes"] == nas_colors.default_schemes()
    assert restored["map"] == {}
    assert restored["customized"] is False


def test_settings_ui_and_public_colors_route(data_dir):
    html = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "index.html"), encoding="utf-8").read()
    assert 'id="cfgColors"' in html
    assert 'id="btnColorsReset"' in html
    assert 'id="cfgColorMap"' in html
    assert "/api/colors" in html
    import importlib
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer
    import server
    importlib.reload(server)
    paths.apply_to_server(server)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/api/colors" % port, timeout=3) as r:
            body = json.loads(r.read().decode())
        assert body["ok"] is True
        assert len(body["schemes"]) == 10
        assert body["defaults"][0]["accent"] == "#f3f4f6"
        assert body["defaults"][1]["accent"] == "#fb7185"
        assert body["defaults"][2]["accent"] == "#ef4444"
        assert body["defaults"][9]["accent"] == "#a855f7"
    finally:
        srv.shutdown()
