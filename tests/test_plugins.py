# -*- coding: utf-8 -*-
import json
import os

import plugins


HTML_PLUGIN = """<style>.hello{color:#fff}</style>
<div class="hello"><p id="msg">hi</p></div>
<script>document.getElementById("msg").textContent = "ran";</script>
"""

PY_PLUGIN = """
PLUGIN = {"id": "weather", "title": "Weather", "version": "1.0.0", "order": 10}

def setup(ctx):
    ctx.log("ready")

def register_routes(router):
    def ping(hctx):
        return {"ok": True, "plugin": "weather"}
    router.get("/ping", ping)
"""

PY_HTML = """<style>.wx{padding:8px}</style><div class="wx">Weather tab</div><script>window.__wx=1;</script>"""


def _write_cfg_plugins(data_dir, entries):
    cfg_path = os.path.join(data_dir, "config", "config.json")
    cfg = json.loads(open(cfg_path, encoding="utf-8").read())
    cfg["plugins"] = entries
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)


def test_html_plugin_loads(data_dir):
    path = os.path.join(data_dir, "plugins", "hello.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(HTML_PLUGIN)
    _write_cfg_plugins(data_dir, [{"title": "Hello", "file": "hello.html"}])
    plugins.reset_manager()
    mgr = plugins.PluginManager(data_dir=data_dir)
    loaded = mgr.discover()
    assert any(p.id == "hello" for p in loaded)
    fe = mgr.frontend("hello")
    assert fe and "<script>" in fe["html"] and "hello" in fe["html"]
    info = mgr.list_public()
    assert info["max_tabs"] == 5
    assert any(p["id"] == "hello" for p in info["plugins"])


def test_python_plus_sibling_html(data_dir):
    with open(os.path.join(data_dir, "plugins", "weather.py"), "w", encoding="utf-8") as f:
        f.write(PY_PLUGIN)
    with open(os.path.join(data_dir, "plugins", "weather.html"), "w", encoding="utf-8") as f:
        f.write(PY_HTML)
    _write_cfg_plugins(data_dir, [{"title": "Weather", "file": "weather.py"}])
    plugins.reset_manager()
    mgr = plugins.PluginManager(data_dir=data_dir)
    mgr.discover()
    fe = mgr.frontend("weather")
    assert fe and "Weather tab" in fe["html"]
    result = mgr.dispatch("GET", "/api/plugins/weather/ping", {})
    assert result["ok"] is True


def test_max_plugin_tabs_fixed_at_five(data_dir):
    plugins.reset_manager()
    entries = []
    for i in range(6):
        name = "p%d.html" % i
        with open(os.path.join(data_dir, "plugins", name), "w", encoding="utf-8") as f:
            f.write("<p>%d</p>" % i)
        entries.append({"title": "P%d" % i, "file": name})
    _write_cfg_plugins(data_dir, entries[:5])
    mgr = plugins.PluginManager(data_dir=data_dir)
    mgr.discover()
    info = mgr.list_public(max_tabs=99)
    assert info["max_tabs"] == 5
    assert len(info["tabs"]) == 5
    assert info["overflow"] == []
