# -*- coding: utf-8 -*-
import json
import os
import time

import plugins
import paths


def test_plugin_discovery_and_storj(data_dir):
    plugins.reset_manager()
    mgr = plugins.PluginManager(data_dir=data_dir)
    loaded = mgr.discover()
    ids = [p.id for p in loaded]
    assert "storj" in ids
    info = mgr.list_public(max_tabs=4)
    assert info["ok"] is True
    assert any(p["id"] == "storj" for p in info["plugins"])
    fe = mgr.frontend("storj")
    assert fe and fe.get("html") and "storjView" in fe["html"]
    css = fe.get("css") or ""
    assert "nas-style-0" in css
    assert "nas-style-9" in css
    assert "#14b8a6" in css and "#fb923c" in css


def test_storj_hot_reload_and_invalid_json(data_dir):
    plugins.reset_manager()
    mgr = plugins.PluginManager(data_dir=data_dir)
    mgr.discover()
    plug = mgr.plugins["storj"].module
    path = os.path.join(data_dir, "storj.json")
    first = plug.get_storj_accounts()
    assert len(first) >= 1
    new = [{"nas": "NAS-C", "dono": "C", "sub": "node-delta", "email": "owner-c@example.com"}]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(new, f)
    os.utime(path, None)
    time.sleep(0.05)
    second = plug.get_storj_accounts()
    assert len(second) == 1
    assert second[0]["sub"] == "node-delta"
    with open(path, "w", encoding="utf-8") as f:
        f.write("{invalid")
    os.utime(path, None)
    kept = plug.get_storj_accounts()
    assert kept[0]["sub"] == "node-delta"


def test_max_plugin_tabs_overflow(data_dir, monkeypatch):
    plugins.reset_manager()
    extra = os.path.join(data_dir, "plugins", "extra.py")
    with open(extra, "w", encoding="utf-8") as f:
        f.write(
            "PLUGIN={'id':'extra','title':'Extra','icon':'','version':'1','order':50}\n"
            "def register_routes(r):\n    pass\n"
        )
    cfg_path = os.path.join(data_dir, "config", "config.json")
    cfg = json.loads(open(cfg_path, encoding="utf-8").read())
    cfg["plugins"] = [
        {"title": "Contas Storj", "file": "storj.py"},
        {"title": "Extra", "file": "extra.py"},
    ]
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    mgr = plugins.PluginManager(data_dir=data_dir)
    mgr.discover()
    info = mgr.list_public(max_tabs=1)
    assert len(info["tabs"]) == 1
    assert len(info["overflow"]) >= 1
    clamped = mgr.list_public(max_tabs=99)
    assert clamped["max_tabs"] == 10
    low = mgr.list_public(max_tabs=0)
    assert low["max_tabs"] == 1
