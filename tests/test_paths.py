# -*- coding: utf-8 -*-
import json
import os

import paths


def test_bootstrap_creates_layout(data_dir):
    assert os.path.isdir(os.path.join(data_dir, "config"))
    assert os.path.isdir(os.path.join(data_dir, "plugins"))
    assert os.path.isdir(os.path.join(data_dir, "history"))
    assert os.path.isfile(os.path.join(data_dir, "config", "config.json"))
    readme = os.path.join(data_dir, "plugins", "README.md")
    assert os.path.isfile(readme)
    text = open(readme, encoding="utf-8").read()
    assert ".html" in text and ".py" in text
    assert "storj" not in text.lower()
    cfg = json.loads(open(os.path.join(data_dir, "config", "config.json"), encoding="utf-8").read())
    assert cfg["ip_ranges"] == {}
    assert cfg["scan_interval_min"] == 1
    assert cfg["max_plugin_tabs"] == 5
    assert cfg["plugins"] == []
    assert cfg["servers_per_row"] == 3
    assert cfg["monitored_devices"] == []
    assert "192.168." not in json.dumps(cfg)


def test_data_dir_env(monkeypatch, tmp_path):
    d = tmp_path / "alt"
    monkeypatch.setenv("DATA_DIR", str(d))
    paths.refresh_from_env()
    assert paths.DATA_DIR == os.path.abspath(str(d))
    paths.bootstrap(str(d))
    assert os.path.isdir(paths.CONFIG_DIR)
