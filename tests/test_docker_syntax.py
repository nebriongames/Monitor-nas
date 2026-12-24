# -*- coding: utf-8 -*-
import os
import pathlib
import py_compile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_dockerfile_and_compose_exist():
    df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "python:3.11-slim" in df
    assert "entrypoint.py" in df
    assert "DATA_DIR" in df
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "ROLE: central" in compose
    assert "ROLE: peer" in compose
    assert "ROLE: externo" in compose
    assert "network_mode: host" in compose
    assert "NODE_ID:" not in compose
    assert "MAX_PLUGIN_TABS" not in compose
    assert "ENABLE_STORJ_PLUGIN" not in compose
    assert "TRUENAS_VERIFY_SSL" not in compose
    assert "/sys:/sys:ro" in compose
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert ".git" in dockerignore


def test_python_sources_compile():
    files = [
        ROOT / "entrypoint.py",
        ROOT / "app" / "server.py",
        ROOT / "app" / "agent.py",
        ROOT / "app" / "metrics.py",
        ROOT / "app" / "paths.py",
        ROOT / "app" / "plugins.py",
        ROOT / "app" / "truenas_client.py",
        ROOT / "app" / "i18n.py",
        ROOT / "app" / "runtime_cfg.py",
        ROOT / "app" / "lan_devices.py",
        ROOT / "plugins" / "storj.py",
    ]
    for f in files:
        py_compile.compile(str(f), doraise=True)


def test_truenas_catalog_files():
    assert (ROOT / "truenas" / "app.yaml").is_file()
    q = (ROOT / "truenas" / "questions.yaml").read_text(encoding="utf-8")
    assert "show_if" in q
    assert "api_key" in q
    assert (ROOT / "truenas" / "templates" / "docker-compose.yaml").is_file()
    assert (ROOT / "assets" / "icon.svg").is_file()
    assert (ROOT / "assets" / "icon.png").is_file()
