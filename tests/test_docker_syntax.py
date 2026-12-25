# -*- coding: utf-8 -*-
import os
import pathlib
import py_compile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_dockerfile_and_compose_exist():
    df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "python:3.11-slim" in df
    assert "entrypoint.py" in df
    assert "PUID=568" in df
    assert "PGID=568" in df
    assert "DEFAULT_LANGUAGE=en" in df
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "network_mode: host" in compose
    assert "DEFAULT_LANGUAGE" not in compose
    assert "ghcr.io/nebriongames/monitor-nas:latest" in compose
    assert "container_name: nas-monitor-app" in compose
    assert 'PORT: "30085"' in compose
    assert "ADMIN_PASS" in compose or "ADMIN_PASSWORD" in compose
    assert 'TZ: UTC' in compose
    assert "America/Sao_Paulo" in compose
    assert "PUID:" in compose and "PGID:" in compose
    assert "ROLE:" not in compose
    assert "NODE_IP:" not in compose
    assert "NODE_NAME:" not in compose
    assert "DATA_DIR:" not in compose
    assert "PLUGINS:" not in compose
    assert "TRUENAS_URL:" not in compose
    assert "/sys:/sys:ro" in compose
    assert "/proc:/host/proc:ro" in compose
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert ".git" in dockerignore
    repo_text = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__", ".pytest_cache"}]
        for name in filenames:
            path = pathlib.Path(dirpath) / name
            if path.suffix.lower() in {".png", ".pyc"}:
                continue
            try:
                repo_text.append(path.read_text(encoding="utf-8").lower())
            except Exception:
                continue
    leftovers = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__", ".pytest_cache", "tests"}]
        for name in filenames:
            path = pathlib.Path(dirpath) / name
            if path.suffix.lower() in {".png", ".pyc"}:
                continue
            try:
                body = path.read_text(encoding="utf-8").lower()
            except Exception:
                continue
            if "storj" in body or "storj" in name.lower():
                leftovers.append(str(path))
    assert leftovers == []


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
        ROOT / "app" / "mesh.py",
    ]
    for f in files:
        py_compile.compile(str(f), doraise=True)


def test_truenas_catalog_files():
    app = (ROOT / "truenas" / "app.yaml").read_text(encoding="utf-8")
    assert "1.4.2" in app
    assert "Self-hosted" in app or "self-hosted" in app.lower() or "panel" in app.lower()
    q = (ROOT / "truenas" / "questions.yaml").read_text(encoding="utf-8")
    assert "default_language" not in q
    assert "puid" in q and "pgid" in q
    tmpl = (ROOT / "truenas" / "templates" / "docker-compose.yaml").read_text(encoding="utf-8")
    assert "network_mode: host" in tmpl
    assert "ROLE:" not in tmpl
    assert (ROOT / "assets" / "icon.svg").is_file()
    assert (ROOT / "assets" / "icon.png").is_file()
