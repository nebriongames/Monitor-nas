# -*- coding: utf-8 -*-
"""Caminhos persistentes do Monitor NAS.

Todos os arquivos mutáveis ficam sob DATA_DIR (padrão /data):
  config/   — config.json, auth.json, telegram.json, remote_agents.json, ...
  plugins/  — plugins .py ou pastas de plugin
  history/  — temp_daily.json, cpu_temp_history.json, last_scan.json
  storj.json — dados do plugin Storj (hot-reload por mtime)
"""
from __future__ import annotations

import json
import os
import shutil
from typing import Optional

APP_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(APP_DIR)

DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", "/data"))
CONFIG_DIR = os.path.join(DATA_DIR, "config")
PLUGINS_DIR = os.path.join(DATA_DIR, "plugins")
HISTORY_DIR = os.path.join(DATA_DIR, "history")

CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
AUTH_PATH = os.path.join(CONFIG_DIR, "auth.json")
AUDIT_LOG_PATH = os.path.join(CONFIG_DIR, "auth_audit.log")
TELEGRAM_PATH = os.path.join(CONFIG_DIR, "telegram.json")
TELEGRAM_STATE_PATH = os.path.join(CONFIG_DIR, "telegram_state.json")
REMOTE_AGENTS_PATH = os.path.join(CONFIG_DIR, "remote_agents.json")
REMOTE_NAS_PATH = os.path.join(CONFIG_DIR, "remote_nas.json")
TEMP_DAILY_PATH = os.path.join(HISTORY_DIR, "temp_daily.json")
CPU_TEMP_HISTORY_PATH = os.path.join(HISTORY_DIR, "cpu_temp_history.json")
LAST_SCAN_PATH = os.path.join(HISTORY_DIR, "last_scan.json")
FAVICON_DIR = os.path.join(DATA_DIR, "favicons")
STORJ_PATH = os.path.join(DATA_DIR, "storj.json")

INDEX_PATH = os.path.join(APP_DIR, "index.html")
LOCALES_DIR = os.path.join(APP_DIR, "locales")
BUNDLED_PLUGINS_DIR = os.path.join(REPO_ROOT, "plugins")
AGENTS_DIR = os.path.join(APP_DIR, "agents")

MONITOR_VERSION = os.environ.get("MONITOR_VERSION", "1.2.0")


def refresh_from_env() -> None:
    """Relê DATA_DIR (útil em testes que alteram o ambiente)."""
    global DATA_DIR, CONFIG_DIR, PLUGINS_DIR, HISTORY_DIR
    global CONFIG_PATH, AUTH_PATH, AUDIT_LOG_PATH, TELEGRAM_PATH, TELEGRAM_STATE_PATH
    global REMOTE_AGENTS_PATH, REMOTE_NAS_PATH, TEMP_DAILY_PATH, CPU_TEMP_HISTORY_PATH
    global LAST_SCAN_PATH, FAVICON_DIR, STORJ_PATH
    DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", "/data"))
    CONFIG_DIR = os.path.join(DATA_DIR, "config")
    PLUGINS_DIR = os.path.join(DATA_DIR, "plugins")
    HISTORY_DIR = os.path.join(DATA_DIR, "history")
    CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
    AUTH_PATH = os.path.join(CONFIG_DIR, "auth.json")
    AUDIT_LOG_PATH = os.path.join(CONFIG_DIR, "auth_audit.log")
    TELEGRAM_PATH = os.path.join(CONFIG_DIR, "telegram.json")
    TELEGRAM_STATE_PATH = os.path.join(CONFIG_DIR, "telegram_state.json")
    REMOTE_AGENTS_PATH = os.path.join(CONFIG_DIR, "remote_agents.json")
    REMOTE_NAS_PATH = os.path.join(CONFIG_DIR, "remote_nas.json")
    TEMP_DAILY_PATH = os.path.join(HISTORY_DIR, "temp_daily.json")
    CPU_TEMP_HISTORY_PATH = os.path.join(HISTORY_DIR, "cpu_temp_history.json")
    LAST_SCAN_PATH = os.path.join(HISTORY_DIR, "last_scan.json")
    FAVICON_DIR = os.path.join(DATA_DIR, "favicons")
    STORJ_PATH = os.path.join(DATA_DIR, "storj.json")


def _write_json(path: str, obj, mode: int = 0o600) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _copy_if_missing(src: str, dst: str) -> None:
    if os.path.isfile(src) and not os.path.exists(dst):
        os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
        shutil.copy2(src, dst)


def bootstrap(data_dir: Optional[str] = None) -> str:
    """Cria pastas obrigatórias e arquivos iniciais. Retorna DATA_DIR absoluto."""
    if data_dir:
        os.environ["DATA_DIR"] = data_dir
    refresh_from_env()
    for d in (DATA_DIR, CONFIG_DIR, PLUGINS_DIR, HISTORY_DIR, FAVICON_DIR):
        os.makedirs(d, exist_ok=True)

    example = os.path.join(REPO_ROOT, "examples", "storj.example.json")
    if not os.path.exists(STORJ_PATH) and os.path.isfile(example):
        shutil.copy2(example, STORJ_PATH)

    bundled_storj = os.path.join(BUNDLED_PLUGINS_DIR, "storj.py")
    dest_plugin = os.path.join(PLUGINS_DIR, "storj.py")
    src_dir = os.path.join(BUNDLED_PLUGINS_DIR, "storj")
    dst_dir = os.path.join(PLUGINS_DIR, "storj")
    if os.path.isfile(bundled_storj) and not os.path.exists(dest_plugin):
        shutil.copy2(bundled_storj, dest_plugin)
    if os.path.isdir(src_dir):
        os.makedirs(dst_dir, exist_ok=True)
        for name in ("ui.html", "ui.css", "ui.js"):
            src = os.path.join(src_dir, name)
            dst = os.path.join(dst_dir, name)
            if os.path.isfile(src):
                shutil.copy2(src, dst)

    if not os.path.exists(CONFIG_PATH):
        from runtime_cfg import (
            DEFAULT_PLUGINS,
            MAX_PLUGIN_TABS_DEFAULT,
            SCAN_INTERVAL_MIN_DEFAULT,
        )
        _write_json(CONFIG_PATH, {
            "version": 3,
            "subnets": [],
            "extra_ports": [],
            "host_aliases": {},
            "port_labels": {},
            "ip_ranges": {},
            "truenas_keys": {},
            "device_links": {},
            "scan_interval_min": SCAN_INTERVAL_MIN_DEFAULT,
            "max_plugin_tabs": MAX_PLUGIN_TABS_DEFAULT,
            "plugins": [dict(x) for x in DEFAULT_PLUGINS],
            "monitored_devices": [],
        }, mode=0o644)
    else:
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception:
            cfg = None
        if isinstance(cfg, dict) and "plugins" not in cfg:
            from runtime_cfg import DEFAULT_PLUGINS, sanitize_plugins
            cfg["plugins"] = sanitize_plugins(None, fallback_env=True) or [dict(x) for x in DEFAULT_PLUGINS]
            if "scan_interval_min" not in cfg:
                cfg["scan_interval_min"] = 1
            if "max_plugin_tabs" not in cfg:
                cfg["max_plugin_tabs"] = 5
            if "monitored_devices" not in cfg:
                cfg["monitored_devices"] = []
            _write_json(CONFIG_PATH, cfg, mode=0o644)

    return DATA_DIR


def apply_to_server(mod) -> None:
    """Atualiza constantes de caminho no módulo server após bootstrap."""
    refresh_from_env()
    mapping = {
        "APP_DIR": APP_DIR,
        "DATA_DIR": DATA_DIR,
        "CONFIG_PATH": CONFIG_PATH,
        "LAST_SCAN_PATH": LAST_SCAN_PATH,
        "INDEX_PATH": INDEX_PATH,
        "AUTH_PATH": AUTH_PATH,
        "AUDIT_LOG_PATH": AUDIT_LOG_PATH,
        "TELEGRAM_PATH": TELEGRAM_PATH,
        "TELEGRAM_STATE_PATH": TELEGRAM_STATE_PATH,
        "TEMP_DAILY_PATH": TEMP_DAILY_PATH,
        "CPU_TEMP_HISTORY_PATH": CPU_TEMP_HISTORY_PATH,
        "FAVICON_DIR": FAVICON_DIR,
        "STORJ_ACCOUNTS_PATH": STORJ_PATH,
        "AGENTS_DIR": AGENTS_DIR,
        "MONITOR_VERSION": MONITOR_VERSION,
    }
    for k, v in mapping.items():
        setattr(mod, k, v)
