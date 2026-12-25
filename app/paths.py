# -*- coding: utf-8 -*-
"""Persistent paths for Monitor NAS.

All mutable files live under DATA_DIR (default /data):
  config/   — config.json, auth.json, remote_agents.json, ...
  telegram.json — Telegram bot credentials (never exported)
  plugins/  — .html plugins or .py (+ optional sibling .html)
  history/  — temp_daily.json, cpu_temp_history.json, last_scan.json
"""
from __future__ import annotations

import json
import os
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
TELEGRAM_PATH = os.path.join(DATA_DIR, "telegram.json")
TELEGRAM_STATE_PATH = os.path.join(CONFIG_DIR, "telegram_state.json")
REMOTE_AGENTS_PATH = os.path.join(CONFIG_DIR, "remote_agents.json")
REMOTE_NAS_PATH = os.path.join(CONFIG_DIR, "remote_nas.json")
PUSH_DESTINATIONS_PATH = os.path.join(CONFIG_DIR, "push_destinations.json")
TEMP_DAILY_PATH = os.path.join(HISTORY_DIR, "temp_daily.json")
CPU_TEMP_HISTORY_PATH = os.path.join(HISTORY_DIR, "cpu_temp_history.json")
LAST_SCAN_PATH = os.path.join(HISTORY_DIR, "last_scan.json")
FAVICON_DIR = os.path.join(DATA_DIR, "favicons")
PLUGINS_README_PATH = os.path.join(PLUGINS_DIR, "README.md")

INDEX_PATH = os.path.join(APP_DIR, "index.html")
LOCALES_DIR = os.path.join(APP_DIR, "locales")
BUNDLED_PLUGINS_DIR = os.path.join(REPO_ROOT, "plugins")
AGENTS_DIR = os.path.join(APP_DIR, "agents")

MONITOR_VERSION = os.environ.get("MONITOR_VERSION", "1.4.2")

PLUGINS_README = """# Monitor NAS plugins

Place plugin files in this folder (`/data/plugins`). Register each plugin in **Settings** as a Title + File pair. Accepted extensions: `.py` and `.html`. The panel loads at most **5** plugins.

## 1. Pure HTML (`.html`)

A single self-contained `.html` file. Put `<style>` and `<script>` inside the file. The contents are rendered in the plugin tab body, and `<script>` tags run when the tab is mounted.

Example `hello.html`:

```html
<style>
  .hello { padding: 16px; color: #e8effa; }
</style>
<div class="hello">
  <h2>Hello plugin</h2>
  <p id="helloMsg">Loaded.</p>
</div>
<script>
  document.getElementById("helloMsg").textContent = "Scripts in this HTML file run in the tab.";
</script>
```

Register it as Title `Hello` and File `hello.html`.

## 2. Python (`.py`) + optional HTML

Two files at most, sharing the same stem, for example `weather.py` + `weather.html`.

The `.py` file may expose:

- `setup(ctx)` — called on load (`ctx.data_dir`, `ctx.data_file("name.json")`, `ctx.log(...)`)
- `register_routes(router)` — HTTP routes under `/api/plugins/<id>/...` (authenticated)
- `frontend()` — optional; return `{"html": "..."}` with embedded `<style>` / `<script>`
- If `frontend()` is omitted or returns no HTML, the sibling `<stem>.html` is loaded automatically

Example `weather.py`:

```python
PLUGIN = {"id": "weather", "title": "Weather", "version": "1.0.0"}

def setup(ctx):
    ctx.log("weather plugin ready")

def register_routes(router):
    def ping(hctx):
        return {"ok": True, "plugin": "weather"}
    router.get("/ping", ping)  # GET /api/plugins/weather/ping
```

Example `weather.html`:

```html
<style>.wx { padding: 16px; }</style>
<div class="wx"><h2>Weather</h2><p>Sibling HTML for weather.py</p></div>
<script>console.log("weather tab mounted");</script>
```

Restart is not required after editing files; save Settings or wait for the next plugin reload after a configuration save.
"""


def refresh_from_env() -> None:
    """Re-read DATA_DIR (useful in tests that change the environment)."""
    global DATA_DIR, CONFIG_DIR, PLUGINS_DIR, HISTORY_DIR
    global CONFIG_PATH, AUTH_PATH, AUDIT_LOG_PATH, TELEGRAM_PATH, TELEGRAM_STATE_PATH
    global REMOTE_AGENTS_PATH, REMOTE_NAS_PATH, PUSH_DESTINATIONS_PATH
    global TEMP_DAILY_PATH, CPU_TEMP_HISTORY_PATH
    global LAST_SCAN_PATH, FAVICON_DIR, PLUGINS_README_PATH
    DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", "/data"))
    CONFIG_DIR = os.path.join(DATA_DIR, "config")
    PLUGINS_DIR = os.path.join(DATA_DIR, "plugins")
    HISTORY_DIR = os.path.join(DATA_DIR, "history")
    CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
    AUTH_PATH = os.path.join(CONFIG_DIR, "auth.json")
    AUDIT_LOG_PATH = os.path.join(CONFIG_DIR, "auth_audit.log")
    TELEGRAM_PATH = os.path.join(DATA_DIR, "telegram.json")
    TELEGRAM_STATE_PATH = os.path.join(CONFIG_DIR, "telegram_state.json")
    REMOTE_AGENTS_PATH = os.path.join(CONFIG_DIR, "remote_agents.json")
    REMOTE_NAS_PATH = os.path.join(CONFIG_DIR, "remote_nas.json")
    PUSH_DESTINATIONS_PATH = os.path.join(CONFIG_DIR, "push_destinations.json")
    TEMP_DAILY_PATH = os.path.join(HISTORY_DIR, "temp_daily.json")
    CPU_TEMP_HISTORY_PATH = os.path.join(HISTORY_DIR, "cpu_temp_history.json")
    LAST_SCAN_PATH = os.path.join(HISTORY_DIR, "last_scan.json")
    FAVICON_DIR = os.path.join(DATA_DIR, "favicons")
    PLUGINS_README_PATH = os.path.join(PLUGINS_DIR, "README.md")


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


def _write_text_if_missing(path: str, text: str) -> None:
    if os.path.exists(path):
        return
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def bootstrap(data_dir: Optional[str] = None) -> str:
    """Create required folders and initial files. Returns absolute DATA_DIR."""
    if data_dir:
        os.environ["DATA_DIR"] = data_dir
    refresh_from_env()
    for d in (DATA_DIR, CONFIG_DIR, PLUGINS_DIR, HISTORY_DIR, FAVICON_DIR):
        os.makedirs(d, exist_ok=True)

    _write_text_if_missing(PLUGINS_README_PATH, PLUGINS_README)

    if not os.path.exists(CONFIG_PATH):
        from runtime_cfg import (
            DEFAULT_PLUGINS,
            MAX_PLUGIN_TABS,
            SCAN_INTERVAL_MIN_DEFAULT,
            SERVERS_PER_ROW_DEFAULT,
        )
        _write_json(CONFIG_PATH, {
            "version": 4,
            "subnets": [],
            "extra_ports": [],
            "host_aliases": {},
            "port_labels": {},
            "ip_ranges": {},
            "servers": [],
            "truenas_keys": {},
            "device_links": {},
            "scan_interval_min": SCAN_INTERVAL_MIN_DEFAULT,
            "max_plugin_tabs": MAX_PLUGIN_TABS,
            "servers_per_row": SERVERS_PER_ROW_DEFAULT,
            "devices_per_row": 4,
            "plugins": [dict(x) for x in DEFAULT_PLUGINS],
            "monitored_devices": [],
            "push_destinations": [],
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
            cfg["max_plugin_tabs"] = 5
            if "monitored_devices" not in cfg:
                cfg["monitored_devices"] = []
            if "servers" not in cfg:
                cfg["servers"] = []
            if "servers_per_row" not in cfg:
                cfg["servers_per_row"] = 3
            if "devices_per_row" not in cfg:
                cfg["devices_per_row"] = 4
            _write_json(CONFIG_PATH, cfg, mode=0o644)

    _migrate_telegram_path()
    return DATA_DIR


def _migrate_telegram_path() -> None:
    """Move legacy /data/config/telegram.json to /data/telegram.json."""
    legacy = os.path.join(CONFIG_DIR, "telegram.json")
    if os.path.isfile(TELEGRAM_PATH) or not os.path.isfile(legacy):
        return
    try:
        os.replace(legacy, TELEGRAM_PATH)
        os.chmod(TELEGRAM_PATH, 0o600)
    except OSError:
        try:
            with open(legacy, "r", encoding="utf-8") as src:
                data = src.read()
            with open(TELEGRAM_PATH, "w", encoding="utf-8") as dst:
                dst.write(data)
            os.chmod(TELEGRAM_PATH, 0o600)
        except OSError:
            pass


def apply_to_server(mod) -> None:
    """Update path constants on the server module after bootstrap."""
    refresh_from_env()
    mapping = {
        "APP_DIR": APP_DIR,
        "DATA_DIR": DATA_DIR,
        "CONFIG_DIR": CONFIG_DIR,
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
        "AGENTS_DIR": AGENTS_DIR,
        "MONITOR_VERSION": MONITOR_VERSION,
        "PUSH_DESTINATIONS_PATH": PUSH_DESTINATIONS_PATH,
    }
    for k, v in mapping.items():
        setattr(mod, k, v)
