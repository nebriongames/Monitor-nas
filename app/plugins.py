# -*- coding: utf-8 -*-
"""Monitor NAS plugin loader.

Plugins live in ${DATA_DIR}/plugins/ and are registered as Title + File pairs.

Supported formats:
  1. Pure HTML (.html): a single self-contained file rendered in the plugin tab.
  2. Python (.py) with optional sibling HTML (.html):
       setup(ctx), register_routes(router), optional frontend().
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import threading
import traceback
from typing import Any, Callable, Dict, List, Optional

from paths import BUNDLED_PLUGINS_DIR, PLUGINS_DIR, DATA_DIR
from runtime_cfg import MAX_PLUGIN_TABS, clamp_max_plugin_tabs, sanitize_plugins


def _split_csv(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [x.strip().lower() for x in str(value).split(",") if x.strip()]


def _read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


class PluginRouter:
    def __init__(self, plugin_id: str):
        self.plugin_id = plugin_id
        self.routes: Dict[tuple, Callable] = {}

    def add(self, method: str, path: str, handler: Callable) -> None:
        p = path if path.startswith("/") else "/" + path
        self.routes[(method.upper(), p.rstrip("/") or "/")] = handler

    def get(self, path: str, handler: Callable) -> None:
        self.add("GET", path, handler)

    def post(self, path: str, handler: Callable) -> None:
        self.add("POST", path, handler)


class PluginContext:
    def __init__(self, data_dir: str, plugin_id: str, log: Callable):
        self.data_dir = data_dir
        self.plugin_id = plugin_id
        self.log = log
        self.config_dir = os.path.join(data_dir, "config")
        self.plugins_dir = os.path.join(data_dir, "plugins")

    def data_file(self, name: str) -> str:
        return os.path.join(self.data_dir, name)


class HtmlPluginModule:
    """Stand-in module for a pure .html plugin."""

    def __init__(self, plugin_id: str, title: str, html: str, source: str):
        self.PLUGIN = {
            "id": plugin_id,
            "title": title,
            "icon": "",
            "version": "1.0.0",
            "order": 100,
            "file": os.path.basename(source),
        }
        self._html = html
        self._source = source

    def frontend(self):
        return {"html": self._html, "css": "", "js": ""}


class LoadedPlugin:
    def __init__(self, meta: dict, module, router: PluginRouter, source: str):
        self.meta = meta
        self.module = module
        self.router = router
        self.source = source

    @property
    def id(self) -> str:
        return str(self.meta.get("id") or "")

    def frontend_payload(self) -> dict:
        fe: Dict[str, Any] = {}
        if hasattr(self.module, "frontend"):
            try:
                fe = self.module.frontend() or {}
            except Exception:
                fe = {}
        if not isinstance(fe, dict):
            fe = {}
        html = fe.get("html") or ""
        sibling = os.path.splitext(self.source)[0] + ".html"
        if (not html) and os.path.isfile(sibling):
            try:
                html = _read_text(sibling)
            except Exception:
                html = ""
        return {
            "html": html,
            "css": fe.get("css") or "",
            "js": fe.get("js") or "",
        }

    def public(self) -> dict:
        fe = self.frontend_payload()
        return {
            "id": self.id,
            "title": self.meta.get("title") or self.id,
            "icon": self.meta.get("icon") or "",
            "version": self.meta.get("version") or "0",
            "order": int(self.meta.get("order") or 100),
            "has_ui": bool(fe.get("html") or fe.get("js") or fe.get("css")),
            "file": self.meta.get("file") or os.path.basename(self.source),
        }


class PluginManager:
    def __init__(self, data_dir: Optional[str] = None, log: Optional[Callable] = None):
        self.data_dir = data_dir or DATA_DIR
        self.log = log or (lambda *a: print(*a, flush=True))
        self.plugins: Dict[str, LoadedPlugin] = {}
        self._lock = threading.RLock()

    def _enabled(self, pid: str) -> bool:
        enabled = _split_csv(os.environ.get("ENABLED_PLUGINS"))
        disabled = _split_csv(os.environ.get("DISABLED_PLUGINS"))
        if pid in disabled:
            return False
        if enabled and pid not in enabled:
            return False
        return True

    def _registered(self) -> List[dict]:
        cfg_path = os.path.join(self.data_dir, "config", "config.json")
        raw = None
        try:
            if os.path.isfile(cfg_path):
                with open(cfg_path, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                if isinstance(cfg, dict) and "plugins" in cfg:
                    raw = cfg.get("plugins")
        except Exception:
            raw = None
        return sanitize_plugins(raw, fallback_env=True)

    def _resolve_path(self, filename: str) -> Optional[str]:
        plugins_dir = os.path.join(self.data_dir, "plugins")
        candidates = [
            os.path.join(plugins_dir, filename),
            os.path.join(BUNDLED_PLUGINS_DIR, filename),
        ]
        lower = filename.lower()
        if lower.endswith(".py"):
            stem = filename[:-3]
            candidates.extend([
                os.path.join(plugins_dir, stem, "plugin.py"),
                os.path.join(plugins_dir, stem, "__init__.py"),
                os.path.join(BUNDLED_PLUGINS_DIR, stem, "plugin.py"),
                os.path.join(BUNDLED_PLUGINS_DIR, stem, "__init__.py"),
            ])
        for path in candidates:
            if os.path.isfile(path):
                return path
        return None

    def _candidates(self) -> List[tuple]:
        found = []
        seen = set()
        for entry in self._registered():
            path = self._resolve_path(entry["file"])
            if not path:
                self.log("registered plugin not found:", entry["file"])
                continue
            key = entry["file"].lower()
            if key in seen:
                continue
            seen.add(key)
            found.append((path, entry))
        return found

    def _load_module(self, path: str):
        mod_name = "monitor_plugin_" + os.path.splitext(os.path.basename(path))[0].replace("-", "_")
        if os.path.basename(path) in ("plugin.py", "__init__.py"):
            mod_name = "monitor_plugin_" + os.path.basename(os.path.dirname(path)).replace("-", "_")
        spec = importlib.util.spec_from_file_location(mod_name, path)
        if spec is None or spec.loader is None:
            raise ImportError("could not load %s" % path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        return mod

    def _plugin_id_from_file(self, filename: str, fallback: str = "") -> str:
        stem = os.path.splitext(os.path.basename(filename or fallback))[0]
        pid = "".join(ch.lower() if ch.isalnum() else "-" for ch in stem).strip("-")
        return pid or "plugin"

    def discover(self) -> List[LoadedPlugin]:
        loaded = []
        for path, entry in self._candidates():
            try:
                lower = path.lower()
                if lower.endswith(".html"):
                    html = _read_text(path)
                    pid = self._plugin_id_from_file(entry.get("file") or path)
                    title = entry.get("title") or pid
                    mod = HtmlPluginModule(pid, title, html, path)
                    meta = dict(mod.PLUGIN)
                    meta["title"] = title
                    meta["file"] = entry.get("file") or os.path.basename(path)
                    if not self._enabled(pid):
                        continue
                    router = PluginRouter(pid)
                    lp = LoadedPlugin(meta, mod, router, path)
                    loaded.append(lp)
                    continue
                mod = self._load_module(path)
                meta = getattr(mod, "PLUGIN", None)
                if not isinstance(meta, dict) or not meta.get("id"):
                    pid = self._plugin_id_from_file(entry.get("file") or path)
                    meta = {"id": pid, "title": entry.get("title") or pid, "version": "1.0.0", "order": 100}
                meta = dict(meta)
                if entry.get("title"):
                    meta["title"] = entry["title"]
                meta["file"] = entry.get("file") or os.path.basename(path)
                pid = str(meta["id"]).strip().lower()
                if not self._enabled(pid):
                    continue
                router = PluginRouter(pid)
                ctx = PluginContext(self.data_dir, pid, self.log)
                if hasattr(mod, "setup"):
                    mod.setup(ctx)
                if hasattr(mod, "register_routes"):
                    mod.register_routes(router)
                lp = LoadedPlugin(meta, mod, router, path)
                loaded.append(lp)
            except Exception as e:
                self.log("failed to load plugin", path, type(e).__name__, str(e)[:120])
                traceback.print_exc()
        loaded.sort(key=lambda p: (int(p.meta.get("order") or 100), p.id))
        with self._lock:
            self.plugins = {p.id: p for p in loaded}
        for p in loaded:
            if hasattr(p.module, "background"):
                ctx = PluginContext(self.data_dir, p.id, self.log)
                threading.Thread(target=self._run_bg, args=(p, ctx), daemon=True).start()
        return loaded

    def _run_bg(self, plugin: LoadedPlugin, ctx: PluginContext) -> None:
        try:
            plugin.module.background(ctx)
        except Exception as e:
            self.log("plugin background", plugin.id, type(e).__name__)

    def _max_tabs_from_config(self) -> int:
        return MAX_PLUGIN_TABS

    def list_public(self, max_tabs: Optional[int] = None) -> dict:
        limit = clamp_max_plugin_tabs(max_tabs if max_tabs is not None else self._max_tabs_from_config())
        with self._lock:
            items = [p.public() for p in sorted(self.plugins.values(), key=lambda x: (int(x.meta.get("order") or 100), x.id))]
        return {
            "ok": True,
            "max_tabs": limit,
            "tabs": items[:limit],
            "overflow": items[limit:],
            "plugins": items,
        }

    def frontend(self, plugin_id: str) -> Optional[dict]:
        with self._lock:
            p = self.plugins.get(plugin_id)
        if not p:
            return None
        try:
            return p.frontend_payload()
        except Exception:
            return None

    def dispatch(self, method: str, path: str, handler_ctx) -> Optional[Any]:
        """Full path like /api/plugins/example/hello."""
        prefix = "/api/plugins/"
        if not path.startswith(prefix):
            return None
        rest = path[len(prefix):]
        pid, _, sub = rest.partition("/")
        pid = pid.strip().lower()
        sub = "/" + sub if sub else "/"
        sub = sub.rstrip("/") or "/"
        with self._lock:
            plugin = self.plugins.get(pid)
        if not plugin:
            return {"_status": 404, "ok": False, "error": "plugin not found"}
        fn = plugin.router.routes.get((method.upper(), sub))
        if not fn:
            return {"_status": 404, "ok": False, "error": "plugin route not found"}
        return fn(handler_ctx)


_MANAGER: Optional[PluginManager] = None


def get_manager() -> PluginManager:
    global _MANAGER
    if _MANAGER is None:
        _MANAGER = PluginManager()
    return _MANAGER


def reset_manager() -> None:
    global _MANAGER
    _MANAGER = None
