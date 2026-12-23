# -*- coding: utf-8 -*-
"""Sistema de plugins do Monitor NAS.

Descobre arquivos .py ou pastas em ${DATA_DIR}/plugins/ (e plugins embutidos).
Interface esperada em cada plugin:

    PLUGIN = {
        "id": "storj",
        "title": "Contas Storj",
        "icon": "<svg ...>",
        "version": "1.0.0",
        "order": 10,
    }

    def setup(ctx): ...
    def register_routes(router): ...
    def background(ctx): ...          # opcional
    def frontend():                   # opcional: {"html": "...", "js": "...", "css": "..."}
"""
from __future__ import annotations

import importlib.util
import os
import sys
import threading
import traceback
from typing import Any, Callable, Dict, List, Optional

from paths import BUNDLED_PLUGINS_DIR, PLUGINS_DIR, DATA_DIR


def _split_csv(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [x.strip().lower() for x in str(value).split(",") if x.strip()]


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


class LoadedPlugin:
    def __init__(self, meta: dict, module, router: PluginRouter, source: str):
        self.meta = meta
        self.module = module
        self.router = router
        self.source = source

    @property
    def id(self) -> str:
        return str(self.meta.get("id") or "")

    def public(self) -> dict:
        fe = {}
        if hasattr(self.module, "frontend"):
            try:
                fe = self.module.frontend() or {}
            except Exception:
                fe = {}
        return {
            "id": self.id,
            "title": self.meta.get("title") or self.id,
            "icon": self.meta.get("icon") or "",
            "version": self.meta.get("version") or "0",
            "order": int(self.meta.get("order") or 100),
            "has_ui": bool(fe.get("html") or fe.get("js") or fe.get("css")),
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
        if pid == "storj":
            flag = (os.environ.get("ENABLE_STORJ_PLUGIN", "true") or "true").strip().lower()
            if flag in ("0", "false", "no", "off"):
                return False
        return True

    def _candidates(self) -> List[str]:
        found = []
        dirs = []
        plugins_dir = os.path.join(self.data_dir, "plugins")
        if os.path.isdir(plugins_dir):
            dirs.append(plugins_dir)
        if os.path.isdir(BUNDLED_PLUGINS_DIR) and BUNDLED_PLUGINS_DIR not in dirs:
            dirs.append(BUNDLED_PLUGINS_DIR)
        seen = set()
        for d in dirs:
            try:
                names = sorted(os.listdir(d))
            except OSError:
                continue
            for name in names:
                if name.startswith("_") or name.startswith("."):
                    continue
                path = os.path.join(d, name)
                key = None
                if os.path.isfile(path) and name.endswith(".py"):
                    key = name[:-3].lower()
                elif os.path.isdir(path) and (
                    os.path.isfile(os.path.join(path, "plugin.py"))
                    or os.path.isfile(os.path.join(path, "__init__.py"))
                ):
                    key = name.lower()
                    path = os.path.join(path, "plugin.py") if os.path.isfile(os.path.join(path, "plugin.py")) else os.path.join(path, "__init__.py")
                else:
                    continue
                if key in seen:
                    continue
                seen.add(key)
                found.append(path)
        return found

    def _load_module(self, path: str):
        mod_name = "monitor_plugin_" + os.path.splitext(os.path.basename(path))[0].replace("-", "_")
        if os.path.basename(path) in ("plugin.py", "__init__.py"):
            mod_name = "monitor_plugin_" + os.path.basename(os.path.dirname(path)).replace("-", "_")
        spec = importlib.util.spec_from_file_location(mod_name, path)
        if spec is None or spec.loader is None:
            raise ImportError("não foi possível carregar %s" % path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        return mod

    def discover(self) -> List[LoadedPlugin]:
        loaded = []
        for path in self._candidates():
            try:
                mod = self._load_module(path)
                meta = getattr(mod, "PLUGIN", None)
                if not isinstance(meta, dict) or not meta.get("id"):
                    self.log("plugin ignorado (PLUGIN.id ausente):", path)
                    continue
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
                self.log("falha ao carregar plugin", path, type(e).__name__, str(e)[:120])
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

    def list_public(self, max_tabs: Optional[int] = None) -> dict:
        try:
            limit = int(max_tabs if max_tabs is not None else os.environ.get("MAX_PLUGIN_TABS", "4"))
        except Exception:
            limit = 4
        limit = max(0, limit)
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
        if not p or not hasattr(p.module, "frontend"):
            return None
        try:
            return p.module.frontend() or {}
        except Exception:
            return None

    def dispatch(self, method: str, path: str, handler_ctx) -> Optional[Any]:
        """path completo tipo /api/plugins/storj/nodes."""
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
            return {"_status": 404, "ok": False, "error": "plugin não encontrado"}
        fn = plugin.router.routes.get((method.upper(), sub))
        if not fn:
            return {"_status": 404, "ok": False, "error": "rota do plugin não encontrada"}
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
