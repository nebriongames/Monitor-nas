# -*- coding: utf-8 -*-
"""Constantes e normalização da configuração 1.2.0 do Monitor NAS."""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Dict, List, Optional

SCAN_INTERVAL_MIN_DEFAULT = 1
SCAN_INTERVAL_MIN_MIN = 1
SCAN_INTERVAL_MIN_MAX = 1000

MAX_PLUGIN_TABS_DEFAULT = 5
MAX_PLUGIN_TABS_MIN = 1
MAX_PLUGIN_TABS_MAX = 10

DEFAULT_PLUGIN_TITLE = "Contas Storj"
DEFAULT_PLUGIN_FILE = "storj.py"
DEFAULT_PLUGINS = [{"title": DEFAULT_PLUGIN_TITLE, "file": DEFAULT_PLUGIN_FILE}]

_PLUGIN_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.py$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")


def clamp_int(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = default
    if n < lo:
        return lo
    if n > hi:
        return hi
    return n


def clamp_scan_interval_min(value: Any) -> int:
    return clamp_int(value, SCAN_INTERVAL_MIN_DEFAULT, SCAN_INTERVAL_MIN_MIN, SCAN_INTERVAL_MIN_MAX)


def clamp_max_plugin_tabs(value: Any) -> int:
    return clamp_int(value, MAX_PLUGIN_TABS_DEFAULT, MAX_PLUGIN_TABS_MIN, MAX_PLUGIN_TABS_MAX)


def resolve_role(environ: Optional[dict] = None) -> str:
    env = environ if environ is not None else os.environ
    raw = (env.get("ROLE") or env.get("MODE") or "central").strip().lower()
    if raw in ("host", "central", "panel", "server"):
        return "central"
    if raw in ("external", "remote", "push", "externo"):
        return "externo"
    if raw in ("local", "agent", "peer"):
        return "peer"
    return raw


def derive_node_id(environ: Optional[dict] = None, fallback_ip: str = "") -> str:
    env = environ if environ is not None else os.environ
    legacy = (env.get("NODE_ID") or env.get("NAS_ID") or "").strip()
    if legacy:
        return legacy
    ip = (env.get("NODE_IP") or env.get("LOCAL_IP") or fallback_ip or "").strip()
    if ip:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", ip).strip("-")
        if safe:
            return "nas-" + safe
    return "nas-peer"


def derive_node_name(environ: Optional[dict] = None, node_id: str = "") -> str:
    env = environ if environ is not None else os.environ
    name = (env.get("NODE_NAME") or env.get("NAS_NAME") or "").strip()
    if name:
        return name
    return node_id or derive_node_id(env)


def sanitize_plugin_file(name: Any) -> Optional[str]:
    raw = os.path.basename(str(name or "").strip())
    if not raw or not _PLUGIN_FILE_RE.match(raw):
        return None
    return raw


def sanitize_plugin_entry(item: Any) -> Optional[Dict[str, str]]:
    if isinstance(item, str):
        if "=" in item:
            title, _, fname = item.partition("=")
        elif ":" in item and item.lower().endswith(".py"):
            title, _, fname = item.partition(":")
        else:
            fname = item
            title = os.path.splitext(os.path.basename(fname))[0]
        item = {"title": title, "file": fname}
    if not isinstance(item, dict):
        return None
    fname = sanitize_plugin_file(item.get("file") or item.get("arquivo") or item.get("Arquivo"))
    if not fname:
        return None
    title = str(item.get("title") or item.get("titulo") or item.get("Título") or "").strip()[:80]
    if not title:
        title = os.path.splitext(fname)[0]
    return {"title": title, "file": fname}


def parse_plugins_env(value: Optional[str]) -> List[Dict[str, str]]:
    out = []
    seen = set()
    if not value:
        return out
    for part in re.split(r"[,;\n]+", str(value)):
        entry = sanitize_plugin_entry(part.strip())
        if not entry or entry["file"] in seen:
            continue
        seen.add(entry["file"])
        out.append(entry)
    return out


def sanitize_plugins(raw: Any, fallback_env: bool = True) -> List[Dict[str, str]]:
    items: List[Any] = []
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, str):
        items = parse_plugins_env(raw)
    elif raw in (None, "") and fallback_env:
        env_list = parse_plugins_env(os.environ.get("PLUGINS"))
        if env_list:
            return env_list
        return [dict(x) for x in DEFAULT_PLUGINS]
    out = []
    seen = set()
    for item in items:
        entry = sanitize_plugin_entry(item)
        if not entry or entry["file"] in seen:
            continue
        seen.add(entry["file"])
        out.append(entry)
    return out


def sanitize_monitored_devices(raw: Any) -> List[str]:
    out = []
    seen = set()
    if isinstance(raw, str):
        raw = re.split(r"[,;\s]+", raw)
    if not isinstance(raw, list):
        return out
    for item in raw:
        ip = str(item.get("ip") if isinstance(item, dict) else item or "").strip()
        try:
            addr = ipaddress.ip_address(ip)
            if addr.version != 4:
                continue
            ip = str(addr)
        except Exception:
            continue
        if ip in seen:
            continue
        seen.add(ip)
        out.append(ip)
    return out


def valid_username(name: Any) -> Optional[str]:
    raw = str(name or "").strip()
    if not _USERNAME_RE.match(raw):
        return None
    return raw


def exportable_config(cfg: dict) -> dict:
    """Cópia do config.json sem credenciais de API Key."""
    out = dict(cfg or {})
    tk = {}
    raw = out.get("truenas_keys") if isinstance(out.get("truenas_keys"), dict) else {}
    for ip, rec in raw.items():
        if not isinstance(rec, dict):
            continue
        tk[str(ip)] = {
            "configured": bool(rec.get("key")),
            "scheme": rec.get("scheme") or "https",
            "port": rec.get("port") or 443,
        }
    out["truenas_keys"] = tk
    out.pop("auth", None)
    out.pop("telegram", None)
    return out
