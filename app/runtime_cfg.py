# -*- coding: utf-8 -*-
"""Constants and config normalization for Monitor NAS 1.4.2."""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Dict, List, Optional, Tuple

SCAN_INTERVAL_MIN_DEFAULT = 1
SCAN_INTERVAL_MIN_MIN = 1
SCAN_INTERVAL_MIN_MAX = 120

MAX_PLUGIN_TABS = 5
MAX_PLUGIN_TABS_DEFAULT = 5
MAX_PLUGIN_TABS_MIN = 5
MAX_PLUGIN_TABS_MAX = 5

SERVERS_PER_ROW_DEFAULT = 3
SERVERS_PER_ROW_MIN = 1
SERVERS_PER_ROW_MAX = 3

DEVICES_PER_ROW_DEFAULT = 4
DEVICES_PER_ROW_MIN = 1
DEVICES_PER_ROW_MAX = 6

DEFAULT_SERVER_NAME = "Server"
DEFAULT_PLUGINS: List[Dict[str, str]] = []

PORTS_SPEC_MAX = 2000

_PLUGIN_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.(py|html)$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_PORT_TOKEN_RE = re.compile(
    r"^(\d{1,5})(?:\s*(?:-|–|—|a|até|to)\s*(\d{1,5}))?$",
    re.I,
)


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


def clamp_max_plugin_tabs(value: Any = None) -> int:
    return MAX_PLUGIN_TABS


def clamp_servers_per_row(value: Any) -> int:
    return clamp_int(value, SERVERS_PER_ROW_DEFAULT, SERVERS_PER_ROW_MIN, SERVERS_PER_ROW_MAX)


def clamp_devices_per_row(value: Any) -> int:
    return clamp_int(value, DEVICES_PER_ROW_DEFAULT, DEVICES_PER_ROW_MIN, DEVICES_PER_ROW_MAX)


def resolve_role(environ: Optional[dict] = None) -> str:
    """Legacy ROLE/MODE is accepted silently; every install runs the full panel."""
    env = environ if environ is not None else os.environ
    raw = (env.get("ROLE") or env.get("MODE") or "central").strip().lower()
    if raw in ("host", "central", "panel", "server", ""):
        return "central"
    if raw in ("external", "remote", "push", "externo"):
        return "externo"
    if raw in ("local", "agent", "peer"):
        return "peer"
    return "central"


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
    return "nas-local"


def derive_node_name(environ: Optional[dict] = None, node_id: str = "", fallback_ip: str = "") -> str:
    env = environ if environ is not None else os.environ
    name = (env.get("NODE_NAME") or env.get("NAS_NAME") or "").strip()
    if name:
        return name
    return DEFAULT_SERVER_NAME


def parse_ports_spec(value: Any, allow_empty: bool = True) -> Tuple[str, List[int]]:
    """Parse mixed ports and ranges: '9700-9799, 11500, 10450, 21000-21010'.

    Returns (normalized_spec, sorted unique ports).
    """
    if value in (None, ""):
        if allow_empty:
            return "", []
        raise ValueError("Ports / Ranges is required.")
    if isinstance(value, (list, tuple)):
        tokens = []
        for item in value:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                tokens.append("%s-%s" % (item[0], item[1]))
            else:
                tokens.append(str(item))
        raw = ", ".join(tokens)
    elif isinstance(value, dict):
        if "ports" in value:
            return parse_ports_spec(value.get("ports"), allow_empty=allow_empty)
        if "start" in value and "end" in value:
            return parse_ports_spec("%s-%s" % (value.get("start"), value.get("end")), allow_empty=allow_empty)
        raw = str(value)
    else:
        raw = str(value)
    raw = raw.strip()
    if not raw:
        if allow_empty:
            return "", []
        raise ValueError("Ports / Ranges is required.")
    ports: List[int] = []
    seen = set()
    normalized_parts: List[str] = []
    for part in re.split(r"[,;]+", raw):
        token = part.strip()
        if not token:
            continue
        m = _PORT_TOKEN_RE.match(token)
        if not m:
            raise ValueError("Invalid Ports / Ranges: %s (use 9700-9799, 11500)" % token)
        a = int(m.group(1))
        b = int(m.group(2) or m.group(1))
        if not (1 <= a <= 65535 and 1 <= b <= 65535):
            raise ValueError("Port out of range 1-65535: %s" % token)
        if a > b:
            a, b = b, a
        if (b - a) > PORTS_SPEC_MAX:
            raise ValueError("Range too large (max %d ports): %s" % (PORTS_SPEC_MAX, token))
        if a == b:
            normalized_parts.append(str(a))
        else:
            normalized_parts.append("%d-%d" % (a, b))
        for p in range(a, b + 1):
            if p not in seen:
                seen.add(p)
                ports.append(p)
                if len(ports) > PORTS_SPEC_MAX:
                    raise ValueError("Too many ports (max %d)." % PORTS_SPEC_MAX)
    ports.sort()
    return ", ".join(normalized_parts), ports


def ports_to_span(ports: List[int]) -> Optional[List[int]]:
    if not ports:
        return None
    return [int(min(ports)), int(max(ports))]


def sanitize_ipv4(value: Any) -> Optional[str]:
    raw = str(value or "").strip()
    try:
        addr = ipaddress.ip_address(raw)
        if addr.version != 4:
            return None
        return str(addr)
    except Exception:
        return None


def sanitize_server_entry(item: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(item, dict):
        return None
    ip = sanitize_ipv4(item.get("ip") or item.get("host"))
    if not ip:
        return None
    name = str(item.get("name") or item.get("title") or item.get("alias") or "").strip()[:80]
    if not name:
        name = DEFAULT_SERVER_NAME if item.get("local") else ip
    ports_raw = item.get("ports")
    if ports_raw in (None, "") and item.get("range"):
        ports_raw = item.get("range")
    try:
        spec, ports = parse_ports_spec(ports_raw, allow_empty=True)
    except ValueError:
        spec, ports = "", []
    return {
        "name": name,
        "ip": ip,
        "ports": spec,
        "port_list": ports,
        "local": bool(item.get("local")),
    }


def sanitize_servers(raw: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    if not isinstance(raw, list):
        return out
    for item in raw:
        entry = sanitize_server_entry(item)
        if not entry or entry["ip"] in seen:
            continue
        seen.add(entry["ip"])
        out.append(entry)
    return out


def servers_from_legacy_ranges(ip_ranges: Any, aliases: Optional[dict] = None) -> List[Dict[str, Any]]:
    aliases = aliases or {}
    out = []
    if not isinstance(ip_ranges, dict):
        return out
    for ip, rng in ip_ranges.items():
        ip_ok = sanitize_ipv4(ip)
        if not ip_ok:
            continue
        ports = ""
        if isinstance(rng, (list, tuple)) and len(rng) >= 2:
            ports = "%s-%s" % (rng[0], rng[1])
        elif isinstance(rng, str):
            ports = rng
        name = str(aliases.get(ip_ok) or aliases.get(ip) or ip_ok)
        entry = sanitize_server_entry({"name": name, "ip": ip_ok, "ports": ports})
        if entry:
            out.append(entry)
    return out


def derive_ip_maps(servers: List[Dict[str, Any]]) -> Tuple[Dict[str, List[int]], Dict[str, List[int]]]:
    ranges: Dict[str, List[int]] = {}
    port_map: Dict[str, List[int]] = {}
    for s in servers:
        ip = s.get("ip")
        ports = list(s.get("port_list") or [])
        if not ip:
            continue
        port_map[ip] = ports
        span = ports_to_span(ports)
        if span:
            ranges[ip] = span
        else:
            ranges[ip] = []
    return ranges, port_map


def public_servers(servers: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for s in servers:
        out.append({
            "name": s.get("name") or DEFAULT_SERVER_NAME,
            "ip": s.get("ip"),
            "ports": s.get("ports") or "",
            "local": bool(s.get("local")),
        })
    return out


def sanitize_plugin_file(name: Any) -> Optional[str]:
    raw = os.path.basename(str(name or "").strip())
    if not raw or not _PLUGIN_FILE_RE.match(raw):
        return None
    return raw


def sanitize_plugin_entry(item: Any) -> Optional[Dict[str, str]]:
    if isinstance(item, str):
        if "=" in item:
            title, _, fname = item.partition("=")
        elif ":" in item and (item.lower().endswith(".py") or item.lower().endswith(".html")):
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
        if len(out) >= MAX_PLUGIN_TABS:
            break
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
            return env_list[:MAX_PLUGIN_TABS]
        return [dict(x) for x in DEFAULT_PLUGINS]
    out = []
    seen = set()
    for item in items:
        entry = sanitize_plugin_entry(item)
        if not entry or entry["file"] in seen:
            continue
        seen.add(entry["file"])
        out.append(entry)
        if len(out) >= MAX_PLUGIN_TABS:
            break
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


def sanitize_push_destination(item: Any) -> Optional[Dict[str, str]]:
    if not isinstance(item, dict):
        return None
    url = str(item.get("url") or item.get("destination") or item.get("ip") or "").strip()
    key = str(item.get("agent_key") or item.get("key") or item.get("token") or "").strip()
    if not url or not key:
        return None
    if len(url) > 300 or len(key) > 256:
        return None
    try:
        url = normalize_mesh_target(url)
    except ValueError:
        return None
    name = str(item.get("name") or "").strip()[:80]
    dest_id = str(item.get("id") or "").strip()[:40]
    return {"id": dest_id, "name": name, "url": url, "agent_key": key}


def current_listen_port(default: int = 9184) -> int:
    try:
        n = int(os.environ.get("PORT") or default)
        if 1 <= n <= 65535:
            return n
    except (TypeError, ValueError):
        pass
    return default


def display_mesh_url(url: str) -> str:
    """UI-facing destination: never include /api/remote/push."""
    raw = str(url or "").strip().rstrip("/")
    suffix = "/api/remote/push"
    while raw.lower().endswith(suffix):
        raw = raw[: -len(suffix)].rstrip("/")
    return raw


def normalize_mesh_target(url: str, default_port: Optional[int] = None) -> str:
    """Normalize a mesh destination to a full /api/remote/push URL.

    Accepts raw IP, IP:port, WireGuard IP, domain, or a full URL.
    Never produces //api/remote/push.
    """
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("Destination URL/IP is required.")
    port = int(default_port or current_listen_port())
    raw = raw.replace("\\", "/").strip()
    # Drop any repeated push suffix and trailing slashes before re-appending.
    lowered = raw.lower()
    suffix = "/api/remote/push"
    while True:
        trimmed = raw.rstrip("/")
        if trimmed.lower().endswith(suffix):
            raw = trimmed[: -len(suffix)]
            continue
        raw = trimmed
        break
    if not raw:
        raise ValueError("Destination URL/IP is required.")

    if "://" not in raw:
        hostport = raw.split("/", 1)[0]
        host = hostport
        explicit_port = None
        if hostport.startswith("[") and "]" in hostport:
            host = hostport
        elif hostport.count(":") == 1:
            host, _, port_s = hostport.partition(":")
            if port_s.isdigit():
                explicit_port = int(port_s)
        ip_ok = sanitize_ipv4(host)
        if ip_ok:
            use_port = explicit_port or port
            raw = "http://%s:%d" % (ip_ok, use_port)
        else:
            if explicit_port:
                raw = "https://%s:%d" % (host, explicit_port)
            else:
                raw = "https://%s" % hostport
    else:
        # Keep scheme/host; if it is a bare IP URL without a port, use the listen port.
        try:
            from urllib.parse import urlsplit, urlunsplit
            parts = urlsplit(raw)
            host = parts.hostname or ""
            ip_ok = sanitize_ipv4(host)
            if ip_ok and parts.port is None and (parts.scheme or "").lower() == "http":
                netloc = "%s:%d" % (ip_ok, port)
                raw = urlunsplit((parts.scheme, netloc, "", "", ""))
            else:
                raw = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        except Exception:
            raw = raw.rstrip("/")

    raw = raw.rstrip("/")
    while "//api/remote/push" in raw:
        raw = raw.replace("//api/remote/push", "/api/remote/push")
    if raw.lower().endswith(suffix):
        return raw
    return raw + suffix


def normalize_push_url(url: str, default_port: int = 9184) -> str:
    return normalize_mesh_target(url, default_port=default_port)


def mesh_unregister_url(url: str, default_port: Optional[int] = None) -> str:
    push = normalize_mesh_target(url, default_port=default_port)
    if push.endswith("/api/remote/push"):
        return push[: -len("/api/remote/push")] + "/api/remote/unregister"
    return push.rstrip("/") + "/api/remote/unregister"


def mesh_api_url(url: str, path: str, default_port: Optional[int] = None) -> str:
    push = normalize_mesh_target(url, default_port=default_port)
    base = push[: -len("/api/remote/push")] if push.endswith("/api/remote/push") else push.rstrip("/")
    suffix = path if str(path).startswith("/") else ("/" + str(path))
    return base + suffix


def sanitize_push_destinations(raw: Any) -> List[Dict[str, str]]:
    out = []
    seen = set()
    if not isinstance(raw, list):
        return out
    for i, item in enumerate(raw):
        entry = sanitize_push_destination(item)
        if not entry:
            continue
        key = display_mesh_url(entry["url"]).lower()
        if key in seen:
            continue
        seen.add(key)
        if not entry["id"]:
            entry["id"] = "dst-%d" % (i + 1)
        out.append(entry)
        if len(out) >= 32:
            break
    return out


def valid_username(name: Any) -> Optional[str]:
    raw = str(name or "").strip()
    if not _USERNAME_RE.match(raw):
        return None
    return raw


def exportable_config(cfg: dict) -> dict:
    """Copy of config.json without API key secrets."""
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
    dests = []
    for d in sanitize_push_destinations(out.get("push_destinations")):
        dests.append({
            "id": d["id"],
            "name": d.get("name") or "",
            "url": display_mesh_url(d["url"]),
            "agent_key_configured": True,
        })
    out["push_destinations"] = dests
    out.pop("auth", None)
    out.pop("telegram", None)
    out.pop("incoming_agent_key", None)
    return out
