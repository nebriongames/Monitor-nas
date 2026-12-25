# -*- coding: utf-8 -*-
"""Mesh push: every Monitor NAS is a host of itself and can send metrics to peers."""
from __future__ import annotations

import json
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

from runtime_cfg import (
    derive_node_id,
    derive_node_name,
    display_mesh_url,
    mesh_unregister_url,
    normalize_mesh_target,
    sanitize_push_destinations,
)

PUSH_INTERVAL_SEC = float(os.environ.get("MESH_PUSH_INTERVAL", os.environ.get("PUSH_INTERVAL", "60")))
SYS_PORTS = {22, 23, 53, 80, 111, 123, 137, 138, 139, 323, 443, 445, 631, 1900, 3702, 5353, 5357, 6000, 6999, 7465}
_lock = threading.RLock()
_status: Dict[str, Any] = {"last_push_at": None, "last_error": None, "destinations": {}}
_started = False


def destinations_path(config_dir: str) -> str:
    return os.path.join(config_dir, "push_destinations.json")


def load_destinations(config_dir: str) -> List[Dict[str, str]]:
    path = destinations_path(config_dir)
    try:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                raw = raw.get("destinations") or raw.get("push_destinations") or []
            return sanitize_push_destinations(raw)
    except Exception:
        return []
    return []


def save_destinations(config_dir: str, items: Any) -> List[Dict[str, str]]:
    clean = sanitize_push_destinations(items)
    os.makedirs(config_dir, exist_ok=True)
    path = destinations_path(config_dir)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"destinations": clean}, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return clean


def public_destinations(items: List[Dict[str, str]], status: Optional[dict] = None) -> List[Dict[str, Any]]:
    status = status if isinstance(status, dict) else status_snapshot()
    dest_status = status.get("destinations") if isinstance(status.get("destinations"), dict) else {}
    out = []
    for d in items:
        rec = {
            "id": d.get("id"),
            "name": d.get("name") or "",
            "url": display_mesh_url(d.get("url") or ""),
            "agent_key_configured": bool(d.get("agent_key")),
        }
        st = dest_status.get(d.get("id") or "") or dest_status.get(d.get("url") or "") or {}
        if isinstance(st, dict) and st:
            rec["last_push"] = {
                "ok": bool(st.get("ok")),
                "status": st.get("status"),
                "error": st.get("error"),
                "at": st.get("at"),
                "at_iso": st.get("at_iso"),
            }
        out.append(rec)
    return out


def build_push_payload(server_mod) -> dict:
    snap = {}
    try:
        metrics = server_mod.metrics_snapshot()
        local_ip = getattr(server_mod, "LOCAL_IP", "")
        snap = dict((metrics.get("servers") or {}).get(local_ip) or metrics.get("local") or {})
    except Exception:
        snap = {}
    cfg = {}
    try:
        cfg = server_mod.load_config()
    except Exception:
        cfg = {}
    local_ip = getattr(server_mod, "LOCAL_IP", "") or ""
    name = derive_node_name(fallback_ip=local_ip)
    servers = cfg.get("servers") or []
    for s in servers:
        if s.get("local") or s.get("ip") == local_ip:
            name = s.get("name") or name
            break
    nas_id = derive_node_id(fallback_ip=local_ip)
    ports = []
    ports_spec = ""
    configured_ports = []
    free = None
    host_snap = {}
    try:
        st = server_mod.build_state(authenticated=True)
        for h in st.get("hosts") or []:
            if h.get("ip") == local_ip:
                host_snap = h
                ports_spec = str(h.get("ports_spec") or "")
                if isinstance(h.get("free"), dict):
                    free = h.get("free")
                for p in h.get("ports") or []:
                    if not isinstance(p, dict):
                        continue
                    rec = {
                        "port": p.get("port"),
                        "proto": p.get("proto") or "TCP",
                        "name": p.get("name") or "",
                        "source": p.get("source") or "",
                        "tcp": bool(p.get("tcp", True)),
                        "udp": bool(p.get("udp")),
                    }
                    if p.get("title"):
                        rec["title"] = p.get("title")
                    if p.get("label"):
                        rec["label"] = p.get("label")
                    if p.get("docker"):
                        rec["docker"] = p.get("docker")
                    if p.get("app_name"):
                        rec["app_name"] = p.get("app_name")
                        rec["upgrade_available"] = bool(p.get("upgrade_available"))
                    ports.append(rec)
                break
    except Exception:
        ports = []
        host_snap = {}
    try:
        configured_ports = list(server_mod.ports_for_ip(cfg, local_ip) or [])
    except Exception:
        configured_ports = []
    if not ports_spec:
        for s in servers:
            if s.get("local") or s.get("ip") == local_ip:
                ports_spec = str(s.get("ports") or "")
                break
    colors = {}
    try:
        import nas_colors
        colors = nas_colors.card_palette(cfg, name, local_ip)
    except Exception:
        colors = {}
    sys_n = 0
    scan_n = 0
    spec_set = set()
    for p in configured_ports:
        try:
            spec_set.add(int(p))
        except (TypeError, ValueError):
            pass
    for p in ports:
        try:
            port = int(p.get("port"))
        except (TypeError, ValueError):
            scan_n += 1
            continue
        in_spec = port in spec_set
        is_sys = (not in_spec) and (
            port in SYS_PORTS
            or str(p.get("source") or "") in ("padrao", "desconhecido")
        ) and not p.get("docker") and not p.get("app_name") and not p.get("label")
        if is_sys:
            sys_n += 1
        else:
            scan_n += 1
    version = getattr(server_mod, "MONITOR_VERSION", "1.4.1")
    snap = dict(snap)
    snap.setdefault("agent_version", version)
    snap.setdefault("hostname", name)
    if local_ip:
        snap.setdefault("ip", local_ip)
        snap.setdefault("local_ip", local_ip)
    payload = {
        "nas_id": nas_id,
        "nas_name": name,
        "nas_ip": local_ip,
        "local_ip": local_ip,
        "site": "LAN",
        "metrics": snap,
        "agent_version": version,
        "ports": ports,
        "ports_spec": ports_spec,
        "configured_ports": configured_ports,
        "ports_breakdown": {
            "total": sys_n + scan_n,
            "system": sys_n,
            "scanned": scan_n,
        },
        "fresh": True,
    }
    if isinstance(free, dict):
        payload["free"] = free
    if colors:
        payload["colors"] = colors
        payload["palette"] = {"bg": colors.get("bg"), "accent": colors.get("accent"),
                              "primary": colors.get("primary") or colors.get("bg"),
                              "secondary": colors.get("secondary") or colors.get("accent")}
    return payload


def classify_push_error(exc: BaseException) -> str:
    if isinstance(exc, socket.timeout) or isinstance(exc, TimeoutError):
        return "timeout"
    reason = getattr(exc, "reason", None)
    text = str(reason or exc or "").lower()
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "connection refused" in text or "errno 111" in text or "[errno 111]" in text:
        return "connection refused"
    if "name or service not known" in text or "nodename nor servname" in text:
        return "host not found"
    if "network is unreachable" in text:
        return "network unreachable"
    return str(exc)[:160] or type(exc).__name__


def _post(url: str, key: str, payload: dict, timeout: float = 12.0) -> dict:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + key,
            "X-Agent-Token": key,
            "User-Agent": "MonitorNAS-Mesh/1.4.1",
        },
    )
    ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                data = json.loads(raw) if raw else {}
            except Exception:
                data = {"ok": True}
            data["_status"] = getattr(resp, "status", 200)
            return data
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            data = {"ok": False, "error": raw[:160]}
        data["_status"] = e.code
        data["ok"] = False
        if e.code in (401, 403) and not data.get("error"):
            data["error"] = "auth failed"
        elif e.code in (401, 403):
            data["error"] = "auth failed"
        return data


def _stamp_result(ok: bool, status=None, error=None) -> dict:
    now = time.time()
    return {
        "ok": bool(ok),
        "status": status,
        "error": error,
        "at": now,
        "at_iso": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
    }


def push_once(server_mod, destinations: Optional[List[Dict[str, str]]] = None) -> dict:
    config_dir = getattr(server_mod, "CONFIG_DIR", os.path.join(getattr(server_mod, "DATA_DIR", "/data"), "config"))
    dests = destinations if destinations is not None else load_destinations(config_dir)
    payload = build_push_payload(server_mod)
    results = {}
    last_error = None
    port = int(getattr(server_mod, "PORT", 9184) or 9184)
    for d in dests:
        dest_id = d.get("id") or d.get("url")
        try:
            url = normalize_mesh_target(d["url"], default_port=port)
            resp = _post(url, d["agent_key"], payload)
            ok = bool(resp.get("ok", resp.get("_status") == 200))
            err = None if ok else (resp.get("error") or ("HTTP %s" % resp.get("_status")))
            if not ok and resp.get("_status") in (401, 403):
                err = "auth failed"
            results[dest_id] = _stamp_result(ok, resp.get("_status"), err)
            if not ok:
                last_error = err
        except Exception as e:
            last_error = classify_push_error(e)
            results[dest_id] = _stamp_result(False, None, last_error)
    with _lock:
        _status["last_push_at"] = time.time()
        _status["last_error"] = last_error
        _status["destinations"] = results
    return {"ok": last_error is None, "results": results, "error": last_error}


def unregister_destinations(server_mod, destinations: List[Dict[str, str]], timeout: float = 3.0) -> dict:
    payload = build_push_payload(server_mod)
    payload["unregister"] = True
    results = {}
    port = int(getattr(server_mod, "PORT", 9184) or 9184)
    for d in destinations or []:
        dest_id = d.get("id") or d.get("url")
        try:
            url = mesh_unregister_url(d["url"], default_port=port)
            resp = _post(url, d["agent_key"], payload, timeout=timeout)
            ok = bool(resp.get("ok", resp.get("_status") == 200))
            err = None if ok else (resp.get("error") or ("HTTP %s" % resp.get("_status")))
            results[dest_id] = _stamp_result(ok, resp.get("_status"), err)
        except Exception as e:
            results[dest_id] = _stamp_result(False, None, classify_push_error(e))
    return {"ok": True, "results": results}


def status_snapshot() -> dict:
    with _lock:
        return json.loads(json.dumps(_status))


def start_pusher(server_mod, log: Optional[Callable] = None) -> None:
    global _started
    if _started:
        return
    _started = True
    log = log or (lambda *a: None)

    def loop():
        time.sleep(2)
        while True:
            try:
                dests = load_destinations(getattr(server_mod, "CONFIG_DIR", "/data/config"))
                if dests:
                    push_once(server_mod, dests)
            except Exception as e:
                log("mesh push:", type(e).__name__, str(e)[:120])
            time.sleep(max(15.0, PUSH_INTERVAL_SEC))

    threading.Thread(target=loop, daemon=True, name="mesh-pusher").start()
