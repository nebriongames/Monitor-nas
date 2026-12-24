# -*- coding: utf-8 -*-
"""Mesh push: every Monitor NAS is a host of itself and can send metrics to peers."""
from __future__ import annotations

import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

from runtime_cfg import (
    derive_node_id,
    derive_node_name,
    normalize_push_url,
    sanitize_push_destinations,
)

PUSH_INTERVAL_SEC = float(os.environ.get("MESH_PUSH_INTERVAL", os.environ.get("PUSH_INTERVAL", "60")))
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


def public_destinations(items: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    out = []
    for d in items:
        out.append({
            "id": d.get("id"),
            "name": d.get("name") or "",
            "url": d.get("url"),
            "agent_key_configured": bool(d.get("agent_key")),
        })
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
    try:
        st = server_mod.build_state(authenticated=True)
        for h in st.get("hosts") or []:
            if h.get("ip") == local_ip:
                for p in h.get("ports") or []:
                    ports.append({
                        "port": p.get("port"),
                        "proto": p.get("proto") or "TCP",
                        "name": p.get("name") or "",
                    })
                break
    except Exception:
        ports = []
    version = getattr(server_mod, "MONITOR_VERSION", "1.3.0")
    snap = dict(snap)
    snap.setdefault("agent_version", version)
    snap.setdefault("hostname", name)
    return {
        "nas_id": nas_id,
        "nas_name": name,
        "site": "LAN",
        "metrics": snap,
        "agent_version": version,
        "ports": ports,
        "fresh": False,
    }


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
            "User-Agent": "MonitorNAS-Mesh/1.3.0",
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
        return data


def push_once(server_mod, destinations: Optional[List[Dict[str, str]]] = None) -> dict:
    config_dir = getattr(server_mod, "CONFIG_DIR", os.path.join(getattr(server_mod, "DATA_DIR", "/data"), "config"))
    dests = destinations if destinations is not None else load_destinations(config_dir)
    payload = build_push_payload(server_mod)
    results = {}
    last_error = None
    for d in dests:
        try:
            url = normalize_push_url(d["url"], default_port=int(getattr(server_mod, "PORT", 9184) or 9184))
            resp = _post(url, d["agent_key"], payload)
            ok = bool(resp.get("ok", resp.get("_status") == 200))
            results[d.get("id") or d["url"]] = {"ok": ok, "status": resp.get("_status"), "error": resp.get("error")}
            if not ok:
                last_error = resp.get("error") or ("HTTP %s" % resp.get("_status"))
        except Exception as e:
            last_error = str(e)[:160]
            results[d.get("id") or d.get("url")] = {"ok": False, "error": last_error}
    with _lock:
        _status["last_push_at"] = time.time()
        _status["last_error"] = last_error
        _status["destinations"] = results
    return {"ok": last_error is None, "results": results, "error": last_error}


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
        time.sleep(8)
        while True:
            try:
                dests = load_destinations(getattr(server_mod, "CONFIG_DIR", "/data/config"))
                if dests:
                    push_once(server_mod, dests)
            except Exception as e:
                log("mesh push:", type(e).__name__, str(e)[:120])
            time.sleep(max(15.0, PUSH_INTERVAL_SEC))

    threading.Thread(target=loop, daemon=True, name="mesh-pusher").start()
