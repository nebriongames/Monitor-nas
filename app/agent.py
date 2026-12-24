# -*- coding: utf-8 -*-
"""Agente NAS: modo peer (HTTP /metrics) e modo externo (push + comandos)."""
from __future__ import annotations

import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import metrics
from truenas_client import TrueNASClient

from runtime_cfg import derive_node_id, derive_node_name, resolve_role

PORT = int(os.environ.get("PORT") or os.environ.get("PEER_PORT") or "9384")
AGENT_VERSION = os.environ.get("AGENT_VERSION", "1.2.0")
NODE_ID = derive_node_id()
NODE_NAME = derive_node_name(node_id=NODE_ID)
SITE_LABEL = (os.environ.get("SITE_LABEL") or "LAN").strip()
PUSH_URL = (os.environ.get("PUSH_URL") or os.environ.get("MONITOR_URL") or "").strip()
AGENT_TOKEN = (os.environ.get("AGENT_TOKEN") or "").strip()
API_KEY = (os.environ.get("API_KEY") or os.environ.get("TRUENAS_API_KEY") or "").strip()
TRUENAS_URL = (os.environ.get("TRUENAS_URL") or "https://127.0.0.1").strip()

try:
    PUSH_INTERVAL = max(30, int(os.environ.get("PUSH_INTERVAL", "60")))
except Exception:
    PUSH_INTERVAL = 60
try:
    CMD_POLL_INTERVAL = max(5.0, float(os.environ.get("CMD_POLL_INTERVAL", "30")))
except Exception:
    CMD_POLL_INTERVAL = 30.0

_lock = threading.Lock()
_snap = {}
_health = {"collect_errors": 0, "last_error": None, "recoveries": 0, "recovered_at": None,
           "started_at": time.time(), "failing": False}
_tn_cache = {"disks": None, "pools": None, "apps": None, "at": 0.0}
_extra_lock = threading.Lock()
_cmd_seen = []
_cmd_seen_lock = threading.Lock()
_APP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_push_now = threading.Event()


def _tn_client():
    if not API_KEY:
        return None
    u = urllib.parse.urlsplit(TRUENAS_URL if "://" in TRUENAS_URL else "https://" + TRUENAS_URL)
    scheme = u.scheme or "https"
    host = u.hostname or "127.0.0.1"
    port = u.port or (443 if scheme == "https" else 80)
    return TrueNASClient(host, API_KEY, scheme=scheme, port=port, timeout=15.0)


def _num(v):
    try:
        return float(v)
    except Exception:
        return None


def _walk_vdevs(node, pool, group, out):
    if isinstance(node, list):
        for n in node:
            _walk_vdevs(n, pool, group, out)
        return
    if not isinstance(node, dict):
        return
    children = node.get("children") or []
    disk = node.get("disk") or (node.get("name") if not children and node.get("type") == "DISK" else None)
    if disk or (not children and node.get("path")):
        st = node.get("stats") or {}
        out.append({"dev": disk or os.path.basename(str(node.get("path") or "")),
                    "id": node.get("disk") or str(node.get("guid") or ""),
                    "guid": str(node.get("guid") or ""), "pool": pool, "group": group,
                    "status": str(node.get("status") or "").upper() or None,
                    "read_errors": int(_num(st.get("read_errors")) or 0),
                    "write_errors": int(_num(st.get("write_errors")) or 0),
                    "checksum_errors": int(_num(st.get("checksum_errors")) or 0)})
    for ch in children:
        _walk_vdevs(ch, pool, group, out)


def _app_ports(app):
    ports = set()
    portals = app.get("portals")
    urls = []
    if isinstance(portals, dict):
        urls = [str(v) for v in portals.values()]
    elif isinstance(portals, list):
        urls = [str(v) for v in portals]
    for u in urls:
        m = re.search(r":(\d+)", u.split("://", 1)[-1])
        if m:
            ports.add(int(m.group(1)))
        elif u.startswith("https://"):
            ports.add(443)
        elif u.startswith("http://"):
            ports.add(80)
    return sorted(ports)


def truenas_collect():
    cli = _tn_client()
    if not cli:
        return None
    try:
        pools_raw, _ = cli.request("GET", "/api/v2.0/pool")
        disks_raw, _ = cli.request("GET", "/api/v2.0/disk")
        apps_raw, _ = cli.request("GET", "/api/v2.0/app")
    finally:
        cli.close()
    res = {"disks": None, "pools": None, "apps": None}
    if isinstance(pools_raw, list) or isinstance(disks_raw, list):
        vdevs, pool_list = [], []
        for p in pools_raw if isinstance(pools_raw, list) else []:
            try:
                name = p.get("name")
                pool_list.append({"name": name, "status": str(p.get("status") or "").upper(), "healthy": p.get("healthy"),
                                  "size": p.get("size"), "allocated": p.get("allocated"), "free": p.get("free")})
                topo = p.get("topology") or {}
                for grp in ("data", "cache", "log", "spare", "special", "dedup"):
                    _walk_vdevs(topo.get(grp) or [], name, grp, vdevs)
            except Exception:
                pass
        by_dev = {v["dev"]: v for v in vdevs if v.get("dev")}
        items, seen = [], set()
        for dd in disks_raw if isinstance(disks_raw, list) else []:
            try:
                dev = dd.get("name") or dd.get("devname")
                if not dev:
                    continue
                seen.add(dev)
                v = by_dev.get(dev) or {}
                errs = []
                status = v.get("status")
                if status and status != "ONLINE":
                    errs.append("status %s" % status)
                re_, we_, ce_ = v.get("read_errors", 0), v.get("write_errors", 0), v.get("checksum_errors", 0)
                if re_ + we_ + ce_ > 0:
                    errs.append("erros ZFS: leitura %d, escrita %d, checksum %d" % (re_, we_, ce_))
                items.append({"dev": dev, "id": dd.get("serial") or dd.get("identifier") or dev, "model": dd.get("model"),
                              "pool": dd.get("pool") or v.get("pool"), "status": "ERROR" if errs else "OK", "vdev_status": status,
                              "temp_c": None, "errors": errs, "read_errors": re_, "write_errors": we_, "checksum_errors": ce_,
                              "size_gb": round((_num(dd.get("size")) or 0) / 1024 ** 3, 1) or None})
            except Exception:
                pass
        err_disks = [dict(i, reason="; ".join(i["errors"])) for i in items if i["status"] == "ERROR"]
        for p in pool_list:
            if p["status"] and p["status"] != "ONLINE":
                err_disks.append({"dev": None, "id": p["name"], "model": None, "pool": p["name"], "status": p["status"],
                                  "reason": "Pool ZFS %s: %s" % (p["name"], p["status"])})
        res["disks"] = {"total": len(items), "healthy": sum(1 for i in items if i["status"] == "OK"),
                        "error_count": len(err_disks), "pools": pool_list, "items": items, "error_disks": err_disks,
                        "source": "truenas"}
        res["pools"] = pool_list
    if isinstance(apps_raw, list):
        apps = []
        for a in apps_raw:
            if not isinstance(a, dict) or not a.get("name"):
                continue
            cat_up = a.get("upgrade_available")
            if cat_up is None:
                cat_up = a.get("update_available")
            img_up = bool(a.get("image_updates_available"))
            is_custom = bool(a.get("custom_app"))
            up = bool(cat_up) or img_up
            meta = a.get("metadata") if isinstance(a.get("metadata"), dict) else {}
            cur = a.get("human_version") or a.get("version") or meta.get("app_version")
            latest = a.get("available_version") or a.get("latest_version") or a.get("human_latest_version")
            apps.append({"name": str(a.get("name")), "state": a.get("state"), "upgrade_available": up,
                         "image_updates_available": img_up, "custom_app": is_custom,
                         "version": str(cur) if cur else None, "latest_version": str(latest) if latest else None,
                         "ports": _app_ports(a)})
        res["apps"] = apps
    return res


def _merge_tn(snap):
    with _extra_lock:
        tn_disks = _tn_cache["disks"]
        apps = list(_tn_cache["apps"] or [])
        pools = _tn_cache["pools"]
    if tn_disks:
        snap["disks"] = tn_disks
        snap["zfs_pools"] = pools
    if apps:
        snap["truenas_apps"] = apps
    return snap


def collect_once(disks_interval=60.0):
    with _lock:
        prev = dict(_snap)
    s = metrics.collect(disks_interval=disks_interval, prev=prev)
    s.pop("_soft_fail", None)
    if s.get("cpu_pct") is None:
        s["cpu_pct"] = prev.get("cpu_pct")
    s["agent_version"] = AGENT_VERSION
    s["node_id"] = NODE_ID
    s["node_name"] = NODE_NAME
    s["updated_at"] = time.strftime("%d/%m/%Y %H:%M:%S")
    s["updated_epoch"] = time.time()
    s["agent_health"] = {"collect_errors": _health["collect_errors"], "last_error": _health["last_error"],
                         "recoveries": _health["recoveries"], "recovered_at": _health["recovered_at"],
                         "uptime_sec": int(time.time() - _health["started_at"])}
    _merge_tn(s)
    return s


def loop(interval=10.0, disks_interval=60.0):
    global _snap
    try:
        metrics.sample_cpu()
        metrics.sample_net()
    except Exception:
        pass
    time.sleep(1.0)
    while True:
        try:
            s = collect_once(disks_interval=disks_interval)
            with _lock:
                _snap = s
            _health["failing"] = False
            _health["last_error"] = None
        except Exception as e:
            _health["collect_errors"] += 1
            _health["failing"] = True
            _health["last_error"] = repr(e)[:120]
            print("erro coleta:", repr(e), flush=True)
        time.sleep(interval)


def truenas_loop(interval=300.0):
    if not API_KEY:
        return
    while True:
        try:
            r = truenas_collect()
            if r:
                with _extra_lock:
                    if r.get("disks") is not None:
                        _tn_cache["disks"] = r["disks"]
                        _tn_cache["pools"] = r["pools"]
                    if r.get("apps") is not None:
                        _tn_cache["apps"] = r["apps"]
                    _tn_cache["at"] = time.time()
        except Exception as e:
            print("truenas: falha (%s)" % type(e).__name__, flush=True)
        time.sleep(interval)


class Handler(BaseHTTPRequestHandler):
    server_version = "MonitorNAS-Agent/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0].rstrip("/") or "/"
        if p == "/metrics":
            with _lock:
                s = dict(_snap)
            return self._send(200 if s else 503, s or {"ok": False, "error": "coletando"})
        if p in ("/", "/health"):
            role = resolve_role()
            return self._send(200, {"ok": True, "agent": "infos", "role": role,
                                    "mode": os.environ.get("MODE") or role,
                                    "version": AGENT_VERSION})
        return self._send(404, {"ok": False, "error": "não encontrado"})


def snapshot():
    with _lock:
        return dict(_snap)


def _monitor_base():
    u = str(PUSH_URL or "").strip().rstrip("/")
    if u.endswith("/api/remote/push"):
        return u[:-len("/api/remote/push")]
    p = urllib.parse.urlsplit(u)
    if p.scheme and p.netloc:
        return "%s://%s" % (p.scheme, p.netloc)
    return u


def _push_endpoint():
    u = str(PUSH_URL or "").strip().rstrip("/")
    if u.endswith("/api/remote/push"):
        return u
    return u + "/api/remote/push"


def _exec_reboot():
    if not API_KEY:
        return False, "Configure API_KEY com permissão de reboot neste agente."
    cli = _tn_client()
    try:
        ok, msg = cli.reboot(delay=3)
        return ok, msg
    finally:
        cli.close()


def _exec_app_upgrade(params):
    if not API_KEY:
        return False, "Configure API_KEY com permissão de apps neste agente."
    params = params if isinstance(params, dict) else {}
    app_name = str(params.get("app_name") or params.get("app") or "").strip()
    if not _APP_NAME_RE.match(app_name):
        return False, "Nome de app inválido."
    cli = _tn_client()
    try:
        status, raw, err = cli.post_json("/api/v2.0/app/upgrade", {"app_name": app_name})
        if err:
            return False, "Falha ao contatar a API do TrueNAS (%s)." % err
        if status in (200, 201, 202, 204):
            return True, "Upgrade de %s iniciado no TrueNAS." % app_name
        status2, raw2, err2 = cli.post_json("/api/v2.0/app/pull_images", {"app_name": app_name, "options": {"redeploy": True}})
        if status2 in (200, 201, 202, 204):
            return True, "Atualização de imagens de %s iniciada no TrueNAS." % app_name
        return False, "TrueNAS recusou o upgrade de %s (HTTP %s)." % (app_name, status)
    finally:
        cli.close()


def _cmd_report(cmd_id, ok, message, status=None, progress=None):
    if not PUSH_URL or not AGENT_TOKEN:
        return
    url = _monitor_base() + "/api/remote/command-result"
    body = {"id": NODE_ID, "cmd_id": cmd_id, "ok": bool(ok), "message": str(message or "")[:300]}
    if status:
        body["status"] = status
    if progress is not None:
        body["progress"] = progress
    payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=payload, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + AGENT_TOKEN,
        "User-Agent": "monitor-nas-externo/1.1",
    })
    try:
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            resp.read(1024)
    except Exception as e:
        print("cmd result: falha (%s)" % type(e).__name__, flush=True)


def _run_command(cmd):
    cid = str(cmd.get("id") or "")
    action = str(cmd.get("action") or "").strip().lower()
    params = cmd.get("params") if isinstance(cmd.get("params"), dict) else {}
    try:
        if action == "reboot":
            _cmd_report(cid, True, "Enviando reinício ao TrueNAS...", status="running", progress=50)
            ok, msg = _exec_reboot()
        elif action == "app_upgrade":
            app_name = str(params.get("app_name") or params.get("app") or "").strip()
            _cmd_report(cid, True, "Enviando upgrade de %s..." % app_name, status="running", progress=30)
            ok, msg = _exec_app_upgrade(params)
        elif action == "rescan":
            metrics._disks_cache["next"] = 0.0
            with _extra_lock:
                _tn_cache["at"] = 0.0
            s = collect_once()
            with _lock:
                global _snap
                _snap = s
            _push_now.set()
            ok, msg = True, "Coleta atualizada."
        else:
            ok, msg = False, "Ação não suportada."
    except Exception as e:
        ok, msg = False, "Erro interno (%s)." % type(e).__name__
    if cid:
        _cmd_report(cid, ok, msg, status="done" if ok else "error", progress=100 if ok else None)


def _handle_commands(cmds):
    if not isinstance(cmds, list):
        return
    for cmd in cmds:
        if not isinstance(cmd, dict):
            continue
        cid = str(cmd.get("id") or "").strip()
        if not cid:
            continue
        with _cmd_seen_lock:
            if cid in _cmd_seen:
                continue
            _cmd_seen.append(cid)
            if len(_cmd_seen) > 64:
                del _cmd_seen[:-64]
        threading.Thread(target=_run_command, args=(cmd,), daemon=True).start()


def _poll_commands(ctx):
    if not PUSH_URL or not AGENT_TOKEN:
        return
    url = _monitor_base() + "/api/remote/commands?id=" + urllib.parse.quote(NODE_ID, safe="")
    req = urllib.request.Request(url, method="GET", headers={
        "Authorization": "Bearer " + AGENT_TOKEN,
        "Accept": "application/json",
        "User-Agent": "monitor-nas-externo/1.1",
    })
    try:
        with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
            raw = resp.read(16384)
        data = json.loads(raw.decode("utf-8", "replace"))
        if isinstance(data, dict) and data.get("commands"):
            _handle_commands(data["commands"])
    except Exception:
        pass


def push_loop():
    if not PUSH_URL or not AGENT_TOKEN:
        print("push desativado: configure PUSH_URL e AGENT_TOKEN", flush=True)
        return
    ctx = ssl.create_default_context()
    print("push ativo: %s (%s) a cada %ds" % (NODE_NAME, NODE_ID, PUSH_INTERVAL), flush=True)
    failing = False
    while True:
        try:
            with _lock:
                snap = dict(_snap)
            if snap:
                body = {
                    "nas_id": NODE_ID,
                    "nas_name": NODE_NAME,
                    "site": SITE_LABEL,
                    "metrics": snap,
                    "agent_version": AGENT_VERSION,
                    "zfs_pools": snap.get("zfs_pools") or (snap.get("disks") or {}).get("pools"),
                    "truenas_apps": snap.get("truenas_apps"),
                }
                payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
                req = urllib.request.Request(_push_endpoint(), data=payload, method="POST", headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + AGENT_TOKEN,
                    "User-Agent": "monitor-nas-externo/1.1",
                })
                with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                    raw_resp = resp.read(16384)
                    code = resp.status
                if code != 200:
                    raise RuntimeError("HTTP %s" % code)
                try:
                    rj = json.loads(raw_resp.decode("utf-8", "replace"))
                    if isinstance(rj, dict) and rj.get("commands"):
                        _handle_commands(rj["commands"])
                except Exception:
                    pass
                if failing:
                    print("push: conexão restabelecida", flush=True)
                failing = False
        except urllib.error.HTTPError as e:
            if not failing:
                print("push: falha HTTP %s" % e.code, flush=True)
            failing = True
        except Exception as e:
            if not failing:
                print("push: sem conexão (%s)" % type(e).__name__, flush=True)
            failing = True
        deadline = time.time() + (8.0 if failing else PUSH_INTERVAL)
        while True:
            rem = deadline - time.time()
            if rem <= 0:
                break
            if _push_now.wait(min(rem, CMD_POLL_INTERVAL)):
                _push_now.clear()
                break
            if deadline - time.time() > 2.0:
                _poll_commands(ctx)


def serve_http():
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    srv.daemon_threads = True
    print("agente ouvindo na porta %d" % PORT, flush=True)
    srv.serve_forever()


def run_peer():
    threading.Thread(target=loop, kwargs={"interval": 10.0, "disks_interval": 60.0}, daemon=True).start()
    threading.Thread(target=truenas_loop, daemon=True).start()
    serve_http()


def run_externo():
    threading.Thread(target=loop, kwargs={"interval": 30.0, "disks_interval": 120.0}, daemon=True).start()
    threading.Thread(target=truenas_loop, kwargs={"interval": 900.0}, daemon=True).start()
    threading.Thread(target=push_loop, daemon=True).start()
    serve_http()
