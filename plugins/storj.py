# -*- coding: utf-8 -*-
"""Plugin oficial Storj — contas e nós de armazenamento.

Dados: ${DATA_DIR}/storj.json (hot-reload por mtime; JSON inválido mantém a última lista válida).
Rotas: GET /api/plugins/storj/nodes  (também /api/storj no núcleo, por compatibilidade)
"""
from __future__ import annotations

import concurrent.futures as cf
import http.client
import json
import os
import ssl
import threading
import time
import urllib.parse
from datetime import datetime
from zoneinfo import ZoneInfo

PLUGIN = {
    "id": "storj",
    "title": "Contas Storj",
    "icon": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="12" cy="12" r="3"/>'
        '<ellipse cx="12" cy="12" rx="10" ry="4.2" transform="rotate(-28 12 12)"/>'
        '<circle cx="20.8" cy="7.4" r="1.3" fill="currentColor" stroke="none"/></svg>'
    ),
    "version": "1.1.0",
    "order": 10,
}

STORJ_CACHE_SEC = 120
STORJ_TIMEOUT = 9
STORJ_WORKERS = 24
STORJ_TZ = ZoneInfo(os.environ.get("TZ", "America/Sao_Paulo"))

_ctx = None
_acc_lock = threading.Lock()
_acc_cache = {"key": None, "accounts": None, "bad_key": None}
_storj_lock = threading.Lock()
_storj_fetch_lock = threading.Lock()
_storj_cache = {"at": 0.0, "data": None}


def _log(*a):
    if _ctx is not None:
        _ctx.log(*a)
    else:
        print(*a, flush=True)


def _accounts_path():
    data_dir = _ctx.data_dir if _ctx is not None else os.environ.get("DATA_DIR", "/data")
    return os.path.join(data_dir, "storj.json")


def _node_base(acc):
    """URL base da API do nó. Aceita 'url' completa ou 'sub' + STORJ_NODE_BASE."""
    url = str(acc.get("url") or "").strip()
    if url:
        return url.rstrip("/")
    sub = str(acc.get("sub") or "").strip()
    base = (os.environ.get("STORJ_NODE_BASE") or "https://{sub}.example.com").rstrip("/")
    if "{sub}" in base:
        return base.replace("{sub}", sub)
    if sub.startswith("http://") or sub.startswith("https://"):
        return sub.rstrip("/")
    return (base + "/" + sub).rstrip("/") if base else ("https://%s" % sub)


def validate_accounts(data):
    if isinstance(data, dict) and isinstance(data.get("accounts"), list):
        data = data["accounts"]
    if not isinstance(data, list):
        raise ValueError("o conteúdo deve ser uma lista de contas")
    out = []
    for i, a in enumerate(data, start=1):
        if not isinstance(a, dict):
            raise ValueError("conta #%d não é um objeto" % i)
        acc = {}
        for k in ("nas", "dono", "sub", "email"):
            v = a.get(k, "")
            if v is None:
                v = ""
            if not isinstance(v, (str, int, float)) or isinstance(v, bool):
                raise ValueError("conta #%d: campo '%s' inválido" % (i, k))
            acc[k] = str(v).strip()
        if not acc["sub"]:
            raise ValueError("conta #%d: campo 'sub' vazio" % i)
        for k, v in a.items():
            if k not in acc:
                acc[k] = v
        out.append(acc)
    return out


def get_storj_accounts():
    """Relê storj.json só quando mtime/tamanho mudam. JSON inválido: mantém a última lista válida."""
    path = _accounts_path()
    with _acc_lock:
        try:
            stt = os.stat(path)
            key = (stt.st_mtime_ns, stt.st_size)
        except Exception:
            key = None
        c = _acc_cache
        if key is not None and c["key"] == key and c["accounts"] is not None:
            return [dict(a) for a in c["accounts"]]
        if key is None:
            if c["bad_key"] != "missing":
                _log("storj.json: arquivo não encontrado; mantendo a última lista válida (%d contas)"
                     % len(c["accounts"] or []))
                c["bad_key"] = "missing"
            return [dict(a) for a in (c["accounts"] or [])]
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
            acc = validate_accounts(data)
        except Exception as e:
            if c["bad_key"] != key:
                if isinstance(e, json.JSONDecodeError):
                    why = "erro de sintaxe JSON na linha %d, coluna %d" % (e.lineno, e.colno)
                elif isinstance(e, ValueError):
                    why = str(e)[:120]
                else:
                    why = type(e).__name__
                _log("storj.json: %s; mantendo a última lista válida (%d contas)" % (why, len(c["accounts"] or [])))
                c["bad_key"] = key
            return [dict(a) for a in (c["accounts"] or [])]
        changed = c["accounts"] is not None and acc != c["accounts"]
        if c["bad_key"] is not None and c["accounts"] is not None:
            _log("storj.json: arquivo válido novamente (%d contas)" % len(acc))
        c.update({"key": key, "accounts": acc, "bad_key": None})
        if changed:
            with _storj_lock:
                _storj_cache["data"] = None
                _storj_cache["at"] = 0.0
            _log("storj.json: lista de contas recarregada (%d contas)" % len(acc))
        return [dict(a) for a in acc]


def _get_json(url, timeout=STORJ_TIMEOUT):
    u = urllib.parse.urlsplit(url)
    conn = None
    try:
        if u.scheme == "http":
            conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
        else:
            conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout,
                                               context=ssl._create_unverified_context())
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        conn.request("GET", path, headers={"User-Agent": "MonitorNAS-Storj/1.1",
                                           "Accept": "application/json", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(2 * 1024 * 1024)
        if resp.status != 200:
            return None
        j = json.loads(body.decode("utf-8", "replace"))
        return j if isinstance(j, dict) else None
    except Exception:
        return None
    finally:
        try:
            if conn:
                conn.close()
        except Exception:
            pass


def _num(v):
    try:
        return float(v or 0)
    except Exception:
        return 0.0


def _usd(payout):
    p = _num(payout)
    if p > 10000000:
        p = p / 10000000.0
    elif p > 100000:
        p = p / 100000.0
    else:
        p = p / 100.0
    return round(p, 2)


def _fetch_node(acc, period):
    base = _node_base(acc)
    sno_url = base if base.endswith("/api/sno") else (base + "/api/sno")
    dash = base[:-8] if base.endswith("/api/sno") else (base + "/")
    row = {
        "nodeID": None, "sub": acc["sub"], "nome": sno_url, "url": dash,
        "nas": acc["nas"], "dono": acc["dono"], "email": acc["email"],
        "status": "Offline", "versao": "N/A", "versao_permitida": None, "atualizado": False,
        "quic": "N/A", "espaco_alocado_gb": 0.0, "espaco_usado_gb": 0.0, "banda_usada_gb": 0.0,
        "ganhos_mes_atual_usd": 0.0, "ganho_bruto": None, "ultimo_ping": None, "iniciado_em": None,
        "erro": None,
    }
    sno = _get_json(sno_url.rstrip("/") + "/")
    if not sno or not sno.get("nodeID"):
        row["erro"] = "Sem resposta da API do nó"
        return row
    row["status"] = "Online"
    row["nodeID"] = sno.get("nodeID")
    row["versao"] = sno.get("version") or "N/A"
    row["versao_permitida"] = sno.get("allowedVersion")
    row["atualizado"] = bool(sno.get("upToDate"))
    row["quic"] = sno.get("quicStatus") or "N/A"
    row["ultimo_ping"] = sno.get("lastPinged")
    row["iniciado_em"] = sno.get("startedAt")
    ds = sno.get("diskSpace") or {}
    bw = sno.get("bandwidth") or {}
    row["espaco_alocado_gb"] = round(_num(ds.get("allocated")) / 1000000000.0, 2)
    row["espaco_usado_gb"] = round(_num(ds.get("used")) / 1000000000.0, 2)
    row["banda_usada_gb"] = round(_num(bw.get("used")) / 1000000000.0, 2)
    pay = _get_json(sno_url.rstrip("/") + "/estimated-payout?period=" + period)
    if pay:
        cm = pay.get("currentMonth") or {}
        raw = cm.get("payout")
        row["ganho_bruto"] = raw
        row["ganhos_mes_atual_usd"] = _usd(raw)
    else:
        row["erro"] = "Payout indisponível"
    return row


def collect():
    now = datetime.now(STORJ_TZ)
    period = now.strftime("%Y-%m")
    t0 = time.time()
    accounts = get_storj_accounts()
    rows = [None] * len(accounts)
    with cf.ThreadPoolExecutor(max_workers=STORJ_WORKERS) as ex:
        futs = {ex.submit(_fetch_node, acc, period): i for i, acc in enumerate(accounts)}
        for f in cf.as_completed(futs):
            i = futs[f]
            try:
                rows[i] = f.result()
            except Exception as e:
                acc = accounts[i]
                base = _node_base(acc)
                rows[i] = {"nodeID": None, "sub": acc["sub"], "nome": base, "url": base,
                           "nas": acc["nas"], "dono": acc["dono"], "email": acc["email"],
                           "status": "Offline", "versao": "N/A", "versao_permitida": None,
                           "atualizado": False, "quic": "N/A", "espaco_alocado_gb": 0.0,
                           "espaco_usado_gb": 0.0, "banda_usada_gb": 0.0, "ganhos_mes_atual_usd": 0.0,
                           "ganho_bruto": None, "ultimo_ping": None, "iniciado_em": None,
                           "erro": str(e)[:120]}
    done = datetime.now(STORJ_TZ)
    return {
        "ok": True,
        "period": period,
        "fetched_at": done.strftime("%d/%m/%Y %H:%M:%S"),
        "fetched_at_iso": done.isoformat(timespec="seconds"),
        "fetched_epoch": done.timestamp(),
        "duration_sec": round(time.time() - t0, 2),
        "cache_ttl_sec": STORJ_CACHE_SEC,
        "total": len(rows),
        "nodes": rows,
    }


def get_storj(force=False):
    now = time.time()
    with _storj_lock:
        c = _storj_cache["data"]
        if c and not force and now - _storj_cache["at"] < STORJ_CACHE_SEC:
            out = dict(c)
            out["cached"] = True
            out["cache_age_sec"] = int(now - _storj_cache["at"])
            return out
    with _storj_fetch_lock:
        now = time.time()
        with _storj_lock:
            c = _storj_cache["data"]
            if c and not force and now - _storj_cache["at"] < STORJ_CACHE_SEC:
                out = dict(c)
                out["cached"] = True
                out["cache_age_sec"] = int(now - _storj_cache["at"])
                return out
        data = collect()
        with _storj_lock:
            _storj_cache["data"] = data
            _storj_cache["at"] = time.time()
        out = dict(data)
        out["cached"] = False
        out["cache_age_sec"] = 0
        return out


def setup(ctx):
    global _ctx
    _ctx = ctx


def _handle_nodes(hctx):
    q = hctx.get("query") or {}
    force = str((q.get("refresh") or [""])[0] if isinstance(q.get("refresh"), list) else q.get("refresh") or "") in (
        "1", "true", "yes")
    try:
        return get_storj(force=force)
    except Exception:
        return {"_status": 500, "ok": False, "error": "Falha ao coletar dados dos nós Storj."}


def register_routes(router):
    router.get("/nodes", _handle_nodes)
    router.get("/", _handle_nodes)


def frontend():
    here = os.path.dirname(os.path.abspath(__file__))
    ui_dir = os.path.join(here, "storj")
    html = css = js = ""
    for name, dest in (("ui.html", "html"), ("ui.css", "css"), ("ui.js", "js")):
        p = os.path.join(ui_dir, name)
        if os.path.isfile(p):
            with open(p, "r", encoding="utf-8") as f:
                val = f.read()
            if dest == "html":
                html = val
            elif dest == "css":
                css = val
            else:
                js = val
    return {"html": html, "css": css, "js": js}
