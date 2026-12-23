# -*- coding: utf-8 -*-
"""Cliente híbrido da API TrueNAS.

Tenta primeiro JSON-RPC 2.0 sobre WebSocket em /api/current (TrueNAS 25.04+ / 26).
Se o endpoint não existir, cai para REST legado /api/v2.0 e memoriza o protocolo
por host para não sondar a cada chamada.

Autenticação WebSocket: auth.login_with_api_key (API_KEY).
TRUENAS_VERIFY_SSL=false (padrão) aceita certificados autoassinados locais.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from typing import Any, Dict, Optional, Tuple

VERIFY_SSL = (os.environ.get("TRUENAS_VERIFY_SSL", "false") or "false").strip().lower() in (
    "1", "true", "yes", "on",
)

_proto_lock = threading.Lock()
_proto_cache: Dict[str, str] = {}  # host_key -> "ws" | "rest"

# REST path -> (json-rpc method, param builder)
_REST_GET = {
    "/api/v2.0/system/info": ("system.info", lambda q, b: []),
    "/api/v2.0/pool": ("pool.query", lambda q, b: []),
    "/api/v2.0/disk": ("disk.query", lambda q, b: []),
    "/api/v2.0/app": ("app.query", lambda q, b: []),
    "/api/v2.0/interface": ("interface.query", lambda q, b: []),
    "/api/v2.0/alert/list": ("alert.list", lambda q, b: []),
}

_REST_POST = {
    "/api/v2.0/system/reboot": ("system.reboot", lambda b: _reboot_params(b)),
    "/api/v2.0/app/upgrade": ("app.upgrade", lambda b: [str((b or {}).get("app_name") or "")]),
    "/api/v2.0/app/pull_images": (
        "app.pull_images",
        lambda b: [str((b or {}).get("app_name") or ""), (b or {}).get("options") or {"redeploy": True}],
    ),
    "/api/v2.0/reporting/netdata_get_data": (
        "reporting.netdata_get_data",
        lambda b: [(b or {}).get("graphs") or [], (b or {}).get("query") or {}],
    ),
    "/api/v2.0/reporting/get_data": (
        "reporting.get_data",
        lambda b: [(b or {}).get("graphs") or [], (b or {}).get("query") or {}],
    ),
}


def _reboot_params(body):
    body = body or {}
    reason = body.get("reason") or "Reinício solicitado via Monitor NAS"
    opts = body.get("options") if isinstance(body.get("options"), dict) else {}
    if "delay" in body and "delay" not in opts:
        opts = dict(opts)
        opts["delay"] = body.get("delay")
    return [reason, opts]


def _ssl_context(verify: Optional[bool] = None):
    v = VERIFY_SSL if verify is None else bool(verify)
    if v:
        return ssl.create_default_context()
    ctx = ssl._create_unverified_context()
    return ctx


def host_key(host: str, port: Optional[int] = None, scheme: str = "https") -> str:
    return "%s://%s:%s" % (scheme, host, port or (443 if scheme == "https" else 80))


def cached_protocol(key: str) -> Optional[str]:
    with _proto_lock:
        return _proto_cache.get(key)


def set_cached_protocol(key: str, proto: str) -> None:
    with _proto_lock:
        _proto_cache[key] = proto


def clear_protocol_cache() -> None:
    with _proto_lock:
        _proto_cache.clear()


# ---------------------------------------------------------------------------
# WebSocket mínimo (stdlib) — texto JSON-RPC
# ---------------------------------------------------------------------------
class _WS:
    def __init__(self, sock):
        self.sock = sock
        self._buf = b""

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        header = bytearray()
        header.append(0x81)
        n = len(payload)
        mask_bit = 0x80
        if n < 126:
            header.append(mask_bit | n)
        elif n < 65536:
            header.append(mask_bit | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(mask_bit | 127)
            header.extend(struct.pack("!Q", n))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_text(self, timeout: float = 20.0) -> str:
        self.sock.settimeout(timeout)
        while True:
            opcode, payload = self._recv_frame()
            if opcode == 0x8:
                raise ConnectionError("websocket fechado")
            if opcode == 0x9:
                self._send_pong(payload)
                continue
            if opcode in (0x1, 0x2, 0x0):
                return payload.decode("utf-8", "replace")

    def _send_pong(self, payload: bytes) -> None:
        header = bytearray([0x8A, 0x80 | len(payload)])
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("websocket EOF")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _recv_frame(self) -> Tuple[int, bytes]:
        hdr = self._recv_exact(2)
        opcode = hdr[0] & 0x0F
        masked = bool(hdr[1] & 0x80)
        n = hdr[1] & 0x7F
        if n == 126:
            n = struct.unpack("!H", self._recv_exact(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", self._recv_exact(8))[0]
        mask = self._recv_exact(4) if masked else b""
        payload = self._recv_exact(n)
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


def _ws_connect(host: str, port: int, use_tls: bool, timeout: float, verify: Optional[bool]) -> _WS:
    raw = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        ctx = _ssl_context(verify)
        raw = ctx.wrap_socket(raw, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        "GET /api/current HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n" % (host, port, key)
    )
    raw.sendall(req.encode("ascii"))
    buf = b""
    raw.settimeout(timeout)
    while b"\r\n\r\n" not in buf:
        chunk = raw.recv(4096)
        if not chunk:
            raw.close()
            raise ConnectionError("handshake websocket incompleto")
        buf += chunk
        if len(buf) > 65536:
            raw.close()
            raise ConnectionError("handshake websocket excessivo")
    head, _, rest = buf.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
    if " 101 " not in status_line and not status_line.endswith(" 101"):
        raw.close()
        raise ConnectionError("websocket recusado: %s" % status_line[:80])
    accept_expected = base64.b64encode(
        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
    ).decode("ascii")
    if accept_expected.encode("ascii") not in head:
        # alguns proxies omitem; ainda assim tentamos se o status for 101
        pass
    ws = _WS(raw)
    ws._buf = rest
    return ws


class TrueNASClient:
    def __init__(
        self,
        host: str,
        api_key: str,
        scheme: str = "https",
        port: Optional[int] = None,
        timeout: float = 12.0,
        verify_ssl: Optional[bool] = None,
    ):
        self.host = host
        self.api_key = api_key or ""
        self.scheme = scheme or "https"
        self.port = int(port or (443 if self.scheme == "https" else 80))
        self.timeout = float(timeout)
        self.verify_ssl = VERIFY_SSL if verify_ssl is None else bool(verify_ssl)
        self._rpc_id = 0
        self._ws = None
        self._ws_authed = False

    @property
    def key(self) -> str:
        return host_key(self.host, self.port, self.scheme)

    def close(self) -> None:
        if self._ws is not None:
            try:
                self._ws.close()
            except Exception:
                pass
        self._ws = None
        self._ws_authed = False

    def detect_protocol(self) -> str:
        cached = cached_protocol(self.key)
        if cached:
            return cached
        if self._probe_ws():
            set_cached_protocol(self.key, "ws")
            return "ws"
        if self._probe_rest():
            set_cached_protocol(self.key, "rest")
            return "rest"
        # nenhum respondeu: assume ws (TrueNAS 26) e deixa a chamada falhar com erro claro
        set_cached_protocol(self.key, "ws")
        return "ws"

    def _probe_ws(self) -> bool:
        try:
            ws = _ws_connect(self.host, self.port, self.scheme == "https", min(self.timeout, 4.0), self.verify_ssl)
            ws.close()
            return True
        except Exception:
            if self.scheme == "https":
                try:
                    ws = _ws_connect(self.host, 80 if self.port == 443 else self.port, False, min(self.timeout, 3.0), self.verify_ssl)
                    ws.close()
                    self.scheme = "http"
                    self.port = 80 if self.port == 443 else self.port
                    return True
                except Exception:
                    return False
            return False

    def _probe_rest(self) -> bool:
        try:
            data, status = self._rest("GET", "/api/v2.0/system/info")
            return status == 200 or (isinstance(status, int) and status in (401, 403))
        except Exception:
            return False

    def call(self, method: str, params=None) -> Any:
        proto = self.detect_protocol()
        if proto == "ws":
            try:
                return self._ws_call(method, params or [])
            except Exception:
                # se o cache apontava ws mas a chamada falhou de forma de conexão, tenta REST uma vez
                if cached_protocol(self.key) == "ws":
                    try:
                        mapped = self._rpc_to_rest(method, params or [])
                        if mapped:
                            http_method, path, body = mapped
                            data, status = self._rest(http_method, path, body)
                            if status == 200:
                                set_cached_protocol(self.key, "rest")
                                return data
                    except Exception:
                        pass
                raise
        mapped = self._rpc_to_rest(method, params or [])
        if not mapped:
            raise RuntimeError("método %s sem equivalente REST" % method)
        http_method, path, body = mapped
        data, status = self._rest(http_method, path, body)
        if status != 200:
            raise RuntimeError("REST %s HTTP %s" % (path, status))
        return data

    def request(self, method: str, path: str, body=None) -> Tuple[Any, Any]:
        """Compatível com o antigo _tn_request(ip, cfg, method, path, body)."""
        proto = self.detect_protocol()
        if proto == "ws":
            try:
                result = self._ws_from_rest(method, path, body)
                return result, 200
            except Exception as e:
                # fallback REST se ainda não tínhamos certeza
                try:
                    data, status = self._rest(method, path, body)
                    if status == 200:
                        set_cached_protocol(self.key, "rest")
                        return data, 200
                except Exception:
                    pass
                return None, str(e)[:80]
        return self._rest(method, path, body)

    def post_json(self, path: str, payload) -> Tuple[int, bytes, Optional[str]]:
        """Compatível com _tn_post_json: (status, raw_bytes, err_name)."""
        proto = self.detect_protocol()
        if proto == "ws":
            try:
                result = self._ws_from_rest("POST", path, payload)
                raw = json.dumps(result).encode("utf-8")
                return 200, raw, None
            except Exception as e:
                name = type(e).__name__
                msg = str(e)
                if "401" in msg or "EAUTH" in msg or "Not authenticated" in msg:
                    return 401, msg.encode("utf-8"), None
                if "403" in msg or "EPERM" in msg or "permission" in msg.lower():
                    return 403, msg.encode("utf-8"), None
                try:
                    return self._rest_raw("POST", path, payload)
                except Exception as e2:
                    return 0, b"", type(e2).__name__
        return self._rest_raw("POST", path, payload)

    def reboot(self, delay: int = 3) -> Tuple[bool, str]:
        try:
            self.call("system.reboot", ["Reinício solicitado via Monitor NAS", {"delay": int(delay)}])
            return True, "system.reboot"
        except Exception as e:
            # fallback REST explícito
            status, raw, err = self.post_json("/api/v2.0/system/reboot", {
                "reason": "Reinício solicitado via Monitor NAS",
                "delay": int(delay),
            })
            if err:
                return False, "Falha ao contatar a API do TrueNAS (%s)." % err
            if status in (200, 201, 202, 204):
                return True, "HTTP %d" % status
            if status in (401, 403):
                return False, "A API Key do TrueNAS deste servidor não tem permissão para reiniciar (HTTP %d)." % status
            return False, "A API do TrueNAS recusou o reinício (%s)." % (str(e)[:80],)

    # ----- websocket -----
    def _ensure_ws(self) -> None:
        if self._ws is not None and self._ws_authed:
            return
        use_tls = self.scheme == "https"
        self._ws = _ws_connect(self.host, self.port, use_tls, self.timeout, self.verify_ssl)
        ok = self._ws_call_raw("auth.login_with_api_key", [self.api_key])
        if ok is True or ok == {"response_type": "SUCCESS"}:
            self._ws_authed = True
            return
        # TrueNAS 26+: login_ex
        try:
            res = self._ws_call_raw("auth.login_ex", [{
                "mechanism": "API_KEY_PLAIN",
                "api_key": self.api_key,
            }])
            if res is True or (isinstance(res, dict) and res.get("response_type") == "SUCCESS"):
                self._ws_authed = True
                return
        except Exception:
            pass
        self.close()
        raise RuntimeError("falha na autenticação WebSocket do TrueNAS")

    def _ws_call(self, method: str, params) -> Any:
        try:
            self._ensure_ws()
            return self._ws_call_raw(method, params)
        except Exception:
            self.close()
            self._ensure_ws()
            return self._ws_call_raw(method, params)

    def _ws_call_raw(self, method: str, params) -> Any:
        self._rpc_id += 1
        rid = self._rpc_id
        req = {"jsonrpc": "2.0", "id": rid, "method": method, "params": list(params or [])}
        self._ws.send_text(json.dumps(req))
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            raw = self._ws.recv_text(timeout=max(0.5, deadline - time.time()))
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("id") != rid:
                continue  # evento
            if "error" in msg:
                err = msg.get("error") or {}
                raise RuntimeError(str(err.get("message") or err)[:180])
            return msg.get("result")
        raise TimeoutError("timeout JSON-RPC %s" % method)

    def _ws_from_rest(self, method: str, path: str, body=None) -> Any:
        parsed = urllib.parse.urlsplit(path)
        base = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        if method.upper() == "GET" and base == "/api/v2.0/core/get_jobs":
            jid = (qs.get("id") or [None])[0]
            if jid is not None:
                return self._ws_call("core.get_jobs", [[["id", "=", int(jid)]]])
            return self._ws_call("core.get_jobs", [])
        table = _REST_GET if method.upper() == "GET" else _REST_POST
        if base not in table:
            raise RuntimeError("caminho REST sem mapeamento JSON-RPC: %s" % base)
        rpc, builder = table[base]
        params = builder(qs, body) if method.upper() == "GET" else builder(body)
        return self._ws_call(rpc, params)

    def _rpc_to_rest(self, method: str, params):
        rev = {
            "system.info": ("GET", "/api/v2.0/system/info", None),
            "pool.query": ("GET", "/api/v2.0/pool", None),
            "disk.query": ("GET", "/api/v2.0/disk", None),
            "app.query": ("GET", "/api/v2.0/app", None),
            "interface.query": ("GET", "/api/v2.0/interface", None),
            "alert.list": ("GET", "/api/v2.0/alert/list", None),
            "core.get_jobs": ("GET", "/api/v2.0/core/get_jobs", None),
            "system.reboot": ("POST", "/api/v2.0/system/reboot", {
                "reason": params[0] if params else "Reinício solicitado via Monitor NAS",
                "options": params[1] if len(params) > 1 else {"delay": 3},
            }),
            "app.upgrade": ("POST", "/api/v2.0/app/upgrade", {"app_name": params[0] if params else ""}),
            "app.pull_images": ("POST", "/api/v2.0/app/pull_images", {
                "app_name": params[0] if params else "",
                "options": params[1] if len(params) > 1 else {"redeploy": True},
            }),
        }
        if method == "core.get_jobs" and params:
            try:
                filt = params[0]
                if isinstance(filt, list) and filt and isinstance(filt[0], list) and len(filt[0]) >= 3:
                    return ("GET", "/api/v2.0/core/get_jobs?id=%s" % filt[0][2], None)
            except Exception:
                pass
        return rev.get(method)

    # ----- REST -----
    def _rest(self, method: str, path: str, body=None) -> Tuple[Any, Any]:
        status, raw, err = self._rest_raw(method, path, body)
        if err:
            return None, err
        if status != 200:
            return None, status
        try:
            return json.loads(raw.decode("utf-8", "replace")), 200
        except Exception as e:
            return None, str(e)[:80]

    def _rest_raw(self, method: str, path: str, body=None) -> Tuple[int, bytes, Optional[str]]:
        conn = None
        try:
            if self.scheme == "https":
                conn = http.client.HTTPSConnection(
                    self.host, self.port, timeout=self.timeout, context=_ssl_context(self.verify_ssl)
                )
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            data = json.dumps(body).encode() if body is not None else None
            hdrs = {"Authorization": "Bearer " + self.api_key, "Accept": "application/json"}
            if data is not None:
                hdrs["Content-Type"] = "application/json"
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read(2 * 1024 * 1024)
            return resp.status, raw, None
        except Exception as e:
            return 0, b"", type(e).__name__
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass


def client_from_cfg(ip: str, cfg_tn: dict, timeout: float = 12.0) -> TrueNASClient:
    cfg_tn = cfg_tn or {}
    scheme = cfg_tn.get("scheme") or "https"
    port = int(cfg_tn.get("port") or (443 if scheme == "https" else 80))
    key = cfg_tn.get("key") or cfg_tn.get("api_key") or os.environ.get("API_KEY") or os.environ.get("TRUENAS_API_KEY") or ""
    return TrueNASClient(ip, key, scheme=scheme, port=port, timeout=timeout)
