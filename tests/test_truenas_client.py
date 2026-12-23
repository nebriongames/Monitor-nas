# -*- coding: utf-8 -*-
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import truenas_client
from truenas_client import TrueNASClient, clear_protocol_cache


class RestHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/api/v2.0/system/info"):
            body = json.dumps({"version": "TrueNAS-24.10", "uptime_seconds": 10}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def test_rest_fallback_when_ws_missing():
    clear_protocol_cache()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), RestHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cli = TrueNASClient("127.0.0.1", "test-key", scheme="http", port=port, timeout=3)
        proto = cli.detect_protocol()
        assert proto == "rest"
        data, status = cli.request("GET", "/api/v2.0/system/info")
        assert status == 200
        assert data["version"].startswith("TrueNAS")
        # cache: segunda detecção não precisa re-sondar com sucesso diferente
        assert cli.detect_protocol() == "rest"
        cli.close()
    finally:
        srv.shutdown()


def test_ws_jsonrpc_login_and_call(monkeypatch):
    clear_protocol_cache()

    class FakeWS:
        def __init__(self):
            self.sent = []
            self.q = []

        def send_text(self, text):
            msg = json.loads(text)
            self.sent.append(msg)
            if msg["method"] == "auth.login_with_api_key":
                self.q.append({"jsonrpc": "2.0", "id": msg["id"], "result": True})
            elif msg["method"] == "system.info":
                self.q.append({"jsonrpc": "2.0", "id": msg["id"], "result": {"version": "TrueNAS-26.04"}})
            else:
                self.q.append({"jsonrpc": "2.0", "id": msg["id"], "result": []})

        def recv_text(self, timeout=20.0):
            return json.dumps(self.q.pop(0))

        def close(self):
            pass

    fake = FakeWS()
    monkeypatch.setattr(truenas_client, "_ws_connect", lambda *a, **k: fake)
    cli = TrueNASClient("nas.local", "abc", scheme="https", port=443, timeout=3)
    truenas_client.set_cached_protocol(cli.key, "ws")
    info = cli.call("system.info", [])
    assert info["version"] == "TrueNAS-26.04"
    assert any(m["method"] == "auth.login_with_api_key" for m in fake.sent)
    data, status = cli.request("GET", "/api/v2.0/pool")
    assert status == 200
    cli.close()


def test_verify_ssl_default_false():
    assert truenas_client.VERIFY_SSL is False
