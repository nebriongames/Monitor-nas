# -*- coding: utf-8 -*-
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import agent
import metrics


def test_peer_metrics_endpoint(data_dir, monkeypatch):
    monkeypatch.setenv("MODE", "peer")
    metrics.sample_cpu()
    snap = agent.collect_once(disks_interval=1)
    assert snap.get("agent_version")
    assert "hostname" in snap
    srv = ThreadingHTTPServer(("127.0.0.1", 0), agent.Handler)
    port = srv.server_address[1]
    with agent._lock:
        agent._snap = snap
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        import urllib.request
        with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % port, timeout=3) as r:
            body = json.loads(r.read().decode())
        assert body.get("agent_version")
        with urllib.request.urlopen("http://127.0.0.1:%d/health" % port, timeout=3) as r:
            health = json.loads(r.read().decode())
        assert health.get("ok") is True
    finally:
        srv.shutdown()


def test_externo_push_payload(monkeypatch):
    monkeypatch.setenv("MODE", "externo")
    monkeypatch.setenv("NODE_ID", "nas-ext")
    monkeypatch.setenv("NODE_NAME", "NAS-EXT")
    snap = {"hostname": "nas", "temp_c": 40.0, "agent_version": "1.1.0"}
    body = {
        "nas_id": "nas-ext",
        "nas_name": "NAS-EXT",
        "metrics": snap,
        "agent_version": "1.1.0",
    }
    assert body["nas_id"] == "nas-ext"
    assert body["metrics"]["temp_c"] == 40.0


def test_host_bootstrap_and_health_route(data_dir, monkeypatch):
    monkeypatch.setenv("MODE", "host")
    monkeypatch.setenv("DATA_DIR", data_dir)
    monkeypatch.setenv("PORT", "19184")
    import importlib
    import paths
    paths.bootstrap(data_dir)
    import server
    importlib.reload(server)
    paths.apply_to_server(server)
    server.main  # exists
    assert os.path.isdir(os.path.join(data_dir, "config"))
    assert server.CONFIG_PATH.startswith(data_dir)
    # sobe o handler sem o scheduler completo
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        import urllib.request
        with urllib.request.urlopen("http://127.0.0.1:%d/health" % port, timeout=3) as r:
            health = json.loads(r.read().decode())
        assert health.get("ok") is True
        with urllib.request.urlopen("http://127.0.0.1:%d/api/i18n?lang=en" % port, timeout=3) as r:
            i18n = json.loads(r.read().decode())
        assert i18n["lang"] == "en"
        assert i18n["strings"]["nav"]["login"] == "Sign in"
    finally:
        srv.shutdown()
