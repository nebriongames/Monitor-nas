#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ponto de entrada da imagem Docker do Monitor NAS.

MODE=host     — servidor web completo
MODE=peer     — agente LAN (/metrics)
MODE=externo  — agente remoto (push + comandos)
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(ROOT, "app")
if APP not in sys.path:
    sys.path.insert(0, APP)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

MODE = (os.environ.get("MODE") or "host").strip().lower()
if MODE in ("external", "remote", "push"):
    MODE = "externo"
if MODE in ("local", "agent"):
    MODE = "peer"


def main():
    os.environ.setdefault("DATA_DIR", "/data")
    import paths
    paths.bootstrap()

    if MODE == "peer":
        import agent
        print("Monitor NAS modo peer (porta %s)" % agent.PORT, flush=True)
        agent.run_peer()
        return
    if MODE == "externo":
        import agent
        print("Monitor NAS modo externo (push para %s)" % (agent.PUSH_URL or "(não configurado)"), flush=True)
        agent.run_externo()
        return
    if MODE != "host":
        print("MODE inválido: %s (use host, peer ou externo)" % MODE, flush=True)
        sys.exit(2)

    import server
    paths.apply_to_server(server)
    server.MONITOR_VERSION = paths.MONITOR_VERSION
    print("Monitor NAS modo host em %s:%s (DATA_DIR=%s)" % (
        getattr(server, "BIND", "0.0.0.0"), getattr(server, "PORT", 9184), paths.DATA_DIR), flush=True)
    server.main()


if __name__ == "__main__":
    main()
