#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ponto de entrada da imagem Docker do Monitor NAS.

ROLE=central  — servidor web completo (MODE=host legado)
ROLE=peer     — agente LAN (/metrics)
ROLE=externo  — agente remoto (push + comandos)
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

from runtime_cfg import resolve_role

ROLE = resolve_role()


def main():
    os.environ.setdefault("DATA_DIR", "/data")
    import paths
    paths.bootstrap()

    if ROLE == "peer":
        import agent
        print("Monitor NAS papel peer (porta %s)" % agent.PORT, flush=True)
        agent.run_peer()
        return
    if ROLE == "externo":
        import agent
        print("Monitor NAS papel externo (push para %s)" % (agent.PUSH_URL or "(não configurado)"), flush=True)
        agent.run_externo()
        return
    if ROLE != "central":
        print("ROLE inválido: %s (use central, peer ou externo)" % ROLE, flush=True)
        sys.exit(2)

    import server
    paths.apply_to_server(server)
    server.MONITOR_VERSION = paths.MONITOR_VERSION
    print("Monitor NAS papel central em %s:%s (DATA_DIR=%s)" % (
        getattr(server, "BIND", "0.0.0.0"), getattr(server, "PORT", 9184), paths.DATA_DIR), flush=True)
    server.main()


if __name__ == "__main__":
    main()
