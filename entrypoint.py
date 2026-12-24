#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Docker entrypoint for Monitor NAS.

Every install runs the full web panel plus agent/push endpoints.
Legacy ROLE/MODE values are accepted silently and ignored.
PUID/PGID (default 568:568) own files created under /data.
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


def _ids():
    try:
        puid = int(os.environ.get("PUID") or "568")
    except Exception:
        puid = 568
    try:
        pgid = int(os.environ.get("PGID") or "568")
    except Exception:
        pgid = 568
    return puid, pgid


def _chown_tree(path: str, uid: int, gid: int) -> None:
    try:
        os.chown(path, uid, gid)
    except OSError:
        return
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            try:
                os.chown(os.path.join(root, name), uid, gid)
            except OSError:
                pass


def apply_puid_pgid() -> None:
    puid, pgid = _ids()
    data = os.path.abspath(os.environ.get("DATA_DIR", "/data"))
    try:
        os.makedirs(data, exist_ok=True)
    except OSError:
        pass
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        _chown_tree(data, puid, pgid)
        try:
            os.setgid(pgid)
        except OSError:
            pass
        try:
            os.setuid(puid)
        except OSError:
            pass
    else:
        _chown_tree(data, puid, pgid)


def main():
    os.environ.setdefault("DATA_DIR", "/data")
    os.environ.setdefault("TRUENAS_URL", "https://127.0.0.1")
    import paths
    paths.bootstrap()
    apply_puid_pgid()
    try:
        paths.bootstrap()
    except Exception:
        pass

    import server
    paths.apply_to_server(server)
    server.MONITOR_VERSION = paths.MONITOR_VERSION
    print("Monitor NAS listening on %s:%s (DATA_DIR=%s)" % (
        getattr(server, "BIND", "0.0.0.0"), getattr(server, "PORT", 9184), paths.DATA_DIR), flush=True)
    server.main()


if __name__ == "__main__":
    main()
