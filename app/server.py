#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Monitor NAS — servidor host, leve, somente biblioteca padrão do Python 3.

- Varre as sub-redes configuradas (ou a /24 do IP local) uma vez ao iniciar
  e depois a cada SCAN_INTERVAL_SEC segundos (padrão 3600 = 1 hora).
- Servidores com faixa dedicada são sempre verificados (TCP + UDP).
- Host local: TCP e UDP lidos com exatidão de /proc/net/{tcp,tcp6,udp,udp6}
  e do Docker (/var/run/docker.sock, somente leitura) — sem tráfego de rede.
- Outros IPs: TCP por connect_ex; UDP só é marcado quando o serviço responde
  (sem falso positivo; UDP silencioso fica como "não confirmado").
- Serve a interface (index.html) e uma API JSON simples.
"""
import concurrent.futures as cf
import errno
import hashlib
import html
import hmac
import secrets
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zoneinfo import ZoneInfo

APP_DIR = os.path.dirname(os.path.abspath(__file__))
import sys
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)
import lan_devices
import runtime_cfg
DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", "/data"))
CONFIG_DIR = os.path.join(DATA_DIR, "config")
HISTORY_DIR = os.path.join(DATA_DIR, "history")
# BSL-43: versão do sistema Monitor NAS (exibida no cabeçalho e no card do host)
MONITOR_VERSION = os.environ.get("MONITOR_VERSION", "1.4.2")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
LAST_SCAN_PATH = os.path.join(HISTORY_DIR, "last_scan.json")
INDEX_PATH = os.path.join(APP_DIR, "index.html")
AUTH_PATH = os.path.join(CONFIG_DIR, "auth.json")
AUDIT_LOG_PATH = os.path.join(CONFIG_DIR, "auth_audit.log")
TELEGRAM_PATH = os.path.join(DATA_DIR, "telegram.json")
TELEGRAM_STATE_PATH = os.path.join(CONFIG_DIR, "telegram_state.json")
TEMP_DAILY_PATH = os.path.join(HISTORY_DIR, "temp_daily.json")
CPU_TEMP_HISTORY_PATH = os.path.join(HISTORY_DIR, "cpu_temp_history.json")  # BSL-42: amostras de 1 em 1 min


def _data_or_app(name):
    """Arquivos persistentes ficam em DATA_DIR/config (Docker) — sem fallback para a pasta do app."""
    return os.path.join(CONFIG_DIR, name)


DIAG_FRESH_SEC = int(os.environ.get("DIAG_FRESH_SEC", "900"))
SESSION_IDLE_SEC = int(os.environ.get("SESSION_IDLE_SEC", "7200"))
SESSION_MAX_SEC = int(os.environ.get("SESSION_MAX_SEC", "43200"))
BRUTE_WINDOW_SEC = int(os.environ.get("BRUTE_WINDOW_SEC", "600"))
BRUTE_MAX_FAILS = int(os.environ.get("BRUTE_MAX_FAILS", "5"))
BRUTE_LOCK_SEC = int(os.environ.get("BRUTE_LOCK_SEC", "900"))
COOKIE_NAME = "mr_session"
DOCKER_SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
PROC_NET = os.environ.get("PROC_NET", "/proc/net")

def _listen_port(default=9184):
    try:
        n = int(str(os.environ.get("PORT") or default).strip() or default)
        if 1 <= n <= 65535:
            return n
    except (TypeError, ValueError):
        pass
    return int(default)


PORT = _listen_port(9184)
BIND = os.environ.get("BIND", "0.0.0.0")
SCAN_INTERVAL_SEC = int(os.environ.get("SCAN_INTERVAL_SEC", "60"))
def _detect_local_ip():
    env = (os.environ.get("LOCAL_IP") or os.environ.get("NODE_IP") or "").strip()
    if env:
        return env
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"

LOCAL_IP = _detect_local_ip()
ENV_SUBNETS = os.environ.get("SUBNETS", "")
MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "24"))
CONNECT_TIMEOUT = float(os.environ.get("CONNECT_TIMEOUT", "0.25"))
UDP_TIMEOUT = float(os.environ.get("UDP_TIMEOUT", "0.6"))
HTTP_TIMEOUT = float(os.environ.get("HTTP_TIMEOUT", "0.8"))
MANUAL_MIN_GAP_SEC = int(os.environ.get("MANUAL_MIN_GAP_SEC", "60"))
TZ = ZoneInfo(os.environ.get("TZ", "America/Sao_Paulo"))

COMMON_PORTS = sorted(set(
    [21, 22, 23, 53, 80, 81, 139, 443, 445, 515, 548, 554, 631, 1883, 2049, 3000,
     3306, 3307, 3389, 5000, 5001, 5432, 5900, 6379, 7350, 7351, 8000, 8006,
     8080, 8081, 8123, 8443, 8888, 9000, 9062, 9090]
))
DISCOVERY_PORTS = [80, 443, 22, 445, 139, 53, 8080, 3389, 548, 5000, 8443, 21, 23]
# portas UDP comuns com resposta conhecida (outros IPs)
COMMON_UDP_PORTS = [53, 123, 137, 161, 500, 1900, 5353]

WELL_KNOWN = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    81: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 139: "SMB (NetBIOS)",
    143: "IMAP", 161: "SNMP", 443: "HTTPS", 445: "SMB (compartilhamento)",
    500: "IKE/IPsec", 515: "Impressora (LPD)", 548: "AFP (Apple)",
    554: "RTSP (câmera)", 631: "Impressora (IPP)", 1883: "MQTT",
    1900: "UPnP/SSDP", 2049: "NFS", 3000: "Web (3000)",
    3306: "MySQL/MariaDB", 3307: "MySQL/MariaDB",
    3389: "Área de trabalho remota (RDP)", 5000: "Web (5000) / UPnP",
    5001: "Web HTTPS (5001)", 5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 7350: "TrueNAS (7350)", 7351: "TrueNAS (7351)",
    8000: "Web (8000)", 8006: "Proxmox", 8080: "Web (8080)", 8081: "Web (8081)",
    8123: "Home Assistant", 8443: "HTTPS (8443)", 8888: "Web (8888)",
    9000: "Web (9000)", 9062: "Web (9062)", 9090: "Web (9090)",
}
TLS_PORTS = {443, 8443, 5001, 9443}
NON_WEB_PORTS = {21, 22, 23, 25, 53, 110, 139, 143, 445, 515, 548, 554, 631,
                 1883, 2049, 3306, 3307, 3389, 5432, 5900, 6379}

DEFAULT_IP_RANGES = {}
DEFAULT_ALIASES = {}
CONFIG_VERSION = 4
CONFIG_DIR = os.path.join(DATA_DIR, "config")
PUSH_DESTINATIONS_PATH = os.path.join(CONFIG_DIR, "push_destinations.json")

DEFAULT_CONFIG = {
    "version": CONFIG_VERSION,
    "subnets": [],
    "extra_ports": [],
    "host_aliases": dict(DEFAULT_ALIASES),
    "port_labels": {},
    "ip_ranges": json.loads(json.dumps(DEFAULT_IP_RANGES)),
    "ip_ports": {},
    "servers": [],
    "truenas_keys": {},
    "nas_color_schemes": None,
    "nas_color_map": {},
    "device_links": {},
    "scan_interval_min": runtime_cfg.SCAN_INTERVAL_MIN_DEFAULT,
    "max_plugin_tabs": runtime_cfg.MAX_PLUGIN_TABS,
    "servers_per_row": runtime_cfg.SERVERS_PER_ROW_DEFAULT,
    "devices_per_row": runtime_cfg.DEVICES_PER_ROW_DEFAULT,
    "plugins": [dict(x) for x in runtime_cfg.DEFAULT_PLUGINS],
    "monitored_devices": [],
    "push_destinations": [],
}

_lock = threading.RLock()
_scan_lock = threading.Lock()
_discovery = {"running": False, "hosts": [], "at": None, "error": None}
_state = {
    "scanning": False,
    "scan_started_at": None,
    "last_scan_at": None,
    "last_scan_epoch": None,
    "last_duration_sec": None,
    "next_scan_epoch": None,
    "last_manual_epoch": None,
    "last_error": None,
    "hosts": [],
    "docker": {"available": False, "error": None, "containers": 0},
    "local_sockets": {"available": False},
    "scans_done": 0,
}


# ---------------------------------------------------------------- progresso
_prog_lock = threading.Lock()
_progress = {
    "running": False, "percent": 0, "phase": "Aguardando", "detail": "",
    "done_steps": 0, "total_steps": 0, "started_at": None, "started_epoch": None,
    "finished_at": None, "elapsed_sec": 0, "trigger": None,
}
# pesos (início, fim) de cada fase no percentual total
PHASE_SPAN = {
    "descoberta": (0, 30),
    "local": (30, 36),
    "dedicados": (36, 72),
    "outros": (72, 86),
    "identificacao": (86, 99),
}


def prog_start(trigger):
    with _prog_lock:
        _progress.update({"running": True, "percent": 0, "phase": "Iniciando",
                          "detail": "Preparando verificação…", "done_steps": 0, "total_steps": 0,
                          "started_at": fmt(now_local()), "started_epoch": time.time(),
                          "finished_at": None, "elapsed_sec": 0, "trigger": trigger})


def prog_set(phase_key, phase, detail, done, total):
    a, b = PHASE_SPAN.get(phase_key, (0, 100))
    frac = (float(done) / total) if total else 1.0
    pct = int(round(a + (b - a) * max(0.0, min(1.0, frac))))
    with _prog_lock:
        # nunca anda para trás dentro da mesma verificação
        _progress.update({"phase": phase, "detail": detail, "done_steps": int(done),
                          "total_steps": int(total), "percent": max(_progress["percent"], pct)})
        if _progress["started_epoch"]:
            _progress["elapsed_sec"] = round(time.time() - _progress["started_epoch"], 1)


def prog_end(ok=True, error=None):
    with _prog_lock:
        if _progress["started_epoch"]:
            _progress["elapsed_sec"] = round(time.time() - _progress["started_epoch"], 1)
        _progress.update({"running": False, "finished_at": fmt(now_local()),
                          "percent": 100 if ok else _progress["percent"],
                          "phase": "Concluído" if ok else "Erro",
                          "detail": "Verificação concluída." if ok else ("Erro: %s" % error)})


def prog_snapshot():
    with _prog_lock:
        p = dict(_progress)
    if p["running"] and p["started_epoch"]:
        p["elapsed_sec"] = round(time.time() - p["started_epoch"], 1)
    p.pop("started_epoch", None)
    return p


def now_local():
    return datetime.now(TZ)


def fmt(dt):
    return dt.strftime("%d/%m/%Y %H:%M:%S") if dt else None


def log(*a):
    print(fmt(now_local()), *a, flush=True)


def ip_key(ip):
    try:
        return tuple(int(o) for o in ip.split("."))
    except Exception:
        return (999, 999, 999, 999)


# ---------------------------------------------------------------- config
def _valid_range(v):
    try:
        a, b = int(v[0]), int(v[1])
        return 1 <= a <= b <= 65535 and (b - a) <= 1000
    except Exception:
        return False


def dedicated_ips_of(cfg):
    ips = []
    seen = set()
    for s in (cfg or {}).get("servers") or []:
        ip = s.get("ip") if isinstance(s, dict) else None
        if ip and ip not in seen:
            seen.add(ip)
            ips.append(ip)
    if not ips:
        for ip in ((cfg or {}).get("ip_ranges") or {}):
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
    return ips


def is_nas_ip(cfg, ip):
    return ip in dedicated_ips_of(cfg)


def ports_for_ip(cfg, ip):
    ports_map = (cfg or {}).get("ip_ports") or {}
    if ip in ports_map:
        return list(ports_map.get(ip) or [])
    for s in (cfg or {}).get("servers") or []:
        if isinstance(s, dict) and s.get("ip") == ip:
            return list(s.get("port_list") or [])
    rng = ((cfg or {}).get("ip_ranges") or {}).get(ip)
    if isinstance(rng, (list, tuple)) and len(rng) >= 2 and rng[0] and rng[1]:
        try:
            a, b = int(rng[0]), int(rng[1])
            if 1 <= a <= b <= 65535:
                return list(range(a, b + 1))
        except Exception:
            return []
    return []


def _ensure_local_server(servers):
    servers = list(servers or [])
    local_ip = LOCAL_IP
    found = None
    for s in servers:
        if s.get("local") or s.get("ip") == local_ip:
            found = s
            break
    if found:
        found["local"] = True
        if not found.get("name"):
            found["name"] = runtime_cfg.derive_node_name()
        return servers, False
    name = runtime_cfg.derive_node_name()
    entry = runtime_cfg.sanitize_server_entry({
        "name": name,
        "ip": local_ip,
        "ports": "",
        "local": True,
    })
    if entry:
        servers.insert(0, entry)
        return servers, True
    return servers, False


def _apply_servers_to_cfg(out, servers):
    servers, _ = _ensure_local_server(servers)
    ranges, port_map = runtime_cfg.derive_ip_maps(servers)
    out["servers"] = servers
    out["ip_ranges"] = {ip: span for ip, span in ranges.items() if span}
    out["ip_ports"] = port_map
    aliases = dict(out.get("host_aliases") or {})
    for s in servers:
        if s.get("name"):
            aliases[s["ip"]] = s["name"]
    out["host_aliases"] = aliases
    return out


def load_config():
    os.makedirs(DATA_DIR, exist_ok=True); os.makedirs(CONFIG_DIR, exist_ok=True); os.makedirs(HISTORY_DIR, exist_ok=True)
    if not os.path.exists(CONFIG_PATH):
        fresh = json.loads(json.dumps(DEFAULT_CONFIG))
        _apply_servers_to_cfg(fresh, [])
        save_config(fresh)
        return json.loads(json.dumps(fresh))
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as e:
        log("config.json inválido, usando padrão:", e)
        cfg = {}
    out = json.loads(json.dumps(DEFAULT_CONFIG))
    if isinstance(cfg.get("truenas_keys"), dict):
        out["truenas_keys"] = cfg["truenas_keys"]
    else:
        out.setdefault("truenas_keys", {})
    for k in ("subnets", "extra_ports", "host_aliases", "port_labels"):
        if k in cfg and isinstance(cfg[k], type(out[k])):
            out[k] = cfg[k]
    changed = False
    servers = runtime_cfg.sanitize_servers(cfg.get("servers"))
    if not servers and isinstance(cfg.get("ip_ranges"), dict):
        servers = runtime_cfg.servers_from_legacy_ranges(cfg.get("ip_ranges"), cfg.get("host_aliases") or {})
        changed = True
    if int(cfg.get("version") or 1) < CONFIG_VERSION:
        for ip, alias in DEFAULT_ALIASES.items():
            out["host_aliases"].setdefault(ip, alias)
        changed = True
    if isinstance(cfg.get("infos_ports"), dict):
        out["infos_ports"] = cfg["infos_ports"]
    try:
        from nas_colors import effective_schemes, effective_color_map, schemes_are_default
        schemes = effective_schemes(cfg)
        out["nas_color_schemes"] = None if schemes_are_default(schemes) else schemes
        out["nas_color_map"] = effective_color_map(cfg)
    except Exception:
        out["nas_color_schemes"] = None
        out["nas_color_map"] = {}
    out["device_links"] = lan_devices.sanitize_device_links(cfg.get("device_links"))
    if "scan_interval_min" in cfg:
        out["scan_interval_min"] = runtime_cfg.clamp_scan_interval_min(cfg.get("scan_interval_min"))
    elif os.environ.get("SCAN_INTERVAL_SEC"):
        try:
            out["scan_interval_min"] = runtime_cfg.clamp_scan_interval_min(int(os.environ.get("SCAN_INTERVAL_SEC")) // 60 or 1)
        except Exception:
            out["scan_interval_min"] = runtime_cfg.SCAN_INTERVAL_MIN_DEFAULT
    else:
        out["scan_interval_min"] = runtime_cfg.SCAN_INTERVAL_MIN_DEFAULT
    out["max_plugin_tabs"] = runtime_cfg.MAX_PLUGIN_TABS
    out["servers_per_row"] = runtime_cfg.clamp_servers_per_row(cfg.get("servers_per_row"))
    out["devices_per_row"] = runtime_cfg.clamp_devices_per_row(cfg.get("devices_per_row"))
    if "plugins" in cfg:
        out["plugins"] = runtime_cfg.sanitize_plugins(cfg.get("plugins"), fallback_env=False)
    else:
        out["plugins"] = runtime_cfg.sanitize_plugins(None, fallback_env=True)
    out["monitored_devices"] = runtime_cfg.sanitize_monitored_devices(cfg.get("monitored_devices"))
    try:
        import mesh
        dests = mesh.load_destinations(CONFIG_DIR)
        if not dests:
            dests = runtime_cfg.sanitize_push_destinations(cfg.get("push_destinations"))
        out["push_destinations"] = dests
    except Exception:
        out["push_destinations"] = runtime_cfg.sanitize_push_destinations(cfg.get("push_destinations"))
    before_local = [s.get("ip") for s in servers]
    _apply_servers_to_cfg(out, servers)
    if LOCAL_IP not in before_local:
        changed = True
    out["version"] = CONFIG_VERSION
    if changed:
        try:
            save_config(out)
        except Exception as e:
            log("não salvou migração do config:", e)
    return out


def save_config(cfg):
    os.makedirs(DATA_DIR, exist_ok=True); os.makedirs(CONFIG_DIR, exist_ok=True); os.makedirs(HISTORY_DIR, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)


def effective_subnets(cfg):
    raw = list(cfg.get("subnets") or [])
    if not raw:
        raw = [s.strip() for s in ENV_SUBNETS.split(",") if s.strip()]
    nets = []
    for s in raw:
        try:
            if "/" not in s:
                s = s + "/24"
            n = ipaddress.ip_network(s, strict=False)
            if n.version == 4 and n.num_addresses <= 1024:
                nets.append(n)
        except Exception:
            pass
    if not nets:
        try:
            ip = ipaddress.ip_address(LOCAL_IP)
            if ip.version == 4 and not ip.is_loopback:
                nets = [ipaddress.ip_network(str(ip) + "/24", strict=False)]
        except Exception:
            pass
    if not nets:
        nets = [ipaddress.ip_network("127.0.0.0/24")]
    return nets


# ---------------------------------------------------------------- docker
class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=5):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def docker_ports():
    """Retorna ({(porta_host, 'tcp'|'udp'): {container, image, state, internal, proto}}, info)."""
    info = {"available": False, "error": None, "containers": 0}
    mapping = {}
    if not hasattr(socket, "AF_UNIX"):
        info["error"] = "AF_UNIX indisponível"
        return mapping, info
    if not os.path.exists(DOCKER_SOCK):
        info["error"] = "docker.sock não montado"
        return mapping, info
    try:
        conn = _UnixHTTPConnection(DOCKER_SOCK)
        conn.request("GET", "/containers/json?all=1")
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        if resp.status != 200:
            info["error"] = "Docker API HTTP %s" % resp.status
            return mapping, info
        containers = json.loads(body.decode("utf-8", "replace"))
    except Exception as e:
        info["error"] = "Docker: %s" % e
        return mapping, info
    info["available"] = True
    info["containers"] = len(containers)
    clist = []
    for c in containers:
        names = [n.lstrip("/") for n in (c.get("Names") or [])]
        name = names[0] if names else (c.get("Id") or "")[:12]
        state = c.get("State") or ""
        image = c.get("Image") or ""
        cports = sorted({int(pp["PublicPort"]) for pp in (c.get("Ports") or []) if pp.get("PublicPort")})
        clist.append({"name": name, "image": image, "state": state,
                      "status": c.get("Status") or "", "ports": cports})
    info["container_list"] = clist
    for c in containers:
        names = [n.lstrip("/") for n in (c.get("Names") or [])]
        name = names[0] if names else (c.get("Id") or "")[:12]
        state = c.get("State") or ""
        image = c.get("Image") or ""
        for p in c.get("Ports") or []:
            pub = p.get("PublicPort")
            if not pub:
                continue
            proto = (p.get("Type") or "tcp").lower()
            entry = {"container": name, "image": image, "state": state,
                     "internal": p.get("PrivatePort"), "proto": proto}
            key = (int(pub), proto)
            prev = mapping.get(key)
            # prefere container em execução se houver duplicata (IPv4/IPv6)
            if prev is None or (prev.get("state") != "running" and state == "running"):
                mapping[key] = entry
        # containers em network_mode host não publicam portas no Docker;
        # eles aparecem em /proc/net/{tcp,udp} do NAS-1.
    return mapping, info


# ---------------------------------------------------------------- local sockets (/proc/net)
def _hex_ip4(h):
    return socket.inet_ntoa(struct.pack("<I", int(h, 16)))


def _proc_roots():
    roots = []
    for cand in (os.environ.get("PROC_ROOT"), "/host/proc", "/proc"):
        if cand and cand not in roots and os.path.isdir(cand):
            roots.append(cand)
    return roots or ["/proc"]


def local_listening():
    """Lê /proc/net do NAS-1. Retorna ({'tcp': set, 'udp': set}, info)."""
    res = {"tcp": set(), "udp": set()}
    info = {"available": False, "tcp": 0, "udp": 0}
    net_dirs = []
    if PROC_NET:
        net_dirs.append(PROC_NET)
    for root in _proc_roots():
        cand = os.path.join(root, "net")
        if cand not in net_dirs:
            net_dirs.append(cand)
    for proto in ("tcp", "udp"):
        for suffix in ("", "6"):
            lines = None
            for net_dir in net_dirs:
                path = os.path.join(net_dir, proto + suffix)
                try:
                    with open(path, "r") as f:
                        lines = f.read().splitlines()[1:]
                    break
                except Exception:
                    continue
            if lines is None:
                continue
            info["available"] = True
            for ln in lines:
                parts = ln.split()
                if len(parts) < 4:
                    continue
                local, st = parts[1], parts[3]
                if proto == "tcp" and st != "0A":  # só LISTEN
                    continue
                if proto == "udp":
                    # só sockets UDP "ouvindo" (sem conexão remota); ignora clientes UDP
                    rem = parts[2]
                    if st != "07" or not rem.endswith(":0000"):
                        continue
                try:
                    port = int(local.split(":")[1], 16)
                except Exception:
                    continue
                if port:
                    res[proto].add(port)
    info["tcp"], info["udp"] = len(res["tcp"]), len(res["udp"])
    return res, info


_port_owners_cache = {"at": 0.0, "map": {}}


def local_port_owners():
    """Mapeia porta local -> nome do processo (comm) a partir de /proc."""
    now = time.time()
    if _port_owners_cache["map"] and (now - float(_port_owners_cache["at"] or 0)) < 8.0:
        return dict(_port_owners_cache["map"])
    inode_port = {}
    net_dirs = []
    if PROC_NET:
        net_dirs.append(PROC_NET)
    for root in _proc_roots():
        cand = os.path.join(root, "net")
        if cand not in net_dirs:
            net_dirs.append(cand)
    for proto in ("tcp", "udp"):
        for suffix in ("", "6"):
            lines = None
            for net_dir in net_dirs:
                path = os.path.join(net_dir, proto + suffix)
                try:
                    with open(path, "r") as f:
                        lines = f.read().splitlines()[1:]
                    break
                except Exception:
                    continue
            if not lines:
                continue
            for ln in lines:
                parts = ln.split()
                if len(parts) < 10:
                    continue
                local, st, inode = parts[1], parts[3], parts[9]
                if proto == "tcp" and st != "0A":
                    continue
                if proto == "udp":
                    rem = parts[2]
                    if st != "07" or not rem.endswith(":0000"):
                        continue
                try:
                    port = int(local.split(":")[1], 16)
                    inode_n = int(inode)
                except Exception:
                    continue
                if port and inode_n:
                    inode_port[inode_n] = port
    owners = {}
    if not inode_port:
        return owners
    for root in _proc_roots():
        try:
            pids = [d for d in os.listdir(root) if d.isdigit()]
        except Exception:
            continue
        for pid in pids:
            fd_dir = os.path.join(root, pid, "fd")
            try:
                fds = os.listdir(fd_dir)
            except Exception:
                continue
            comm = ""
            for fd in fds:
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                except Exception:
                    continue
                if not (target.startswith("socket:[") and target.endswith("]")):
                    continue
                try:
                    inode_n = int(target[8:-1])
                except Exception:
                    continue
                port = inode_port.get(inode_n)
                if not port or port in owners:
                    continue
                if not comm:
                    try:
                        with open(os.path.join(root, pid, "comm"), "r") as f:
                            comm = (f.read() or "").strip()
                    except Exception:
                        comm = ""
                if comm:
                    owners[port] = comm[:80]
        if owners:
            break
    _port_owners_cache["at"] = time.time()
    _port_owners_cache["map"] = dict(owners)
    return owners


# ---------------------------------------------------------------- discovery helpers
def read_arp():
    res = {}
    try:
        with open("/proc/net/arp", "r") as f:
            lines = f.read().splitlines()[1:]
        for ln in lines:
            parts = ln.split()
            if len(parts) >= 6:
                ip, flags, mac = parts[0], parts[2], parts[3]
                if flags != "0x0" and mac != "00:00:00:00:00:00":
                    res[ip] = {"mac": mac, "dev": parts[5]}
    except Exception:
        pass
    return res


def tcp_open(ip, port, timeout=CONNECT_TIMEOUT):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False


def _dns_query():
    # consulta padrão A para "version.bind" não; usa "." (raiz) tipo NS
    return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01"


def udp_payload(port):
    if port == 53:
        return _dns_query()
    if port == 123:
        return b"\x1b" + 47 * b"\0"
    if port == 137:
        return (b"\x80\x94\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20" +
                b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00\x00\x21\x00\x01")
    if port == 161:
        # SNMPv1 get sysDescr.0 community public
        return bytes.fromhex("302602010004067075626c6963a019020101020100020100300e300c06082b060102010101000500")
    if port == 1900:
        return (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
    if port == 5353:
        return b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
    return b"\x00"


def udp_responds(ip, port, timeout=UDP_TIMEOUT):
    """True somente se o serviço UDP responder com dados (sem falso positivo).
    Sem resposta / ICMP port unreachable => não confirmado (não marca)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.send(udp_payload(port))
            try:
                data = s.recv(2048)
                return bool(data)
            except socket.timeout:
                return False
            except OSError:
                return False
    except Exception:
        return False


def ping(ip):
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "1", ip],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=3)
        return r.returncode == 0
    except Exception:
        return False


def reverse_dns(ip):
    return lan_devices.resolve_hostname(ip)


_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)


def http_probe(ip, port, use_tls=None, depth=0, path="/"):
    """GET / rápido (máx 4 KB). Retorna dict com title/server/status ou None."""
    if use_tls is None:
        use_tls = port in TLS_PORTS
    try:
        if use_tls:
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(ip, port, timeout=HTTP_TIMEOUT, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=HTTP_TIMEOUT)
        conn.request("GET", path or "/", headers={"User-Agent": "MonitorRede/1.0",
                                          "Accept": "text/html,*/*",
                                          "Connection": "close"})
        resp = conn.getresponse()
        data = resp.read(8192)
        server = resp.getheader("Server")
        location = resp.getheader("Location")
        conn.close()
        title = None
        m = _TITLE_RE.search(data)
        if m:
            title = m.group(1).decode("utf-8", "replace").strip()
            title = re.sub(r"\s+", " ", title)[:80]
        result = {"title": title or None, "server": (server or None),
                  "status": resp.status, "location": location,
                  "scheme": "https" if use_tls else "http"}
        if depth < 2 and resp.status in (301, 302, 303, 307, 308) and location:
            nxt = follow_local_redirect(ip, port, use_tls, location)
            if nxt:
                sub = http_probe(nxt[0], nxt[1], use_tls=nxt[2], depth=depth + 1, path=nxt[3])
                if sub and sub.get("status") and sub["status"] < 400 and sub.get("title"):
                    result["title"] = sub["title"]
                    if sub.get("server") and not result.get("server"):
                        result["server"] = sub["server"]
        return result
    except Exception:
        return None


def follow_local_redirect(ip, port, use_tls, location):
    """Resolve Location; só segue se continuar no mesmo IP."""
    try:
        base = "%s://%s:%d/" % ("https" if use_tls else "http", ip, port)
        u = urllib.parse.urlsplit(urllib.parse.urljoin(base, location.strip()))
        if u.scheme not in ("http", "https") or not u.hostname:
            return None
        hip = socket.gethostbyname(u.hostname)
        if hip != ip and not (ip == LOCAL_IP and hip in ("127.0.0.1", LOCAL_IP)):
            return None
        nport = u.port or (443 if u.scheme == "https" else 80)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        return ip, nport, (u.scheme == "https"), path
    except Exception:
        return None


def banner_probe(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(HTTP_TIMEOUT)
            if s.connect_ex((ip, port)) != 0:
                return None
            s.settimeout(0.6)
            try:
                data = s.recv(256)
            except Exception:
                return None
        if port == 22 and data.startswith(b"SSH-"):
            return data.split(b"\r")[0].split(b"\n")[0].decode("ascii", "replace")[:60]
        if port in (3306, 3307) and len(data) > 5:
            ver = data[5:].split(b"\x00")[0].decode("ascii", "replace")
            if ver and all(32 <= ord(ch) < 127 for ch in ver):
                return "MariaDB/MySQL " + ver
        return None
    except Exception:
        return None


def proto_label(tcp, udp):
    if tcp and udp:
        return "TCP/UDP"
    return "TCP" if tcp else ("UDP" if udp else None)




# ---------------------------------------------------------------- desempenho (métricas)
# Coleta local (/proc, leve) a cada 30 s; NAS locais remotos (infos) a cada 60 s.
METRICS_INTERVAL = float(os.environ.get("METRICS_INTERVAL", "30"))
REMOTE_TTL = float(os.environ.get("REMOTE_TTL", "60"))
TG_USEFUL_CHECK_SEC = float(os.environ.get("TG_USEFUL_CHECK_SEC", "30"))
# Consultas pesadas à API REST do TrueNAS (pool/disk/alert/list, system/info): cache longo em memória.
TRUENAS_POLL_SEC = float(os.environ.get("TRUENAS_POLL_SEC", "900"))
# Leitura de discos do próprio NAS-1 (/sys, smartctl se existir): no máximo a cada 60 s.
LOCAL_DISKS_TTL = float(os.environ.get("LOCAL_DISKS_TTL", "60"))
_local_disks_cache = {"next": 0.0, "disks": None}
_tn_remote_cache = {}   # ip -> {"next": epoch, "disks": ..., "alerts": [...], "metrics": {...}|None}
TRUENAS_TIMEOUT = 2.5
PROC_ROOT = os.environ.get("PROC_ROOT", "/proc")
SYS_ROOT = os.environ.get("SYS_ROOT", "/sys")
_NET_SKIP = ("lo", "docker", "veth", "br-", "virbr", "tailscale", "wg", "tun", "tap", "kube", "cni", "flannel", "dummy")

_metrics_lock = threading.Lock()
_metrics = {"local": {}, "remote": {}, "updated_at": None}
_cpu_prev = None
_net_prev = None


def _read(path):
    try:
        with open(path, "r") as f:
            return f.read()
    except Exception:
        return None


def fmt_uptime(sec):
    if sec is None:
        return None
    sec = int(sec)
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return "%dd %dh" % (d, h)
    if h:
        return "%dh %dm" % (h, m)
    return "%dm" % m


def sample_cpu():
    global _cpu_prev
    txt = _read(os.path.join(PROC_ROOT, "stat"))
    if not txt:
        return None
    parts = txt.splitlines()[0].split()
    try:
        vals = [int(x) for x in parts[1:]]
    except Exception:
        return None
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals[:8])
    prev = _cpu_prev
    _cpu_prev = (idle, total)
    if not prev:
        return None
    dt = total - prev[1]
    di = idle - prev[0]
    if dt <= 0:
        return None
    return round(max(0.0, min(100.0, 100.0 * (dt - di) / dt)), 1)


def read_ram():
    txt = _read(os.path.join(PROC_ROOT, "meminfo"))
    if not txt:
        return {}
    info = {}
    for ln in txt.splitlines():
        k, _, v = ln.partition(":")
        try:
            info[k.strip()] = int(v.strip().split()[0]) * 1024
        except Exception:
            pass
    total = info.get("MemTotal")
    avail = info.get("MemAvailable")
    if avail is None and total:
        avail = info.get("MemFree", 0) + info.get("Buffers", 0) + info.get("Cached", 0)
    if not total:
        return {}
    used = max(0, total - (avail or 0))
    gb = 1024 ** 3
    return {"ram_total_gb": round(total / gb, 1), "ram_used_gb": round(used / gb, 1),
            "ram_pct": round(100.0 * used / total, 1)}


def read_uptime():
    txt = _read(os.path.join(PROC_ROOT, "uptime"))
    try:
        sec = float(txt.split()[0])
        return {"uptime_sec": int(sec), "uptime": fmt_uptime(sec)}
    except Exception:
        return {}


def _phys_ifaces():
    txt = _read(os.path.join(PROC_ROOT, "net/dev"))
    res = {}
    if not txt:
        return res
    for ln in txt.splitlines()[2:]:
        name, _, rest = ln.partition(":")
        name = name.strip()
        if not name or name.startswith(_NET_SKIP):
            continue
        cols = rest.split()
        if len(cols) < 9:
            continue
        try:
            res[name] = (int(cols[0]), int(cols[8]))
        except Exception:
            pass
    return res


def sample_net():
    global _net_prev
    now = time.time()
    cur = _phys_ifaces()
    active = {}
    link = 0
    names = []
    for name, (rx, tx) in cur.items():
        state = (_read(os.path.join(SYS_ROOT, "class/net", name, "operstate")) or "").strip()
        if state and state != "up":
            continue
        active[name] = (rx, tx)
        names.append(name)
        try:
            sp = int((_read(os.path.join(SYS_ROOT, "class/net", name, "speed")) or "-1").strip())
            if sp > 0:
                link += sp
        except Exception:
            pass
    out = {"ifaces": sorted(names), "link_mbps": link or None, "rx_bps": None, "tx_bps": None}
    prev = _net_prev
    _net_prev = (now, active)
    if prev:
        dt = now - prev[0]
        if dt > 0.5:
            rx_d = tx_d = 0
            for name, (rx, tx) in active.items():
                if name in prev[1]:
                    prx, ptx = prev[1][name]
                    if rx >= prx:
                        rx_d += rx - prx
                    if tx >= ptx:
                        tx_d += tx - ptx
            out["rx_bps"] = int(rx_d / dt)
            out["tx_bps"] = int(tx_d / dt)
    return out


def _tn_remote_cached(ip, tn, need_metrics=False):
    """API REST do TrueNAS dos NAS locais: no máximo uma consulta pesada a cada TRUENAS_POLL_SEC (15 min)."""
    now = time.time()
    ent = _tn_remote_cache.get(ip)
    if ent and now < float(ent.get("next") or 0) and (not need_metrics or ent.get("metrics") is not None or ent.get("metrics_tried")):
        return ent
    new = dict(ent or {"disks": None, "alerts": [], "metrics": None})
    try:
        tnd, tal = truenas_disks_alerts(ip, tn)
        if tnd:
            new["disks"] = tnd
        new["alerts"] = list(tal or [])
    except Exception:
        pass
    if need_metrics:
        try:
            new["metrics"] = truenas_metrics(ip, tn)
        except Exception as e:
            new["metrics"] = {"api_ok": False, "api_error": str(e)[:80]}
        new["metrics_tried"] = True
    ok = bool(new.get("disks")) or bool((new.get("metrics") or {}).get("api_ok"))
    # em falha tenta de novo antes (5 min), sem voltar ao ritmo antigo
    new["next"] = time.time() + (TRUENAS_POLL_SEC if ok else min(300.0, TRUENAS_POLL_SEC))
    _tn_remote_cache[ip] = new
    return new


def measure_latency(ip, ports_hint=(), allow_icmp=True):
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, text=True, timeout=3) if allow_icmp else None
        if r is not None and r.returncode == 0:
            m = re.search(r"time[=<]\s*([\d.]+)\s*ms", r.stdout)
            if m:
                return round(float(m.group(1)), 2), "icmp"
    except Exception:
        pass
    cands = list(ports_hint) + [443, 80, 445, 22]
    seen = set()
    for p in cands:
        if p in seen:
            continue
        seen.add(p)
        t0 = time.time()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sk:
                sk.settimeout(0.8)
                rc = sk.connect_ex((ip, int(p)))
            dt = (time.time() - t0) * 1000.0
            # conectou ou recusou: houve resposta do host
            if rc == 0 or rc in (errno.ECONNREFUSED,):
                return round(dt, 2), "tcp"
        except Exception:
            pass
    return None, None


def _tn_request(ip, cfg_tn, method, path, body=None):
    """Cliente híbrido: WebSocket JSON-RPC /api/current, com fallback REST /api/v2.0."""
    try:
        from truenas_client import client_from_cfg
        cli = client_from_cfg(ip, cfg_tn or {}, timeout=max(TRUENAS_TIMEOUT, 8.0))
        try:
            return cli.request(method, path, body)
        finally:
            cli.close()
    except Exception as e:
        return None, str(e)[:80]


def _tn_snippet(raw, key=""):
    """Trecho curto e sanitizado da resposta do TrueNAS (remove HTML e nunca inclui a API Key)."""
    try:
        txt = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    except Exception:
        return ""
    txt = re.sub(r"<[^>]+>", " ", txt)
    txt = html.unescape(txt)
    if key:
        txt = txt.replace(key, "***")
    txt = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-]+", r"\1***", txt)
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt[:180]


def _tn_reboot_post(ip, scheme, port, key, payload):
    """POST /api/v2.0/system/reboot. Retorna (status, corpo, location, erro_conexao_aceita)."""
    if scheme == "https":
        conn = http.client.HTTPSConnection(ip, port, timeout=max(TRUENAS_TIMEOUT, 8.0),
                                           context=ssl._create_unverified_context())
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=max(TRUENAS_TIMEOUT, 8.0))
    try:
        data = json.dumps(payload).encode()
        conn.request("POST", "/api/v2.0/system/reboot", body=data, headers={
            "Authorization": "Bearer " + key, "Accept": "application/json", "Content-Type": "application/json"})
        resp = conn.getresponse()
        status = resp.status
        loc = resp.getheader("Location") or ""
        try:
            raw = resp.read(64 * 1024)
        except Exception:
            raw = b""
        return status, raw, loc, False
    except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
        # TrueNAS pode fechar a conexão logo após aceitar o reinício
        return None, b"", "", True
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _tn_reboot(ip, cfg_tn, delay=3):
    """Solicita reinício via API oficial do TrueNAS: POST /api/v2.0/system/reboot.
    TrueNAS SCALE 24.10+/25.x exige "reason"; versões antigas podem recusar (400/422) -> fallback sem reason.
    Redirecionamentos (301/302/307/308) de http -> https são seguidos por https:443.
    Retorna (ok, detalhe). Nunca inclui a API Key no retorno."""
    try:
        from truenas_client import client_from_cfg
        cli = client_from_cfg(ip, cfg_tn or {}, timeout=12.0)
        try:
            ok, detail = cli.reboot(delay=delay)
            if ok:
                return True, detail
        finally:
            cli.close()
    except Exception:
        pass
    scheme = cfg_tn.get("scheme") or "https"
    port = int(cfg_tn.get("port") or (443 if scheme == "https" else 80))
    key = cfg_tn.get("key") or ""
    payload = {"reason": "Reinício solicitado via Monitor NAS", "delay": int(delay)}
    notes = []
    try:
        status, raw, loc, accepted = _tn_reboot_post(ip, scheme, port, key, payload)
        if accepted:
            return True, "conexao_encerrada_apos_envio(RemoteDisconnected)"
        if status in (301, 302, 307, 308) and scheme != "https":
            notes.append("redirecionado de http para https")
            scheme, port = "https", 443
            status, raw, loc, accepted = _tn_reboot_post(ip, scheme, port, key, payload)
            if accepted:
                return True, "conexao_encerrada_apos_envio(RemoteDisconnected)"
        if status in (400, 422):
            notes.append("reason recusado (HTTP %d), nova tentativa sem reason" % status)
            status, raw, loc, accepted = _tn_reboot_post(ip, scheme, port, key, {"delay": int(delay)})
            if accepted:
                return True, "conexao_encerrada_apos_envio(RemoteDisconnected)"
            if status in (301, 302, 307, 308) and scheme != "https":
                scheme, port = "https", 443
                status, raw, loc, accepted = _tn_reboot_post(ip, scheme, port, key, {"delay": int(delay)})
                if accepted:
                    return True, "conexao_encerrada_apos_envio(RemoteDisconnected)"
    except Exception as e:
        return False, "Falha ao contatar a API do TrueNAS (%s)." % type(e).__name__
    if status in (200, 201, 202, 204):
        return True, "HTTP %d" % status
    snip = _tn_snippet(raw, key)
    tail = (" Resposta do TrueNAS: %s" % snip) if snip else ""
    if notes:
        tail += " [%s]" % "; ".join(notes)
    if status in (401, 403):
        return False, "A API Key do TrueNAS deste servidor não tem permissão para reiniciar (HTTP %d). Use uma chave com permissão de sistema/reboot.%s" % (status, tail)
    if status == 404:
        return False, "Endpoint de reinício não encontrado na API do TrueNAS (HTTP 404).%s" % tail
    if status in (301, 302, 307, 308):
        lt = _tn_snippet(loc, key)
        return False, "A API do TrueNAS respondeu com redirecionamento (HTTP %d%s) e não foi possível concluí-lo.%s" % (status, (" para " + lt) if lt else "", tail)
    return False, "A API do TrueNAS recusou o reinício (HTTP %s).%s" % (status, tail)


def _last_vals(graph):
    """Extrai o último ponto de um gráfico netdata/reporting como dict legenda->valor."""
    try:
        legend = graph.get("legend") or []
        data = graph.get("data") or []
        for row in reversed(data):
            if row and any(v is not None for v in row[1:]):
                return {str(legend[i]).lower(): row[i] for i in range(1, min(len(legend), len(row)))}
    except Exception:
        pass
    return {}


def _num(v):
    try:
        return float(v)
    except Exception:
        return None


def truenas_metrics(ip, cfg_tn):
    out = {"api_ok": False, "api_error": None}
    info, st = _tn_request(ip, cfg_tn, "GET", "/api/v2.0/system/info")
    if not isinstance(info, dict):
        out["api_error"] = "system/info: %s" % st
        return out
    out["api_ok"] = True
    up = _num(info.get("uptime_seconds"))
    if up is not None:
        out["uptime_sec"] = int(up)
        out["uptime"] = fmt_uptime(up)
    phys = _num(info.get("physmem"))
    if phys:
        out["ram_total_gb"] = round(phys / 1024 ** 3, 1)
    out["version"] = info.get("version")
    out["model"] = info.get("model") or info.get("system_product")

    ifs, _ = _tn_request(ip, cfg_tn, "GET", "/api/v2.0/interface")
    iface_names = []
    link = 0
    if isinstance(ifs, list):
        for it in ifs:
            try:
                name = it.get("name") or ""
                if name.startswith(_NET_SKIP):
                    continue
                state = it.get("state") or {}
                lst = str(state.get("link_state") or "").upper()
                if lst and "UP" not in lst:
                    continue
                iface_names.append(name)
                sp = None
                for k in ("link_speed", "speed", "active_media_speed"):
                    sp = _num(state.get(k)) or _num(it.get(k))
                    if sp:
                        break
                if not sp:
                    media = str(state.get("active_media_subtype") or "")
                    m = re.search(r"(\d+)(G?)base", media, re.I)
                    if m:
                        sp = int(m.group(1)) * (1000 if m.group(2) else 1)
                if sp:
                    link += int(sp)
            except Exception:
                pass
    out["ifaces"] = iface_names
    out["link_mbps"] = link or None

    graphs = [{"name": "cpu"}, {"name": "memory"}] + [{"name": "interface", "identifier": n} for n in iface_names[:4]]
    data = None
    for endpoint in ("/api/v2.0/reporting/netdata_get_data", "/api/v2.0/reporting/get_data"):
        q = {"unit": "HOUR", "page": 1} if endpoint.endswith("get_data") and "netdata" not in endpoint else {}
        d, st = _tn_request(ip, cfg_tn, "POST", endpoint, {"graphs": graphs, "query": q})
        if isinstance(d, list) and d:
            data = d
            break
        # algumas versões exigem identifier só quando há mais de uma interface; tenta sem
        if iface_names:
            d, st = _tn_request(ip, cfg_tn, "POST", endpoint,
                                {"graphs": [{"name": "cpu"}, {"name": "memory"}, {"name": "interface"}], "query": q})
            if isinstance(d, list) and d:
                data = d
                break
    if not data:
        out["api_error"] = "reporting indisponível"
        return out
    rx = tx = None
    for g in data:
        try:
            name = str(g.get("name") or "").lower()
            vals = _last_vals(g)
            if not vals:
                continue
            if name == "cpu":
                idle = None
                busy = 0.0
                have = False
                for k, v in vals.items():
                    v = _num(v)
                    if v is None or k in ("time",):
                        continue
                    if "idle" in k:
                        idle = (idle or 0) + v
                    else:
                        busy += v
                        have = True
                if idle is not None:
                    tot = busy + idle
                    if tot > 0:
                        out["cpu_pct"] = round(100.0 * busy / tot, 1) if tot > 1.5 else round(busy, 1)
                elif have:
                    out["cpu_pct"] = round(min(100.0, busy), 1)
            elif name == "memory":
                # netdata system.ram: free, used, cached, buffers (MiB)
                used = _num(vals.get("used"))
                if used is not None:
                    unit_mib = True
                    total_mib = sum(_num(v) or 0 for k, v in vals.items() if k != "time")
                    used_b = used * 1024 * 1024 if unit_mib else used
                    if out.get("ram_total_gb"):
                        out["ram_used_gb"] = round(used_b / 1024 ** 3, 1)
                        out["ram_pct"] = round(100.0 * used_b / (out["ram_total_gb"] * 1024 ** 3), 1)
                    elif total_mib:
                        out["ram_total_gb"] = round(total_mib * 1024 * 1024 / 1024 ** 3, 1)
                        out["ram_used_gb"] = round(used_b / 1024 ** 3, 1)
                        out["ram_pct"] = round(100.0 * used / total_mib, 1)
            elif name == "interface":
                r_ = _num(vals.get("received"))
                t_ = _num(vals.get("sent"))
                units = str(g.get("units") or "").lower()
                # netdata interface é kilobits/s; reporting antigo é bytes? usa kilobits se unidades indicarem
                mult = 1000.0 / 8.0 if ("kilobit" in units or "kb/s" in units or not units) else 1.0
                if r_ is not None:
                    rx = (rx or 0) + abs(r_) * mult
                if t_ is not None:
                    tx = (tx or 0) + abs(t_) * mult
        except Exception:
            continue
    if rx is not None:
        out["rx_bps"] = int(rx)
    if tx is not None:
        out["tx_bps"] = int(tx)
    return out


# ---------------------------------------------------------------- temperatura, erros e saúde dos HDs
CPU_SENSORS = ("coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "soc_thermal")
CPU_LABELS = ("package id", "tctl", "tdie", "cpu")
NET_ERR_BASE = {}
BYID = os.environ.get("BYID_DIR", "/dev/disk/by-id")

def cpu_cores():
    txt = _read(os.path.join(PROC_ROOT, "cpuinfo")) or ""
    n = sum(1 for ln in txt.splitlines() if ln.lower().startswith("processor"))
    return n or (os.cpu_count() or 1)


def read_load():
    txt = _read(os.path.join(PROC_ROOT, "loadavg"))
    try:
        p = txt.split()
        return {"load1": float(p[0]), "load5": float(p[1]), "load15": float(p[2])}
    except Exception:
        return {}


def _ok_temp(milli):
    try:
        c = float(milli) / 1000.0
    except Exception:
        return None
    return round(c, 1) if 5.0 <= c <= 125.0 else None


# ==== BSL-42: temperatura da CPU = média dos cores ====
_CORE_LABEL_RE = re.compile(r"^core\s*(\d+)$", re.I)


def _is_core_label(lab):
    return bool(_CORE_LABEL_RE.match(str(lab or "").strip()))


def cpu_core_average(temps):
    """Média das leituras por core (rótulos 'Core 0', 'Core 1', ... do coretemp/k10temp).
    Retorna (média, nº de cores) ou (None, 0) se não houver sensores por core."""
    vals = []
    for t in temps or []:
        if not isinstance(t, dict) or not _is_core_label(t.get("label")):
            continue
        try:
            v = float(t.get("temp_c"))
        except (TypeError, ValueError):
            continue
        if 5.0 <= v <= 125.0:
            vals.append(v)
    if not vals:
        return None, 0
    return round(sum(vals) / len(vals), 1), len(vals)


def _temps_keep_cores(temps, limit=12):
    """Lista pública de sensores (até 'limit'), garantindo que os sensores por core não sejam cortados."""
    if len(temps) <= limit:
        return list(temps)
    cores = [t for t in temps if _is_core_label(t.get("label"))]
    rest = [t for t in temps if not _is_core_label(t.get("label"))]
    keep = cores[:limit] + rest[:max(0, limit - len(cores[:limit]))]
    return [t for t in temps if any(t is k for k in keep)]



def apply_core_average(m):
    """BSL-42: garante temp_c = média dos cores quando a lista de sensores traz 'Core N'
    (cobre agentes infos ainda não atualizados, que enviam o sensor mais quente). Idempotente."""
    if not isinstance(m, dict):
        return m
    try:
        avg, n = cpu_core_average(m.get("temps"))
        if avg is not None and n >= 1:
            m["temp_c"] = avg
            m["temp_label"] = "Média de %d cores" % n
            m["temp_cores"] = n
    except Exception:
        pass
    return m


def read_temps():
    temps = []
    hw = os.path.join(SYS_ROOT, "class/hwmon")
    try:
        chips = sorted(os.listdir(hw))
    except Exception:
        chips = []
    for chip in chips:
        base = os.path.join(hw, chip)
        name = (_read(os.path.join(base, "name")) or chip).strip()
        try:
            files = sorted(os.listdir(base))
        except Exception:
            continue
        for fn in files:
            m = re.match(r"temp(\d+)_input$", fn)
            if not m:
                continue
            c = _ok_temp(_read(os.path.join(base, fn)))
            if c is None:
                continue
            lab = (_read(os.path.join(base, "temp%s_label" % m.group(1))) or "").strip()
            temps.append({"sensor": name, "label": lab or name, "temp_c": c,
                          "cpu": name.lower() in CPU_SENSORS or any(k in lab.lower() for k in CPU_LABELS)})
    if not temps:
        tz = os.path.join(SYS_ROOT, "class/thermal")
        try:
            zones = sorted(z for z in os.listdir(tz) if z.startswith("thermal_zone"))
        except Exception:
            zones = []
        for z in zones:
            c = _ok_temp(_read(os.path.join(tz, z, "temp")))
            if c is None:
                continue
            typ = (_read(os.path.join(tz, z, "type")) or z).strip()
            temps.append({"sensor": z, "label": typ, "temp_c": c,
                          "cpu": any(k in typ.lower() for k in ("cpu", "x86_pkg", "soc", "core"))})
    out = {"temps": [{"label": t["label"] if t["label"] != t["sensor"] else t["sensor"], "temp_c": t["temp_c"]} for t in _temps_keep_cores(temps)]}
    if temps:
        avg, n = cpu_core_average(temps)
        if avg is not None:
            # média dos cores (como no Dashboard do TrueNAS)
            out["temp_c"] = avg
            out["temp_label"] = "Média de %d cores" % n
            out["temp_cores"] = n
        else:
            # fallback: sensor único (Package id 0, Tctl, Tdie, zona térmica...)
            cpus = [t for t in temps if t["cpu"]]
            best = max(cpus, key=lambda t: t["temp_c"]) if cpus else max(temps, key=lambda t: t["temp_c"])
            out["temp_c"] = best["temp_c"]
            out["temp_label"] = best["label"]
    return out


def _agent_phys_ifaces():
    txt = _read(os.path.join(PROC_ROOT, "net/dev"))
    res = {}
    if not txt:
        return res
    for ln in txt.splitlines()[2:]:
        name, _, rest = ln.partition(":")
        name = name.strip()
        if not name or name.startswith(NET_SKIP):
            continue
        cols = rest.split()
        if len(cols) < 9:
            continue
        try:
            res[name] = (int(cols[0]), int(cols[8]))
        except Exception:
            pass
    return res


def _if_stat(name, key):
    return _int(_read(os.path.join(SYS_ROOT, "class/net", name, "statistics", key))) or 0


def net_issues():
    """Erros novos de interface (desde o início) e perda de link em interface que estava ativa."""
    issues = []
    for name in sorted(_agent_phys_ifaces()):
        state = (_read(os.path.join(SYS_ROOT, "class/net", name, "operstate")) or "").strip()
        errs = _if_stat(name, "rx_errors") + _if_stat(name, "tx_errors")
        drops = _if_stat(name, "rx_dropped") + _if_stat(name, "tx_dropped")
        base = NET_ERR_BASE.get(name)
        if base is None:
            NET_ERR_BASE[name] = [errs, drops, state == "up"]
            continue
        if state == "up":
            base[2] = True
        if errs > base[0]:
            issues.append("Interface %s: %d erro(s) de rede novo(s)" % (name, errs - base[0]))
        if state and state != "up" and base[2]:
            issues.append("Interface %s sem link (%s)" % (name, state))
    return issues


def _byid_map():
    res = {}
    try:
        entries = os.listdir(BYID)
    except Exception:
        return res
    prio = ("ata-", "nvme-", "wwn-", "scsi-", "virtio-")
    for e in entries:
        if "-part" in e or not e.startswith(prio):
            continue
        try:
            dev = os.path.basename(os.path.realpath(os.path.join(BYID, e)))
        except Exception:
            continue
        rank = prio.index([p for p in prio if e.startswith(p)][0])
        cur = res.get(dev)
        if cur is None or rank < cur[0]:
            res[dev] = (rank, e)
    return {k: v[1] for k, v in res.items()}


def _smart(dev):
    exe = shutil.which("smartctl")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "-H", "-A", "/dev/" + dev], capture_output=True, text=True, timeout=6)
        txt = r.stdout or ""
    except Exception:
        return None
    if "SMART overall-health" not in txt and "SMART Health Status" not in txt:
        return None
    bad = []
    if re.search(r"(overall-health.*FAILED|Health Status:\s+(?!OK))", txt):
        bad.append("SMART FALHOU")
    for attr in ("Reallocated_Sector_Ct", "Current_Pending_Sector", "Offline_Uncorrectable", "Reported_Uncorrect"):
        m = re.search(r"^\s*\d+\s+" + attr + r"\s+.*?\s(\d+)\s*$", txt, re.M)
        if m and int(m.group(1)) > 0:
            bad.append("%s=%s" % (attr, m.group(1)))
    m = re.search(r"Media and Data Integrity Errors:\s+(\d+)", txt)
    if m and int(m.group(1)) > 0:
        bad.append("Media Errors=%s" % m.group(1))
    return bad


def read_disks():
    items = []
    pools = []
    ids = _byid_map()
    blk = os.path.join(SYS_ROOT, "block")
    try:
        devs = sorted(os.listdir(blk))
    except Exception:
        devs = []
    for dev in devs:
        if not (re.match(r"^sd[a-z]+$", dev) or re.match(r"^nvme\d+n\d+$", dev) or re.match(r"^vd[a-z]+$", dev) or re.match(r"^hd[a-z]+$", dev)):
            continue
        d = os.path.join(blk, dev, "device")
        model = (_read(os.path.join(d, "model")) or "").strip() or None
        serial = (_read(os.path.join(d, "serial")) or "").strip() or None
        ident = ids.get(dev) or serial or (_read(os.path.join(d, "wwid")) or "").strip() or dev
        state = (_read(os.path.join(d, "state")) or "").strip() or None
        temp = None
        try:
            for h in sorted(os.listdir(os.path.join(d, "hwmon"))):
                temp = _ok_temp(_read(os.path.join(d, "hwmon", h, "temp1_input")))
                if temp is not None:
                    break
        except Exception:
            pass
        errs = []
        if state and state not in ("running", "live"):
            errs.append("estado %s" % state)
        sm = _smart(dev)
        if sm:
            errs.extend(sm)
        if temp is not None and temp >= 60:
            errs.append("temperatura alta %s°C" % temp)
        items.append({"dev": dev, "id": ident, "model": model, "pool": None, "status": "ERROR" if errs else "OK",
                      "temp_c": temp, "errors": errs, "read_errors": 0, "write_errors": 0, "checksum_errors": 0})
    zfs = os.path.join(PROC_ROOT, "spl/kstat/zfs")
    try:
        for p in sorted(os.listdir(zfs)):
            st = (_read(os.path.join(zfs, p, "state")) or "").strip().upper()
            if st:
                pools.append({"name": p, "status": st})
    except Exception:
        pass
    md = _read(os.path.join(PROC_ROOT, "mdstat")) or ""
    degraded = bool(re.search(r"\[[U_]*_[U_]*\]", md))
    err_disks = [dict(i, reason="; ".join(i["errors"])) for i in items if i["status"] == "ERROR"]
    for p in pools:
        if p["status"] != "ONLINE":
            err_disks.append({"dev": None, "id": p["name"], "model": None, "pool": p["name"], "status": p["status"],
                              "reason": "Pool ZFS %s: %s" % (p["name"], p["status"])})
    if degraded:
        err_disks.append({"dev": None, "id": "md", "model": None, "pool": "md", "status": "DEGRADED", "reason": "RAID md degradado (/proc/mdstat)"})
    return {"total": len(items), "healthy": sum(1 for i in items if i["status"] == "OK"),
            "error_count": len(err_disks), "pools": pools, "items": items, "error_disks": err_disks}


_RAM_ERR_RE = re.compile(r"^\s*(mem[oó]ria\s+)?ram\b.*cr[ií]tic", re.I)


def is_ram_error(e):
    """BSL-31: uso de memória RAM não é mais considerado erro do sistema."""
    return bool(_RAM_ERR_RE.search(str(e or "")))


def drop_ram_errors(errs):
    return [e for e in (errs or []) if not is_ram_error(e)]


def build_errors(s):
    errs = []
    t = s.get("temp_c")
    if t is not None and t >= 85:
        errs.append("Temperatura alta: %s°C" % str(t).replace(".", ","))
    l1, cores, cp = s.get("load1"), s.get("cpu_cores") or 1, s.get("cpu_pct")
    if l1 is not None and cp is not None and l1 >= cores * 2 and cp >= 95:
        errs.append("Carga de CPU elevada (load %s)" % str(round(l1, 1)).replace(".", ","))
    errs.extend(s.get("_net_issues") or [])
    for d in (s.get("disks") or {}).get("error_disks") or []:
        if d.get("dev"):
            errs.append("HD %s (ID %s)%s: %s" % (d["dev"], d.get("id"), " [%s]" % d["model"] if d.get("model") else "", d.get("reason")))
        else:
            errs.append(d.get("reason"))
    return errs



# ---------------------------------------------------------------- agente "infos" + TrueNAS (discos/alertas)
INFOS_TIMEOUT = 1.4
INFOS_FIELDS = ("cpu_pct", "ram_total_gb", "ram_used_gb", "ram_pct", "link_mbps", "rx_bps", "tx_bps",
                "uptime", "uptime_sec", "load1", "load5", "load15", "cpu_cores", "ifaces",
                "temp_c", "temp_label", "temps", "disks", "errors", "hostname", "agent_version")


def infos_port_for(ip, cfg):
    ov = cfg.get("infos_ports") if isinstance(cfg, dict) else None
    if isinstance(ov, dict) and ip in ov:
        try:
            p = int(ov[ip])
            if 1 <= p <= 65535:
                return p
        except Exception:
            pass
    try:
        last = int(str(ip).split(".")[-1])
    except Exception:
        return None
    try:
        return int(os.environ.get("PEER_PORT", "9384"))
    except Exception:
        return 9384


def fetch_infos(ip, port):
    """GET http://ip:port/metrics. Retorna (dict ou None, ms)."""
    t0 = time.time()
    conn = None
    try:
        conn = http.client.HTTPConnection(ip, int(port), timeout=INFOS_TIMEOUT)
        conn.request("GET", "/metrics", headers={"Accept": "application/json", "User-Agent": "MonitorRede/infos"})
        resp = conn.getresponse()
        raw = resp.read(1024 * 1024)
        ms = round((time.time() - t0) * 1000.0, 2)
        if resp.status != 200:
            return None, ms
        data = json.loads(raw.decode("utf-8", "replace"))
        if isinstance(data, dict):
            apply_core_average(data)
        if not isinstance(data, dict) or not any(k in data for k in ("cpu_pct", "ram_total_gb", "uptime_sec", "disks")):
            return None, ms
        return data, ms
    except Exception:
        return None, None
    finally:
        try:
            if conn:
                conn.close()
        except Exception:
            pass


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
                    "guid": str(node.get("guid") or ""),
                    "pool": pool, "group": group,
                    "status": str(node.get("status") or "").upper() or None,
                    "read_errors": int(_num(st.get("read_errors")) or 0),
                    "write_errors": int(_num(st.get("write_errors")) or 0),
                    "checksum_errors": int(_num(st.get("checksum_errors")) or 0)})
    for c in children:
        _walk_vdevs(c, pool, group, out)


def truenas_disks_alerts(ip, cfg_tn):
    """Somente leitura: /pool, /disk e /alert/list. Retorna (disks ou None, alertas)."""
    alerts = []
    al, _ = _tn_request(ip, cfg_tn, "GET", "/api/v2.0/alert/list")
    if isinstance(al, list):
        for a in al:
            try:
                if a.get("dismissed"):
                    continue
                lvl = str(a.get("level") or "").upper()
                if lvl not in ("WARNING", "ERROR", "CRITICAL", "ALERT", "EMERGENCY"):
                    continue
                txt = a.get("formatted") or a.get("text") or a.get("klass") or "alerta"
                txt = re.sub(r"<[^>]+>", "", str(txt)).strip()
                alerts.append("[%s] %s" % (lvl, txt[:220]))
            except Exception:
                pass
    pools, _ = _tn_request(ip, cfg_tn, "GET", "/api/v2.0/pool")
    dl, _ = _tn_request(ip, cfg_tn, "GET", "/api/v2.0/disk")
    if not isinstance(pools, list) and not isinstance(dl, list):
        return None, alerts
    vdevs = []
    pool_list = []
    if isinstance(pools, list):
        for p in pools:
            try:
                name = p.get("name")
                pool_list.append({"name": name, "status": str(p.get("status") or "").upper(), "healthy": p.get("healthy")})
                topo = p.get("topology") or {}
                for grp in ("data", "cache", "log", "spare", "special", "dedup"):
                    _walk_vdevs(topo.get(grp) or [], name, grp, vdevs)
            except Exception:
                pass
    by_dev = {v["dev"]: v for v in vdevs if v.get("dev")}
    items = []
    seen = set()
    if isinstance(dl, list):
        for d in dl:
            try:
                dev = d.get("name") or d.get("devname")
                if not dev:
                    continue
                seen.add(dev)
                v = by_dev.get(dev) or {}
                ident = d.get("serial") or d.get("identifier") or dev
                errs = []
                status = v.get("status")
                if status and status != "ONLINE":
                    errs.append("status %s" % status)
                re_, we_, ce_ = v.get("read_errors", 0), v.get("write_errors", 0), v.get("checksum_errors", 0)
                if re_ + we_ + ce_ > 0:
                    errs.append("erros ZFS: leitura %d, escrita %d, checksum %d" % (re_, we_, ce_))
                for a in alerts:
                    if dev and re.search(r"\b%s\b" % re.escape(dev), a) or (d.get("serial") and str(d.get("serial")) in a):
                        if "SMART" in a.upper() or "DISK" in a.upper() or "ZFS" in a.upper():
                            errs.append(a)
                items.append({"dev": dev, "id": ident, "model": d.get("model"), "pool": d.get("pool") or v.get("pool"),
                              "status": "ERROR" if errs else "OK", "vdev_status": status, "temp_c": None, "errors": errs,
                              "read_errors": re_, "write_errors": we_, "checksum_errors": ce_,
                              "size_gb": round((_num(d.get("size")) or 0) / 1024 ** 3, 1) or None})
            except Exception:
                pass
    for v in vdevs:
        if v.get("dev") in seen:
            continue
        errs = []
        if v.get("status") and v["status"] != "ONLINE":
            errs.append("status %s" % v["status"])
        if v["read_errors"] + v["write_errors"] + v["checksum_errors"] > 0:
            errs.append("erros ZFS: leitura %d, escrita %d, checksum %d" % (v["read_errors"], v["write_errors"], v["checksum_errors"]))
        vdev_name = v.get("dev") or ("guid:" + str(v.get("guid") or "")[:8])
        items.append({"dev": vdev_name, "id": v.get("id") or v.get("guid"), "model": None, "pool": v.get("pool"),
                      "status": "ERROR" if errs else "OK", "vdev_status": v.get("status"), "temp_c": None, "errors": errs,
                      "read_errors": v["read_errors"], "write_errors": v["write_errors"], "checksum_errors": v["checksum_errors"]})
    err_disks = [dict(i, reason="; ".join(i["errors"])) for i in items if i["status"] == "ERROR"]
    for p in pool_list:
        if p["status"] and p["status"] != "ONLINE":
            err_disks.append({"dev": None, "id": p["name"], "model": None, "pool": p["name"], "status": p["status"],
                              "reason": "Pool ZFS %s: %s" % (p["name"], p["status"])})
    return {"total": len(items), "healthy": sum(1 for i in items if i["status"] == "OK"),
            "error_count": len(err_disks), "pools": pool_list, "items": items, "error_disks": err_disks,
            "source": "truenas"}, alerts


def merge_disks(local, tn):
    """Usa a lista do TrueNAS (tem serial/pool) e mantém temperatura/estado lidos localmente."""
    if not tn or not tn.get("items"):
        return local
    if not local or not local.get("items"):
        return tn
    lmap = {i.get("dev"): i for i in local.get("items") or []}
    out = json.loads(json.dumps(tn))
    tdevs = set()
    for it in out["items"]:
        tdevs.add(it.get("dev"))
        li = lmap.get(it.get("dev"))
        if li:
            if li.get("temp_c") is not None:
                it["temp_c"] = li["temp_c"]
            for e in li.get("errors") or []:
                if e not in it["errors"]:
                    it["errors"].append(e)
            if it["errors"]:
                it["status"] = "ERROR"
    for dev, li in lmap.items():
        if dev not in tdevs and li.get("status") == "ERROR":
            out["items"].append(li)
    for p in local.get("pools") or []:
        if not any(q.get("name") == p.get("name") for q in out["pools"]):
            out["pools"].append(p)
    out["error_disks"] = [dict(i, reason="; ".join(i.get("errors") or [])) for i in out["items"] if i.get("status") == "ERROR"]
    for e in (tn.get("error_disks") or []) + (local.get("error_disks") or []):
        if not e.get("dev") and not any((x.get("reason") == e.get("reason")) for x in out["error_disks"]):
            out["error_disks"].append(e)
    out["items"].sort(key=lambda i: (0 if (i.get("status") == "ERROR" or (i.get("read_errors") or 0) + (i.get("write_errors") or 0) + (i.get("checksum_errors") or 0) > 0 or (i.get("errors") or [])) else 1, str(i.get("dev") or "")))
    out["total"] = len(out["items"])
    out["healthy"] = sum(1 for i in out["items"] if i.get("status") == "OK")
    out["error_count"] = len(out["error_disks"])
    out["source"] = "merged"
    return out


def disk_error_lines(disks):
    out = []
    for d in (disks or {}).get("error_disks") or []:
        if d.get("dev"):
            out.append("HD %s (ID %s)%s%s: %s" % (d["dev"], d.get("id"), " [%s]" % d["model"] if d.get("model") else "",
                                                 " pool %s" % d["pool"] if d.get("pool") else "", d.get("reason")))
        else:
            out.append(d.get("reason"))
    return [x for x in out if x]


def finalize_errors(s, extra=()):
    base = build_errors({k: v for k, v in s.items() if k != "disks"})
    errs = []
    for e in drop_ram_errors(list(s.get("errors") or [])) + base + disk_error_lines(s.get("disks")) + list(extra or []):
        if e and e not in errs:
            errs.append(e)
    s["errors"] = errs
    s["error_count"] = len(errs)
    return s


def _host_ports(ip):
    with _lock:
        for h in _state["hosts"]:
            if h.get("ip") == ip:
                return [p["port"] for p in h.get("ports", []) if p.get("tcp", True)][:3], bool(h.get("online"))
    return [], None


_tn_local_cache = {"next": 0, "disks": None, "alerts": []}


def metrics_loop():
    sample_cpu()
    sample_net()
    remote_last = 0
    tg_last = 0
    while True:
        try:
            local = {"ip": LOCAL_IP, "source": "proc"}
            c = sample_cpu()
            if c is not None:
                local["cpu_pct"] = c
            else:
                with _metrics_lock:
                    prev = _metrics["local"].get("cpu_pct")
                if prev is not None:
                    local["cpu_pct"] = prev
            local.update(read_ram())
            local.update(read_uptime())
            local.update(sample_net())
            local.update(read_load())
            local["cpu_cores"] = cpu_cores()
            try:
                local.update(read_temps())
                if local.get("temp_c") is not None:
                    record_temp_daily(LOCAL_IP, local.get("temp_c"))
            except Exception:
                pass
            net_iss = []
            try:
                net_iss = net_issues()
            except Exception:
                pass
            try:
                if _local_disks_cache["disks"] is None or time.time() >= _local_disks_cache["next"]:
                    _local_disks_cache["disks"] = read_disks()
                    _local_disks_cache["next"] = time.time() + LOCAL_DISKS_TTL
                local["disks"] = json.loads(json.dumps(_local_disks_cache["disks"]))
            except Exception as e:
                local["disks"] = {"total": 0, "healthy": 0, "error_count": 0, "pools": [], "items": [], "error_disks": [], "error": str(e)[:80]}
            cfg_l = load_config()
            tn_l = (cfg_l.get("truenas_keys") or {}).get(LOCAL_IP)
            extra_alerts = []
            if isinstance(tn_l, dict) and tn_l.get("key") and time.time() >= _tn_local_cache["next"]:
                try:
                    tnd, tal = truenas_disks_alerts(LOCAL_IP, tn_l)
                    _tn_local_cache.update({"disks": tnd, "alerts": tal, "next": time.time() + TRUENAS_POLL_SEC})
                except Exception:
                    _tn_local_cache["next"] = time.time() + min(300.0, TRUENAS_POLL_SEC)
            if isinstance(tn_l, dict) and tn_l.get("key"):
                local["api_configured"] = True
                if _tn_local_cache.get("disks"):
                    local["disks"] = merge_disks(local.get("disks"), _tn_local_cache["disks"])
                extra_alerts = _tn_local_cache.get("alerts") or []
            local["_net_issues"] = net_iss
            local["errors"] = []
            finalize_errors(local, extra_alerts)
            local.pop("_net_issues", None)
            local["available"] = "ram_total_gb" in local
            with _metrics_lock:
                _metrics["local"] = local
                _metrics["updated_at"] = fmt(now_local())

            if time.time() - remote_last >= REMOTE_TTL:
                remote_last = time.time()
                cfg = load_config()
                ranges = {ip: True for ip in dedicated_ips_of(cfg)}
                keys = cfg.get("truenas_keys") or {}
                targets = [ip for ip in sorted(ranges, key=ip_key) if ip != LOCAL_IP]

                def one(ip):
                    ports, online = _host_ports(ip)
                    res = {"ip": ip, "online": online, "ping_ms": None, "ping_method": None, "source": None}
                    # 1) agente "infos" (porta padrão = último octeto * 100 + 84, ex.: .93 -> 9384)
                    iport = infos_port_for(ip, cfg)
                    idata, ims = (None, None)
                    if iport:
                        idata, ims = fetch_infos(ip, iport)
                    res["infos_port"] = iport
                    res["infos_ok"] = bool(idata)
                    if idata:
                        for k in INFOS_FIELDS:
                            if k in idata:
                                res[k] = idata[k]
                        res["source"] = "infos"
                        res["online"] = True
                        res["infos_ms"] = ims
                    ms, meth = measure_latency(ip, ports, allow_icmp=not idata)
                    res["ping_ms"], res["ping_method"] = ms, meth
                    if ms is None and idata and ims is not None:
                        res["ping_ms"], res["ping_method"] = ims, "infos"
                    if res["ping_ms"] is not None:
                        res["online"] = True
                    # 2) fallback / complemento: API do TrueNAS (se houver chave cadastrada)
                    tn = keys.get(ip)
                    alerts = []
                    if isinstance(tn, dict) and tn.get("key"):
                        res["api_configured"] = True
                        ent = _tn_remote_cached(ip, tn, need_metrics=not idata)
                        if not idata and ent.get("metrics"):
                            try:
                                res.update(ent["metrics"])
                                if res.get("api_ok"):
                                    res["source"] = "truenas"
                            except Exception:
                                pass
                        try:
                            tnd, alerts = ent.get("disks"), list(ent.get("alerts") or [])
                            if tnd:
                                res["disks"] = merge_disks(res.get("disks"), tnd)
                                res["api_ok"] = True
                                if idata:
                                    res["source"] = "infos+truenas"
                        except Exception:
                            pass
                    else:
                        res["api_configured"] = False
                    if res.get("online") and res.get("temp_c") is not None:
                        record_temp_daily(ip, res.get("temp_c"))
                    res["errors"] = list(res.get("errors") or [])
                    finalize_errors(res, alerts)
                    return ip, res

                results = {}
                if targets:
                    with cf.ThreadPoolExecutor(max_workers=min(6, len(targets))) as ex:
                        for ip, res in ex.map(one, targets):
                            results[ip] = res
                with _metrics_lock:
                    _metrics["remote"] = results
                    _metrics["remote_seq"] = int(_metrics.get("remote_seq") or 0) + 1
                _tg_boot["metrics"] = True
            if time.time() - tg_last >= TG_USEFUL_CHECK_SEC:
                tg_last = time.time()
                try:
                    _tg_check_useful()
                except Exception as e:
                    log("telegram alertas úteis:", type(e).__name__)
        except Exception as e:
            log("erro métricas:", repr(e))
        time.sleep(METRICS_INTERVAL)


def metrics_snapshot():
    with _metrics_lock:
        snap = json.loads(json.dumps(_metrics))
    cfg = load_config()
    keys = cfg.get("truenas_keys") or {}
    servers = {}
    loc = snap.get("local") or {}
    loc["ip"] = LOCAL_IP
    l_mn, l_mx = get_temp_daily(LOCAL_IP)
    if l_mn is not None and l_mx is not None:
        loc["temp_min_day"] = l_mn
        loc["temp_max_day"] = l_mx
    servers[LOCAL_IP] = loc
    for ip, r in (snap.get("remote") or {}).items():
        r = dict(r)
        r["api_configured"] = bool(isinstance(keys.get(ip), dict) and keys[ip].get("key"))
        r_mn, r_mx = get_temp_daily(ip)
        if r_mn is not None and r_mx is not None:
            r["temp_min_day"] = r_mn
            r["temp_max_day"] = r_mx
        servers[ip] = r
    out = {"updated_at": snap.get("updated_at"), "interval_sec": METRICS_INTERVAL,
           "local_ip": LOCAL_IP, "servers": servers}
    try:
        out["watchdog"] = watchdog_status()
    except Exception:
        pass
    try:
        annotate_versions_metrics(out)  # BSL-43
    except Exception as e:
        log("erro versões:", type(e).__name__)
    return out


def truenas_public(cfg):
    out = {}
    for ip, v in (cfg.get("truenas_keys") or {}).items():
        if isinstance(v, dict) and v.get("key"):
            out[ip] = {"configured": True, "scheme": v.get("scheme") or "https", "port": int(v.get("port") or 443)}
    return out


# ---------------------------------------------------------------- favicons
import base64
import urllib.parse
from collections import OrderedDict

FAVICON_DIR = os.path.join(DATA_DIR, "favicons")
FAVICON_TTL = 3600
FAVICON_MAX_BYTES = 128 * 1024
FAVICON_TIMEOUT = 2.0
FAVICON_MEM_MAX = 128
_fav_lock = threading.Lock()
_fav_mem = OrderedDict()   # (ip, port) -> (epoch, ctype or None, bytes or None)
_fav_inflight = {}         # (ip, port) -> threading.Event


def is_allowed_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except Exception:
        return False
    if a.version != 4:
        return False
    if not (a.is_private or a.is_loopback or a.is_link_local):
        return False
    try:
        cfg = load_config()
        nets = effective_subnets(cfg)
        if any(a in n for n in nets):
            return True
        if is_nas_ip(cfg, ip) or ip == LOCAL_IP or a.is_loopback:
            return True
        with _lock:
            return any(h.get("ip") == ip for h in _state["hosts"])
    except Exception:
        return False


def _http_get(url, max_bytes, timeout=FAVICON_TIMEOUT):
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(u.hostname, port, timeout=timeout,
                                               context=ssl._create_unverified_context())
        else:
            conn = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        conn.request("GET", path, headers={"User-Agent": "MonitorRede/1.0",
                                           "Accept": "*/*", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(max_bytes + 1)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, hdrs, body[:max_bytes], url
    except Exception:
        return None


def _fetch_follow(url, max_bytes, max_redirects=3):
    """Segue até max_redirects redirecionamentos, apenas para IPs permitidos."""
    for _ in range(max_redirects + 1):
        r = _http_get(url, max_bytes)
        if r is None:
            return None
        status, hdrs, body, _u = r
        if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
            nxt = urllib.parse.urljoin(url, hdrs["location"].strip())
            host = urllib.parse.urlsplit(nxt).hostname
            if not host:
                return None
            try:
                hip = socket.gethostbyname(host)
            except Exception:
                return None
            if not is_allowed_ip(hip):
                return None
            url = nxt
            continue
        return status, hdrs, body, url
    return None


def sniff_image(body, ctype):
    if not body:
        return None
    ct = (ctype or "").split(";")[0].strip().lower()
    if body[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if body[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if body[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if body[:4] in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"):
        return "image/x-icon"
    if body[:4] == b"RIFF" and body[8:12] == b"WEBP":
        return "image/webp"
    head = body[:512].lstrip().lower()
    if b"<svg" in head or (head.startswith(b"<?xml") and b"<svg" in body[:4096].lower()):
        return "image/svg+xml"
    if ct.startswith("image/") and not head.startswith(b"<"):
        return ct
    return None


_LINK_RE = re.compile(rb"<link\b[^>]*>", re.I)
_ATTR_RE = re.compile(rb"""([a-zA-Z\-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")


def icon_links(html):
    out = []
    for tag in _LINK_RE.findall(html or b""):
        attrs = {}
        for m in _ATTR_RE.finditer(tag):
            k = m.group(1).decode("ascii", "ignore").lower()
            v = (m.group(2) or m.group(3) or m.group(4) or b"").decode("utf-8", "replace").strip()
            attrs[k] = v
        rel = attrs.get("rel", "").lower()
        href = attrs.get("href", "")
        if href and ("icon" in rel):
            pri = 0 if "apple-touch" not in rel else 1
            out.append((pri, href))
    out.sort(key=lambda x: x[0])
    return [h for _, h in out]


def _try_icon_url(url):
    if url.startswith("data:"):
        try:
            meta, data = url[5:].split(",", 1)
            raw = base64.b64decode(data) if ";base64" in meta else urllib.parse.unquote_to_bytes(data)
            ct = sniff_image(raw, meta.split(";")[0])
            if ct and len(raw) <= FAVICON_MAX_BYTES:
                return ct, raw
        except Exception:
            return None
        return None
    r = _fetch_follow(url, FAVICON_MAX_BYTES, 3)
    if not r:
        return None
    status, hdrs, body, _ = r
    if status != 200:
        return None
    ct = sniff_image(body, hdrs.get("content-type"))
    return (ct, body) if ct else None


def discover_favicon(ip, port):
    schemes = ["https", "http"] if port in TLS_PORTS else ["http", "https"]
    page = None
    base = None
    for sch in schemes:
        page = _fetch_follow("%s://%s:%d/" % (sch, ip, port), 64 * 1024, 3)
        if page is not None:
            base = page[3]
            break
    if page is None:
        return None
    status, hdrs, body, base = page
    candidates = []
    ctype = hdrs.get("content-type", "")
    low = body.lower()
    if "html" in ctype.lower() or b"<link" in low or b"<html" in low:
        candidates.extend(icon_links(body))
    candidates.extend(["/favicon.ico", "/favicon.png", "/favicon.svg"])
    seen = set()
    for href in candidates[:8]:
        url = urllib.parse.urljoin(base, href)
        if url in seen:
            continue
        seen.add(url)
        if not url.startswith("data:"):
            h = urllib.parse.urlsplit(url).hostname
            try:
                if not h or not is_allowed_ip(socket.gethostbyname(h)):
                    continue
            except Exception:
                continue
        got = _try_icon_url(url)
        if got:
            return got
    return None


def _fav_disk_path(ip, port):
    return os.path.join(FAVICON_DIR, "%s_%d" % (ip, port))


def get_favicon(ip, port):
    key = (ip, port)
    now = time.time()
    with _fav_lock:
        ent = _fav_mem.get(key)
        if ent and now - ent[0] < FAVICON_TTL:
            _fav_mem.move_to_end(key)
            return ent[1], ent[2]
        ev = _fav_inflight.get(key)
        if ev is None:
            ev = threading.Event()
            _fav_inflight[key] = ev
            leader = True
        else:
            leader = False
    if not leader:
        ev.wait(15)
        with _fav_lock:
            ent = _fav_mem.get(key)
            return (ent[1], ent[2]) if ent else (None, None)
    result = None
    try:
        base = _fav_disk_path(ip, port)
        try:
            if os.path.exists(base + ".meta") and now - os.path.getmtime(base + ".meta") < FAVICON_TTL:
                meta = open(base + ".meta", "r").read().strip()
                if meta == "none":
                    result = (None, None)
                elif os.path.exists(base + ".bin"):
                    result = (meta, open(base + ".bin", "rb").read())
        except Exception:
            result = None
        if result is None:
            got = discover_favicon(ip, port)
            result = got if got else (None, None)
            try:
                os.makedirs(FAVICON_DIR, exist_ok=True)
                with open(base + ".meta", "w") as f:
                    f.write(result[0] or "none")
                if result[0]:
                    with open(base + ".bin", "wb") as f:
                        f.write(result[1])
                elif os.path.exists(base + ".bin"):
                    os.remove(base + ".bin")
            except Exception:
                pass
        with _fav_lock:
            _fav_mem[key] = (time.time(), result[0], result[1])
            _fav_mem.move_to_end(key)
            while len(_fav_mem) > FAVICON_MEM_MAX:
                _fav_mem.popitem(last=False)
        return result
    finally:
        with _fav_lock:
            _fav_inflight.pop(key, None)
        ev.set()


# ---------------------------------------------------------------- scan
def scan_once(trigger="auto"):
    if not _scan_lock.acquire(blocking=False):
        return False
    t0 = time.time()
    with _lock:
        _state["scanning"] = True
        _state["scan_started_at"] = fmt(now_local())
    prog_start(trigger)
    scan_ok, scan_err = False, None
    try:
        cfg = load_config()
        if trigger == "manual":
            invalidate_all_apps(cfg)
        nets = effective_subnets(cfg)
        ranges = {ip: list(v) if isinstance(v, (list, tuple)) else [] for ip, v in (cfg.get("ip_ranges") or {}).items()}
        dedicated = sorted(dedicated_ips_of(cfg), key=ip_key)
        for ip in dedicated:
            ranges.setdefault(ip, [])
        dmap, dinfo = docker_ports()
        lsock, linfo = local_listening()
        try:
            lowners = local_port_owners()
        except Exception:
            lowners = {}

        monitored = runtime_cfg.sanitize_monitored_devices(cfg.get("monitored_devices"))
        discover_all = trigger == "discover"
        targets = []
        if discover_all:
            for n in nets:
                targets.extend(str(h) for h in n.hosts())
        else:
            targets.extend(dedicated)
            targets.extend(monitored)
            if LOCAL_IP:
                targets.append(LOCAL_IP)
        targets = list(dict.fromkeys(targets))
        tset = set(targets)

        arp_before = read_arp()

        def discover(ip):
            alive = ip in arp_before or ip == LOCAL_IP
            if not alive:
                alive = ping(ip)
            if not alive:
                for p in DISCOVERY_PORTS:
                    if tcp_open(ip, p):
                        alive = True
                        break
            return ip, alive

        alive = set()
        subnet_txt = ", ".join(str(n) for n in nets)
        prog_set("descoberta", "Descobrindo IPs", "Descobrindo IPs em %s (0/%d)…" % (subnet_txt, len(targets)), 0, len(targets))
        done_n = 0
        with cf.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            futs = [ex.submit(discover, ip) for ip in targets]
            for fut in cf.as_completed(futs):
                done_n += 1
                try:
                    ip, ok = fut.result()
                    if ok:
                        alive.add(ip)
                except Exception:
                    pass
                if done_n % 4 == 0 or done_n == len(targets):
                    prog_set("descoberta", "Descobrindo IPs",
                             "Descobrindo IPs em %s (%d/%d) — %d ativos" % (subnet_txt, done_n, len(targets), len(alive)),
                             done_n, len(targets))
        arp_after = read_arp()
        for ip in arp_after:
            if ip in tset:
                alive.add(ip)
        alive.add(LOCAL_IP)

        # servidores dedicados e aparelhos adicionados ao monitor são sempre verificados
        scan_hosts = set(alive) | set(dedicated) | set(monitored)
        if not discover_all:
            scan_hosts = set(dedicated) | set(monitored) | {LOCAL_IP} | (alive & (set(dedicated) | set(monitored) | {LOCAL_IP}))

        extra = []
        for p in cfg.get("extra_ports") or []:
            try:
                p = int(p)
                if 1 <= p <= 65535:
                    extra.append(p)
            except Exception:
                pass

        jobs = []
        for ip in sorted(scan_hosts, key=ip_key):
            if ip == LOCAL_IP and linfo["available"]:
                continue  # local: lido de /proc/net + Docker + connect em 127.0.0.1
            ports = set(COMMON_PORTS) | set(extra)
            if ip in dedicated:
                ports |= set(ports_for_ip(cfg, ip))
            elif ip == LOCAL_IP:
                pass
            if ip == LOCAL_IP:
                ports |= {p for (p, pr) in dmap}
            for p in sorted(ports):
                jobs.append((ip, p))

        tcp_map = {ip: set() for ip in scan_hosts}
        udp_map = {ip: set() for ip in scan_hosts}

        ded_in = [ip for ip in dedicated]
        ded_idx = {ip: i + 1 for i, ip in enumerate(ded_in)}
        others = sorted([ip for ip in scan_hosts if ip not in ranges and ip != LOCAL_IP], key=ip_key)
        jobs_per_ip = {}
        for ip, p in jobs:
            jobs_per_ip[ip] = jobs_per_ip.get(ip, 0) + 1
        done_per_ip = {}
        ded_done = set()
        oth_done = set()

        def report_ports(ip):
            if ip in ranges:
                if ip in ded_done:
                    return
                n = len(ded_done)
                spec = ports_for_ip(cfg, ip)
                label = ("%d ports" % len(spec)) if spec else "no ports yet"
                prog_set("dedicados", "Escaneando servidores",
                         "Escaneando %s — %s TCP/UDP (%d/%d servidores)" % (ip, label, min(n + 1, len(ded_in)), len(ded_in)),
                         n, max(1, len(ded_in)))
            elif ip != LOCAL_IP:
                prog_set("outros", "Verificando outros dispositivos",
                         "Verificando portas de %d dispositivos (%d/%d)…" % (len(others), len(oth_done), len(others)),
                         len(oth_done), max(1, len(others)))

        prog_set("local", "Leitura local do host",
                 "Lendo sockets locais (TCP/UDP) e Docker do %s…" % LOCAL_IP, 0, 1)

        with cf.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            futs = {ex.submit(tcp_open, ip, p): (ip, p) for ip, p in jobs}
            for fut in cf.as_completed(futs):
                ip, p = futs[fut]
                try:
                    if fut.result():
                        tcp_map[ip].add(p)
                except Exception:
                    pass
                done_per_ip[ip] = done_per_ip.get(ip, 0) + 1

        # NAS-1 local: /proc/net (exato) + Docker publicado + confirmação por 127.0.0.1
        if LOCAL_IP in scan_hosts:
            if linfo["available"]:
                tcp_map[LOCAL_IP] |= lsock["tcp"]
                udp_map[LOCAL_IP] |= lsock["udp"]
                cand = set(COMMON_PORTS) | set(extra)
                if LOCAL_IP in dedicated:
                    cand |= set(ports_for_ip(cfg, LOCAL_IP))
                cand -= tcp_map[LOCAL_IP]
                with cf.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
                    for p, ok in zip(sorted(cand), ex.map(lambda p: tcp_open("127.0.0.1", p), sorted(cand))):
                        if ok:
                            tcp_map[LOCAL_IP].add(p)
            for (p, pr), d in dmap.items():
                if d.get("state") == "running":
                    (udp_map if pr == "udp" else tcp_map)[LOCAL_IP].add(p)
        prog_set("local", "Leitura local do host",
                 "Host: %d portas TCP e %d UDP locais, Docker: %s" % (
                     len(tcp_map.get(LOCAL_IP, ())), len(udp_map.get(LOCAL_IP, ())),
                     ("%d containers" % dinfo["containers"]) if dinfo.get("available") else "indisponível"),
                 1, 1)

        # UDP remoto: só dentro da faixa dedicada (ou portas UDP comuns nos demais)
        udp_jobs = []
        for ip in sorted(scan_hosts, key=ip_key):
            if ip == LOCAL_IP and linfo["available"]:
                continue
            if ip in dedicated:
                ups = set(ports_for_ip(cfg, ip)) | set(COMMON_UDP_PORTS)
            else:
                ups = set(COMMON_UDP_PORTS)
            for p in sorted(ups):
                udp_jobs.append((ip, p))
        udp_per_ip = {}
        udp_done_ip = {}
        for ip, p in udp_jobs:
            udp_per_ip[ip] = udp_per_ip.get(ip, 0) + 1
        if ded_in:
            first = ded_in[0]
            if first in dedicated:
                spec = ports_for_ip(cfg, first)
                label = ("%d ports" % len(spec)) if spec else "no ports yet"
                prog_set("dedicados", "Escaneando servidores",
                         "Escaneando %s — %s TCP/UDP (1/%d servidores)" % (first, label, len(ded_in)), 0, len(ded_in))
        with cf.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            futs = {ex.submit(udp_responds, ip, p): (ip, p) for ip, p in udp_jobs}
            for fut in cf.as_completed(futs):
                ip, p = futs[fut]
                try:
                    if fut.result():
                        udp_map[ip].add(p)
                except Exception:
                    pass
                udp_done_ip[ip] = udp_done_ip.get(ip, 0) + 1
                if udp_done_ip[ip] >= udp_per_ip.get(ip, 0):
                    if ip in ranges:
                        ded_done.add(ip)
                        n = len(ded_done)
                        if n < len(ded_in):
                            nxt = [x for x in ded_in if x not in ded_done][0]
                            spec = ports_for_ip(cfg, nxt)
                            label = ("%d ports" % len(spec)) if spec else "no ports yet"
                            prog_set("dedicados", "Escaneando servidores",
                                     "Escaneando %s — %s TCP/UDP (%d/%d servidores)" % (nxt, label, n + 1, len(ded_in)),
                                     n, len(ded_in))
                        else:
                            prog_set("dedicados", "Escaneando servidores",
                                     "Servidores com faixa dedicada verificados (%d/%d)" % (n, len(ded_in)), n, len(ded_in))
                    elif ip != LOCAL_IP:
                        oth_done.add(ip)
                        prog_set("outros", "Verificando outros dispositivos",
                                 "Verificando portas de %d dispositivos (%d/%d)…" % (len(others), len(oth_done), len(others)),
                                 len(oth_done), max(1, len(others)))
        # o NAS-1 local é lido de /proc/net + Docker (não passa pela sondagem UDP remota)
        if LOCAL_IP in ranges:
            ded_done.add(LOCAL_IP)
        for ip in ded_in:
            if udp_per_ip.get(ip, 0) == 0:
                ded_done.add(ip)
        prog_set("dedicados", "Escaneando servidores",
                 "Servidores com faixa dedicada verificados (%d/%d)" % (len(ded_done), len(ded_in)),
                 len(ded_done), max(1, len(ded_in)))

        # dedicado que respondeu em alguma porta está online
        for ip in dedicated:
            if tcp_map.get(ip) or udp_map.get(ip):
                alive.add(ip)

        # identificação (HTTP title / banner) + DNS reverso
        ident_jobs = sorted({(ip, p) for ip, ps in tcp_map.items() for p in ps})

        def identify(job):
            ip, p = job
            info = {}
            if p not in NON_WEB_PORTS:
                h = http_probe(ip, p)
                if h is None and p not in TLS_PORTS:
                    h = http_probe(ip, p, use_tls=True)
                    if h is not None:
                        h["scheme"] = "https"
                if h:
                    info.update(h)
            if p in (22, 3306, 3307):
                b = banner_probe(ip, p)
                if b:
                    info["banner"] = b
            return job, info

        ident = {}
        prog_set("identificacao", "Identificando serviços",
                 "Identificando serviços (0/%d portas)…" % len(ident_jobs), 0, max(1, len(ident_jobs)))
        id_done = 0
        with cf.ThreadPoolExecutor(max_workers=min(MAX_WORKERS, 12)) as ex:
            futs = [ex.submit(identify, j) for j in ident_jobs]
            for fut in cf.as_completed(futs):
                id_done += 1
                try:
                    job, info = fut.result()
                    ident[job] = info
                except Exception:
                    pass
                if id_done % 5 == 0 or id_done == len(ident_jobs):
                    prog_set("identificacao", "Identificando serviços",
                             "Identificando serviços (%d/%d portas)…" % (id_done, len(ident_jobs)),
                             id_done, max(1, len(ident_jobs)))

        host_list = sorted(scan_hosts, key=ip_key)
        names = {}
        with cf.ThreadPoolExecutor(max_workers=min(MAX_WORKERS, 16)) as ex:
            for ip, nm in zip(host_list, ex.map(reverse_dns, host_list)):
                names[ip] = nm

        prev_seen = {}
        with _lock:
            for oh in _state.get("hosts") or []:
                if oh.get("ip") and oh.get("last_seen_epoch"):
                    prev_seen[oh["ip"]] = (oh.get("last_seen_epoch"), oh.get("last_seen_at"))

        lat_map = {}
        lat_hosts = [ip for ip in host_list if ip in alive]
        def _lat_job(ip):
            if ip == LOCAL_IP:
                return ip, 0.1, "local"
            ports_hint = list(tcp_map.get(ip, set()))[:4]
            ms, meth = measure_latency(ip, ports_hint)
            return ip, ms, meth
        with cf.ThreadPoolExecutor(max_workers=min(MAX_WORKERS, 16)) as ex:
            for ip, ms, meth in ex.map(_lat_job, lat_hosts):
                lat_map[ip] = (ms, meth)

        hosts = []
        seen_now = time.time()
        seen_at = fmt(now_local())
        for ip in host_list:
            o = ip_key(ip)
            arp = arp_after.get(ip) or arp_before.get(ip) or {}
            is_online = ip in alive
            ports = []
            allp = sorted(tcp_map.get(ip, set()) | udp_map.get(ip, set()))
            for p in allp:
                is_tcp = p in tcp_map.get(ip, set())
                is_udp = p in udp_map.get(ip, set())
                info = ident.get((ip, p), {}) if is_tcp else {}
                d = None
                proc_name = None
                if ip == LOCAL_IP:
                    d = dmap.get((p, "tcp")) if is_tcp else None
                    d = d or (dmap.get((p, "udp")) if is_udp else None)
                    proc_name = (lowners or {}).get(p)
                scheme = info.get("scheme") or ("https" if p in TLS_PORTS else "http")
                is_web = bool(info.get("status")) or p in (80, 443, 8080, 8443) or (9000 <= p <= 9999)
                if p in NON_WEB_PORTS or not is_tcp:
                    is_web = False
                rec = {
                    "port": p,
                    "tcp": is_tcp,
                    "udp": is_udp,
                    "proto": proto_label(is_tcp, is_udp),
                    "docker": d,
                    "title": info.get("title"),
                    "server": info.get("server"),
                    "http_status": info.get("status"),
                    "banner": info.get("banner"),
                    "well_known": WELL_KNOWN.get(p),
                    "url": ("%s://%s:%d" % (scheme, ip, p)) if is_web else None,
                }
                if proc_name:
                    rec["process"] = proc_name
                ports.append(rec)
            ping_ms, ping_method = lat_map.get(ip, (None, None))
            if is_online:
                last_seen_epoch, last_seen_at = seen_now, seen_at
            else:
                last_seen_epoch, last_seen_at = prev_seen.get(ip, (None, None))
            hosts.append({
                "ip": ip,
                "final": o[3] if len(o) == 4 else None,
                "mac": arp.get("mac"),
                "hostname": names.get(ip),
                "online": is_online,
                "is_local": ip == LOCAL_IP,
                "dedicated": ip in ranges,
                "range": ranges.get(ip),
                "ports": ports,
                "ping_ms": ping_ms,
                "ping_method": ping_method,
                "last_seen_epoch": last_seen_epoch,
                "last_seen_at": last_seen_at,
            })

        dur = round(time.time() - t0, 1)
        end = now_local()
        with _lock:
            if discover_all:
                _discovery["hosts"] = hosts
                _discovery["at"] = fmt(end)
                _discovery["error"] = None
                keep = set(dedicated) | set(monitored) | {LOCAL_IP}
                merged = {h["ip"]: h for h in (_state.get("hosts") or []) if h.get("ip") in keep}
                for h in hosts:
                    if h.get("ip") in keep:
                        merged[h["ip"]] = h
                _state["hosts"] = list(merged.values())
            else:
                _state["hosts"] = hosts
            _state["docker"] = dinfo
            _state["local_sockets"] = linfo
            _state["subnets"] = [str(n) for n in nets]
            _state["last_scan_at"] = fmt(end)
            _state["last_scan_epoch"] = time.time()
            _state["last_duration_sec"] = dur
            _state["last_error"] = None
            _state["scans_done"] += 1
        scan_ok = True
        try:
            tmp = LAST_SCAN_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"hosts": hosts, "docker": dinfo, "local_sockets": linfo,
                           "last_scan_at": _state["last_scan_at"],
                           "last_scan_epoch": _state["last_scan_epoch"],
                           "last_duration_sec": dur}, f, ensure_ascii=False)
            os.replace(tmp, LAST_SCAN_PATH)
        except Exception as e:
            log("não salvou last_scan:", e)
        log("scan (%s) ok: %d hosts, %d portas abertas, %.1fs" % (
            trigger, sum(1 for h in hosts if h["online"]), sum(len(h["ports"]) for h in hosts), dur))
        _tg_boot["scan"] = True
    except Exception as e:
        scan_err = str(e)
        with _lock:
            _state["last_error"] = str(e)
        log("erro no scan:", repr(e))
    finally:
        prog_end(scan_ok, scan_err)
        with _lock:
            _state["scanning"] = False
        try:
            _scan_lock.release()
        except RuntimeError:
            pass
    return True


# ---------------------------------------------------------------- vigilância / recuperação automática de NAS locais
# Loop leve (a cada WATCHDOG_INTERVAL s = 60 s) que verifica os NAS locais (faixas dedicadas, ex.: .93) pelo agente
# "infos" (porta 9384 etc.) e, se preciso, só por TCP (sem subprocess ping). Somente uma transição REAL
# offline confirmado -> online dispara UMA varredura automática (sem clique em "Escanear agora"), com cooldown
# de 15 min por NAS e sem varredura extra de confirmação. Avisos do agente, erros resolvidos ou snapshot antigo
# não disparam varredura: o estado/erros são atualizados direto em memória.
# Quando um NAS local cai, marca o host como offline no snapshot na hora, sem esperar a varredura de 1 hora.
WATCHDOG_INTERVAL = float(os.environ.get("WATCHDOG_INTERVAL", "60"))
WATCHDOG_OFFLINE_CONFIRM = int(os.environ.get("WATCHDOG_OFFLINE_CONFIRM", "2"))
# Cooldown mínimo por NAS entre varreduras automáticas de recuperação (15 min).
AUTO_RESCAN_COOLDOWN_SEC = float(os.environ.get("AUTO_RESCAN_COOLDOWN_SEC", "900"))
# Intervalo mínimo global entre duas varreduras automáticas (evita rajadas de vários NAS juntos).
AUTO_RESCAN_MIN_GAP_SEC = float(os.environ.get("AUTO_RESCAN_MIN_GAP_SEC", "120"))

_watch_lock = threading.Lock()
_watch = {}            # ip -> estado da vigilância
_rescan_lock = threading.Lock()
_rescan = {"pending": False, "reasons": [], "last_auto": 0.0, "count": 0, "last_reason": None, "last_at": None,
           "last_by_ip": {}, "skipped_cooldown": 0}
_recover_notify = {}   # ip -> epoch do último aviso recebido do agente infos local
_recover_notify_hits = []


def _watch_targets():
    cfg = load_config()
    ranges = {ip: True for ip in dedicated_ips_of(cfg)}
    ips = set(ip for ip in ranges if ip != LOCAL_IP)
    with _metrics_lock:
        ips |= set(ip for ip in (_metrics.get("remote") or {}) if ip != LOCAL_IP)
    with _lock:
        for h in _state.get("hosts") or []:
            if h.get("dedicated") and h.get("ip") != LOCAL_IP:
                ips.add(h["ip"])
    return cfg, sorted(ips, key=ip_key)


def _watch_probe(ip, cfg):
    """Checagem leve: HTTP no agente infos e, se não responder, só TCP (sem subprocess ping)."""
    iport = infos_port_for(ip, cfg)
    idata, ims = (None, None)
    if iport:
        try:
            idata, ims = fetch_infos(ip, iport)
        except Exception:
            idata = None
    alive = bool(idata)
    method = "infos" if idata else None
    if not alive:
        for p in (445, 443, 80, 22):
            try:
                if tcp_open(ip, p, timeout=0.6):
                    alive = True
                    method = "tcp"
                    break
            except Exception:
                pass
    errs = []
    if idata:
        try:
            tmp = {k: idata[k] for k in INFOS_FIELDS if k in idata}
            tmp["errors"] = list(idata.get("errors") or [])
            finalize_errors(tmp)
            errs = list(tmp.get("errors") or [])
        except Exception:
            errs = list(idata.get("errors") or [])
        errs = drop_ram_errors(errs)
    return {"alive": alive, "method": method, "infos_ok": bool(idata), "infos_port": iport,
            "infos_ms": ims, "data": idata, "errors": errs}


def _host_scan_online(ip):
    with _lock:
        for h in _state.get("hosts") or []:
            if h.get("ip") == ip:
                return bool(h.get("online"))
    return None


def _mark_host_offline(ip):
    changed = False
    with _lock:
        for h in _state.get("hosts") or []:
            if h.get("ip") == ip and h.get("online"):
                h["online"] = False
                h["offline_detected_at"] = fmt(now_local())
                changed = True
    with _metrics_lock:
        r = (_metrics.get("remote") or {}).get(ip)
        if isinstance(r, dict):
            r["online"] = False
    return changed


def _mark_host_online(ip):
    """Volta a mostrar o NAS como online no snapshot sem precisar de varredura completa."""
    with _lock:
        for h in _state.get("hosts") or []:
            if h.get("ip") == ip and not h.get("online"):
                h["online"] = True
                h.pop("offline_detected_at", None)


def _apply_watch_metrics(ip, pr):
    """Atualiza na hora as métricas do NAS local com a leitura fresca do agente infos (limpa erros resolvidos)."""
    idata = pr.get("data")
    with _metrics_lock:
        rem = _metrics.setdefault("remote", {})
        cur = dict(rem.get(ip) or {"ip": ip})
        if idata:
            for k in INFOS_FIELDS:
                if k in idata:
                    cur[k] = json.loads(json.dumps(idata[k]))
            if "agent_version" not in idata:
                cur.pop("agent_version", None)  # BSL-43
            cur["source"] = "infos" if cur.get("source") in (None, "infos") else cur.get("source")
            cur["infos_ok"] = True
            if pr.get("infos_ms") is not None and cur.get("ping_ms") is None:
                cur["ping_ms"], cur["ping_method"] = pr.get("infos_ms"), "infos"
        cur["online"] = bool(pr.get("alive"))
        cur["errors"] = []
        try:
            finalize_errors(cur)
        except Exception:
            cur["errors"] = drop_ram_errors(pr.get("errors") or [])
            cur["error_count"] = len(cur["errors"])
        rem[ip] = cur
        _metrics["updated_at"] = fmt(now_local())


def request_auto_rescan(reason, ip=None):
    with _rescan_lock:
        _rescan["pending"] = True
        if reason and reason not in _rescan["reasons"]:
            _rescan["reasons"].append(reason)
        if ip:
            _rescan.setdefault("pending_ips", [])
            if ip not in _rescan["pending_ips"]:
                _rescan["pending_ips"].append(ip)
    log("auto-recuperação: varredura automática solicitada (%s)" % reason)


def _run_pending_rescan():
    now = time.time()
    with _rescan_lock:
        if not _rescan["pending"]:
            return False
        if now - _rescan["last_auto"] < AUTO_RESCAN_MIN_GAP_SEC:
            return False
    with _lock:
        if _state.get("scanning"):
            return False
    if not _scan_lock.acquire(blocking=False):
        return False
    _scan_lock.release()
    with _rescan_lock:
        reasons = list(_rescan["reasons"])
        ips = list(_rescan.get("pending_ips") or [])
        _rescan["pending"] = False
        _rescan["reasons"] = []
        _rescan["pending_ips"] = []
        _rescan["last_auto"] = time.time()
        for ip in ips:
            _rescan["last_by_ip"][ip] = time.time()
    ok = scan_once("auto-recuperacao")
    if ok:
        with _rescan_lock:
            _rescan["count"] += 1
            _rescan["last_reason"] = "; ".join(reasons)[:200]
            _rescan["last_at"] = fmt(now_local())
        log("auto-recuperação: varredura automática concluída (%s)" % "; ".join(reasons))
    else:
        with _rescan_lock:
            _rescan["pending"] = True
            for r in reasons:
                if r not in _rescan["reasons"]:
                    _rescan["reasons"].append(r)
            for ip in ips:
                if ip not in _rescan["pending_ips"]:
                    _rescan["pending_ips"].append(ip)
    return bool(ok)


def watchdog_tick():
    cfg, targets = _watch_targets()
    results = {}
    if targets:
        # sequencial: poucos NAS, evita criar pool de threads a cada ciclo
        for ip in targets:
            try:
                results[ip] = _watch_probe(ip, cfg)
            except Exception:
                results[ip] = {"alive": False, "method": None, "infos_ok": False, "infos_port": None,
                               "infos_ms": None, "data": None, "errors": []}
    now = time.time()
    for ip in targets:
        pr = results[ip]
        with _watch_lock:
            st = _watch.get(ip)
            first = st is None
            if first:
                st = {"alive": None, "infos_ok": None, "had_infos": False, "errors": [], "fail_streak": 0,
                      "degraded": False, "was_down": False, "recoveries": 0, "last_change": None,
                      "confirmed_down": False}
                _watch[ip] = st
            prev_alive = st["alive"]
            prev_errs = set(st["errors"])
            _recover_notify.pop(ip, None)   # avisos do agente não disparam varredura (só a transição real)
        alive = bool(pr["alive"])
        infos_ok = bool(pr["infos_ok"])
        errs = set(str(e) for e in pr["errors"])
        scan_on = _host_scan_online(ip)
        action = None
        if alive:
            # única causa de varredura automática: transição REAL offline confirmado -> online
            if not first and st.get("confirmed_down"):
                action = "%s voltou a responder" % ip
            st["fail_streak"] = 0
            if infos_ok:
                st["had_infos"] = True
                # erros resolvidos: limpa na hora as métricas, sem varredura
                if prev_errs and not errs or st.get("confirmed_down") or scan_on is False:
                    try:
                        _apply_watch_metrics(ip, pr)
                    except Exception as e:
                        log("vigilância: falha ao atualizar métricas:", type(e).__name__)
            if st.get("confirmed_down") or scan_on is False:
                _mark_host_online(ip)
            st["confirmed_down"] = False
            st["alive"] = True
            st["infos_ok"] = infos_ok if pr.get("infos_port") else None
            st["errors"] = sorted(errs) if infos_ok else list(prev_errs)
        else:
            st["fail_streak"] = int(st.get("fail_streak") or 0) + 1
            if st["fail_streak"] >= WATCHDOG_OFFLINE_CONFIRM:
                if prev_alive is not False or scan_on:
                    if _mark_host_offline(ip):
                        log("vigilância: %s sem resposta — marcado offline no snapshot" % ip)
                    st["last_change"] = fmt(now_local())
                st["alive"] = False
                st["confirmed_down"] = True
                st["infos_ok"] = False if pr.get("infos_port") else None
        st["last_probe"] = fmt(now_local())
        st["last_method"] = pr.get("method")
        if action:
            st["recoveries"] = int(st.get("recoveries") or 0) + 1
            st["last_recovery"] = fmt(now_local())
            st["last_change"] = st["last_recovery"]
            with _rescan_lock:
                last_ip = float(_rescan["last_by_ip"].get(ip) or 0)
                in_cool = (now - last_ip) < AUTO_RESCAN_COOLDOWN_SEC
                if in_cool:
                    _rescan["skipped_cooldown"] = int(_rescan.get("skipped_cooldown") or 0) + 1
            if in_cool:
                log("auto-recuperação: %s voltou, mas está no cooldown de %d min — sem nova varredura (estado já atualizado)" % (
                    ip, int(AUTO_RESCAN_COOLDOWN_SEC // 60)))
            else:
                request_auto_rescan(action, ip)
    _run_pending_rescan()
    return results


def watchdog_loop():
    time.sleep(min(WATCHDOG_INTERVAL, 15.0))
    while True:
        try:
            watchdog_tick()
        except Exception as e:
            log("vigilância: erro:", repr(e))
        time.sleep(WATCHDOG_INTERVAL)


def watchdog_status():
    with _watch_lock:
        w = {ip: {k: v for k, v in st.items() if k != "errors"} | {"error_count": len(st.get("errors") or [])}
             for ip, st in _watch.items()}
    with _rescan_lock:
        rs = {"pending": _rescan["pending"], "count": _rescan["count"],
              "last_reason": _rescan["last_reason"], "last_at": _rescan["last_at"],
              "cooldown_sec": AUTO_RESCAN_COOLDOWN_SEC, "skipped_cooldown": _rescan.get("skipped_cooldown", 0)}
    return {"interval_sec": WATCHDOG_INTERVAL, "nas": w, "auto_rescan": rs}


def local_recover_notify(body, ip):
    """Aviso opcional do agente infos local (NAS1_URL): iniciou ou recuperou de falha.
    Não dispara varredura: apenas agenda uma checagem leve; a varredura só ocorre em transição real offline -> online."""
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        if not (a.is_private or a.is_loopback):
            return 403, {"ok": False, "error": "somente rede local"}
    except Exception:
        return 403, {"ok": False, "error": "origem inválida"}
    now = time.time()
    _recover_notify_hits[:] = [t for t in _recover_notify_hits if now - t < 60]
    if len(_recover_notify_hits) >= 30:
        return 429, {"ok": False, "error": "muitos avisos"}
    _recover_notify_hits.append(now)
    event = _remote_clean_str((body or {}).get("event"), 30) if isinstance(body, dict) else ""
    target = str(a)
    with _watch_lock:
        _recover_notify[target] = now
    log("auto-recuperação: aviso '%s' recebido do agente infos em %s (checagem leve)" % (event or "notify", target))
    threading.Thread(target=_watchdog_soon, daemon=True).start()
    return 200, {"ok": True, "event": event or "notify"}


_soon_lock = threading.Lock()
_soon_running = [False]


def _watchdog_soon():
    with _soon_lock:
        if _soon_running[0]:
            return
        _soon_running[0] = True
    try:
        time.sleep(1.0)
        watchdog_tick()
    except Exception as e:
        log("vigilância: erro:", repr(e))
    finally:
        with _soon_lock:
            _soon_running[0] = False



def current_scan_interval_sec():
    try:
        cfg = load_config()
        minutes = runtime_cfg.clamp_scan_interval_min(cfg.get("scan_interval_min"))
        return max(60, minutes * 60)
    except Exception:
        return max(60, int(SCAN_INTERVAL_SEC or 60))


def scheduler():
    scan_once("inicial")
    while True:
        interval = current_scan_interval_sec()
        with _lock:
            _state["next_scan_epoch"] = time.time() + interval
        slept = 0
        while slept < interval:
            step = min(5, interval - slept)
            time.sleep(step)
            slept += step
            interval = current_scan_interval_sec()
        scan_once("hora")


# ---------------------------------------------------------------- segurança, autenticação, CSRF, anti brute-force e auditoria
_auth_lock = threading.Lock()
_sessions = {}       # sid -> {username, role, created_at, last_seen, ip, ua_hash, csrf_token}
_brute_fails = {}    # key -> [epoch, ...]
_brute_locks = {}    # key -> unlock_epoch
_auth_cache = {"mtime": None, "data": None}
_DUMMY_SALT = b"mr-timing-guard!"


def _load_auth():
    try:
        st = os.stat(AUTH_PATH)
        with _auth_lock:
            if _auth_cache["data"] is not None and _auth_cache["mtime"] == st.st_mtime:
                return _auth_cache["data"]
        with open(AUTH_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not data.get("session_secret") or not isinstance(data.get("users"), dict):
            return None
        with _auth_lock:
            _auth_cache["mtime"] = st.st_mtime
            _auth_cache["data"] = data
        return data
    except Exception:
        return None


def _verify_password(user_rec, password):
    if not user_rec or not isinstance(password, str):
        hashlib.scrypt(b"invalid", salt=_DUMMY_SALT, n=16384, r=8, p=1, dklen=32)
        return False
    try:
        if user_rec.get("algo") != "scrypt":
            return False
        salt = bytes.fromhex(user_rec["salt"])
        expected = user_rec["hash"]
        n = int(user_rec.get("n", 16384))
        r = int(user_rec.get("r", 8))
        p = int(user_rec.get("p", 1))
        calc = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32).hex()
        return hmac.compare_digest(calc, expected)
    except Exception:
        return False


def _audit(event, username=None, ip=None, detail=None):
    try:
        os.makedirs(DATA_DIR, exist_ok=True); os.makedirs(CONFIG_DIR, exist_ok=True); os.makedirs(HISTORY_DIR, exist_ok=True)
        ts = now_local().strftime("%Y-%m-%d %H:%M:%S %z")
        u = str(username or "-").replace("\n", " ").replace("\r", " ")[:40]
        i = str(ip or "-").replace("\n", " ").replace("\r", " ")[:64]
        d = str(detail or "").replace("\n", " ").replace("\r", " ")[:160]
        line = "[%s] event=%s user=%s ip=%s%s\n" % (ts, event, u, i, (" detail=" + d) if d else "")
        with _auth_lock:
            existed = os.path.exists(AUDIT_LOG_PATH)
            with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line)
            if not existed:
                try:
                    os.chmod(AUDIT_LOG_PATH, 0o600)
                except Exception:
                    pass
    except Exception:
        pass


def _sign_sid(secret, sid):
    return hmac.new(secret.encode("utf-8"), sid.encode("utf-8"), hashlib.sha256).hexdigest()


def _parse_cookies(header_val):
    out = {}
    if not header_val:
        return out
    for part in header_val.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _ua_hash(ua):
    return hashlib.sha256(str(ua or "").encode("utf-8")).hexdigest()[:16]


def _prune_sessions(now):
    dead = [sid for sid, s in _sessions.items()
            if (now - s["created_at"] > SESSION_MAX_SEC) or (now - s["last_seen"] > SESSION_IDLE_SEC)]
    for sid in dead:
        _sessions.pop(sid, None)


def _check_brute_lock(ip, user_norm):
    now = time.time()
    keys = [ip] + (["%s|%s" % (ip, user_norm)] if user_norm else [])
    rem = 0
    with _auth_lock:
        for k in keys:
            until = _brute_locks.get(k, 0)
            if until > now:
                rem = max(rem, int(until - now) + 1)
            elif k in _brute_locks:
                _brute_locks.pop(k, None)
    return rem


def _record_brute_fail(ip, user_norm):
    now = time.time()
    keys = [ip] + (["%s|%s" % (ip, user_norm)] if user_norm else [])
    locked_now = False
    with _auth_lock:
        for k in keys:
            arr = [t for t in _brute_fails.get(k, []) if now - t <= BRUTE_WINDOW_SEC]
            arr.append(now)
            _brute_fails[k] = arr
            if len(arr) >= BRUTE_MAX_FAILS:
                _brute_locks[k] = now + BRUTE_LOCK_SEC
                _brute_fails[k] = []
                locked_now = True
    return locked_now


def _clear_brute_fail(ip, user_norm):
    with _auth_lock:
        _brute_fails.pop("%s|%s" % (ip, user_norm), None)
        _brute_locks.pop("%s|%s" % (ip, user_norm), None)



# ---------------------------------------------------------------- alertas automáticos no Telegram (somente leitura do token em data/telegram.json)
_tg_lock = threading.Lock()
_tg_cfg_cache = {"mtime": None, "data": None}
_tg_state = {}
_tg_state_loaded = False


def _telegram_file_candidates():
    paths = [TELEGRAM_PATH, os.path.join(DATA_DIR, "telegram.json"), os.path.join(CONFIG_DIR, "telegram.json")]
    out = []
    seen = set()
    for p in paths:
        ap = os.path.abspath(p)
        if ap not in seen:
            seen.add(ap)
            out.append(ap)
    return out


def _read_telegram_file():
    for path in _telegram_file_candidates():
        try:
            st = os.stat(path)
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                return path, st.st_mtime, d
        except Exception:
            continue
    return None, None, None


def _load_telegram_raw():
    path, mtime, d = _read_telegram_file()
    if not isinstance(d, dict):
        return None
    with _tg_lock:
        if _tg_cfg_cache["data"] is not None and _tg_cfg_cache["mtime"] == mtime and _tg_cfg_cache.get("path") == path:
            return dict(_tg_cfg_cache["data"])
        _tg_cfg_cache["mtime"] = mtime
        _tg_cfg_cache["path"] = path
        _tg_cfg_cache["data"] = dict(d)
    return dict(d)


def _telegram_chat_ids(cfg):
    raw = ""
    if isinstance(cfg, dict):
        raw = cfg.get("chat_ids") or cfg.get("chat_id") or ""
    if isinstance(raw, (list, tuple)):
        parts = [str(x).strip() for x in raw]
    else:
        parts = re.split(r"[,;\s]+", str(raw or ""))
    out = []
    seen = set()
    for p in parts:
        if not p or p in seen:
            continue
        seen.add(p)
        out.append(p)
    return out


def _mask_token(token):
    tok = str(token or "").strip()
    if not tok:
        return ""
    if len(tok) <= 8:
        return "••••••••"
    return tok[:4] + "…" + tok[-3:]


def _telegram_public():
    d = _load_telegram_raw() or {}
    token = str(d.get("bot_token") or "").strip()
    chats = _telegram_chat_ids(d)
    return {
        "configured": bool(token and chats),
        "enabled": bool(d.get("enabled", True)) if d else False,
        "chat_id": ",".join(chats) if chats else None,
        "chat_ids": chats,
        "bot_token_configured": bool(token),
        "bot_token_masked": _mask_token(token) if token else "",
    }


def _save_telegram(payload):
    incoming = payload if isinstance(payload, dict) else {}
    prev = _load_telegram_raw() or {}
    token = str(incoming.get("bot_token") or incoming.get("token") or "").strip()
    if not token or set(token) <= set("•*.…"):
        token = str(prev.get("bot_token") or "").strip()
    chat_raw = incoming.get("chat_ids") if "chat_ids" in incoming else incoming.get("chat_id")
    if chat_raw in (None, "") and "chat_id" not in incoming and "chat_ids" not in incoming:
        chats = _telegram_chat_ids(prev)
    else:
        chats = _telegram_chat_ids({"chat_id": chat_raw, "chat_ids": chat_raw})
    enabled = incoming.get("enabled")
    if enabled is None:
        enabled = prev.get("enabled", True) if prev else True
    data = {
        "bot_token": token,
        "chat_id": ",".join(chats),
        "chat_ids": chats,
        "enabled": bool(enabled),
    }
    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, "telegram.json")
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    with _tg_lock:
        _tg_cfg_cache["mtime"] = None
        _tg_cfg_cache["data"] = None
        _tg_cfg_cache["path"] = None
    return data


def _load_telegram():
    d = _load_telegram_raw()
    if not isinstance(d, dict) or not d.get("bot_token") or not _telegram_chat_ids(d):
        return None
    if d.get("enabled") is False:
        return d
    return d


def _load_tg_state():
    global _tg_state_loaded, _tg_state
    if _tg_state_loaded:
        return
    _tg_state_loaded = True
    try:
        with open(TELEGRAM_STATE_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            _tg_state = d
    except Exception:
        _tg_state = {}


def _save_tg_state():
    try:
        os.makedirs(DATA_DIR, exist_ok=True); os.makedirs(CONFIG_DIR, exist_ok=True); os.makedirs(HISTORY_DIR, exist_ok=True)
        tmp = TELEGRAM_STATE_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_tg_state, f, indent=2, ensure_ascii=False)
        os.replace(tmp, TELEGRAM_STATE_PATH)
    except Exception:
        pass


def _tg_send(text):
    cfg = _load_telegram()
    if not cfg or not cfg.get("enabled", True):
        return False, "Telegram não configurado ou desativado."
    token = str(cfg.get("bot_token") or "").strip()
    chats = _telegram_chat_ids(cfg)
    if not token or not chats:
        return False, "Configuração do Telegram incompleta."
    last_ok = False
    last_info = "Falha de envio"
    try:
        import urllib.request
        url = "https://api.telegram.org/bot%s/sendMessage" % token
        for chat_id in chats:
            payload = json.dumps({"chat_id": chat_id, "text": str(text)[:3900], "parse_mode": "HTML",
                                  "disable_web_page_preview": True}).encode("utf-8")
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = json.loads(resp.read().decode("utf-8", "replace"))
                if body.get("ok"):
                    last_ok = True
                    last_info = str((body.get("result") or {}).get("message_id") or "ok")
                else:
                    last_ok = False
                    last_info = "Resposta negativa da API do Telegram."
        return last_ok, last_info
    except Exception as e:
        # Nunca incluir URL/token no erro
        return False, "Falha de envio (%s)" % type(e).__name__


def _tg_e(v):
    """Escapa texto dinâmico para parse_mode HTML do Telegram."""
    return html.escape(str(v if v is not None else ""), quote=False)


def _tg_srv(name, ip):
    return "<b>%s</b> · <code>%s</code>" % (_tg_e(name), _tg_e(ip))


def _tg_foot(ts):
    return "\n\n🕒 <i>%s (BRT)</i>" % _tg_e(ts)


STARTUP_ALERT_DELAY_SEC = int(os.environ.get("STARTUP_ALERT_DELAY_SEC", "180"))
PROCESS_START_MONO = time.monotonic()


def _tg_warming():
    """Janela de aquecimento após subir o processo: nenhum alerta automático é enviado."""
    return (time.monotonic() - PROCESS_START_MONO) < STARTUP_ALERT_DELAY_SEC


def _tg_send_async(text):
    if _tg_warming() or not _tg_boot.get("done"):
        return  # aquecimento / antes do resumo inicial: não envia alertas individuais
    threading.Thread(target=_tg_send, args=(text,), daemon=True).start()


# ==== BSL-25: Telegram enxuto — somente as 5 notificações úteis ====
# 1) Servidor offline (>= 2 verificações seguidas / janela do remoto)  2) Servidor online novamente
# 3) CPU > 60 °C (normaliza < 56 °C)  4) HD/pool UNAVAIL  5) HD/pool FAULTED
# NÃO notifica: DEGRADED, containers Docker, erros R/W/C isolados, portas, upgrades, RAM/disco, resumo de inicialização.
TG_CPU_HOT_C = float(os.environ.get("TG_CPU_HOT_C", "60"))
TG_CPU_OK_C = float(os.environ.get("TG_CPU_OK_C", "56"))
# Temperatura alta só é avisada se ficar acima de 60 °C por mais de 60 s contínuos.
TG_CPU_HOT_MIN_SEC = float(os.environ.get("TG_CPU_HOT_MIN_SEC", "120"))
# Re-alerta periódico enquanto a CPU continuar acima de 60 °C (padrão: 15 min = 900 s).
TG_CPU_HOT_REPEAT_SEC = float(os.environ.get("TG_CPU_HOT_REPEAT_SEC", "900"))
TG_USEFUL_KEY = "_useful_v1"
_TG_BAD_DISK = ("UNAVAIL", "FAULTED")
_TG_DISK_NOTE = {
    "UNAVAIL": "O HD pode ter desligado ou dado mau contato nos cabos.",
    "FAULTED": "O HD cometeu falta (erro) durante a operação — pode não ser crítico, mas é bom verificar.",
}


def _tg_can_send():
    return not _tg_warming() and bool(_tg_boot.get("done"))


def _tg_num_or_none(v):
    try:
        if v is None or isinstance(v, bool):
            return None
        return float(v)
    except Exception:
        return None


def _tg_disk_states(disks, zfs_pools=None):
    """{chave: {"st": UNAVAIL|FAULTED|None, "label": str}} dos HDs/vdevs e pools.
    O status ZFS real fica em items[].vdev_status (TrueNAS/agentes com API) ou, sem API,
    em error_disks[].reason ("status X"); pools em disks.pools[].status / zfs_pools[].status."""
    out = {}
    disks = disks if isinstance(disks, dict) else {}

    def put(key, st, label):
        st = str(st or "").upper()
        prev = out.get(key)
        if prev and prev["st"] in _TG_BAD_DISK and st not in _TG_BAD_DISK:
            return
        out[key] = {"st": st if st in _TG_BAD_DISK else None, "label": label}

    for it in disks.get("items") or []:
        if not isinstance(it, dict):
            continue
        dev = str(it.get("dev") or it.get("id") or "").strip()
        if not dev:
            continue
        cands = [it.get("vdev_status"), it.get("status"), it.get("zfs_status"), it.get("state")]
        for e in it.get("errors") or []:
            m = re.search(r"status\s+([A-Z]+)", str(e), re.I)
            if m:
                cands.append(m.group(1))
        st = next((str(c).upper() for c in cands if c and str(c).upper() in _TG_BAD_DISK), None)
        lbl = "HD <code>%s</code>" % _tg_e(dev)
        if it.get("id") and str(it.get("id")) != dev:
            lbl += " (ID <code>%s</code>)" % _tg_e(it.get("id"))
        if it.get("pool"):
            lbl += " · pool <code>%s</code>" % _tg_e(it.get("pool"))
        put("hd:" + dev, st, lbl)
    for e in disks.get("error_disks") or []:
        if not isinstance(e, dict):
            continue
        txt = " ".join(str(e.get(k) or "") for k in ("status", "reason", "vdev_status"))
        if e.get("dev"):
            key = "hd:" + str(e["dev"]).strip()
            m = re.search(r"\b(UNAVAIL|FAULTED)\b", txt.upper())
            if m and not (out.get(key) or {}).get("st"):
                put(key, m.group(1), (out.get(key) or {}).get("label") or ("HD <code>%s</code>" % _tg_e(e["dev"])))
    pools = []
    for src in (disks.get("pools"), zfs_pools):
        if isinstance(src, list):
            pools.extend(p for p in src if isinstance(p, dict) and p.get("name"))
    for p in pools:
        name = str(p.get("name"))
        put("pool:" + name, p.get("status"), "Pool ZFS <code>%s</code>" % _tg_e(name))
    for e in disks.get("error_disks") or []:
        if isinstance(e, dict) and not e.get("dev") and e.get("pool") and str(e.get("pool")) != "md":
            name = str(e.get("pool"))
            if "pool:" + name not in pools and ("pool:" + name) not in out:
                put("pool:" + name, e.get("status"), "Pool ZFS <code>%s</code>" % _tg_e(name))
    return out



# ==== BSL-39: Temperatura mínima e máxima do dia (America/Sao_Paulo) ====
_temp_daily_lock = threading.Lock()
_temp_daily_loaded = False
_temp_daily = {"date": None, "items": {}}


def _temp_daily_day(now_dt=None):
    dt = now_dt.astimezone(TZ) if now_dt is not None else now_local()
    return dt.strftime("%Y-%m-%d")


def _save_temp_daily_locked():
    try:
        os.makedirs(DATA_DIR, exist_ok=True); os.makedirs(CONFIG_DIR, exist_ok=True); os.makedirs(HISTORY_DIR, exist_ok=True)
        tmp = TEMP_DAILY_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_temp_daily, f, indent=2, ensure_ascii=False, sort_keys=True)
        os.replace(tmp, TEMP_DAILY_PATH)
    except Exception:
        pass


def _load_temp_daily_locked(today):
    global _temp_daily_loaded, _temp_daily
    if not _temp_daily_loaded:
        _temp_daily_loaded = True
        try:
            with open(TEMP_DAILY_PATH, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and d.get("date") == today and isinstance(d.get("items"), dict):
                clean = {}
                for k, v in d["items"].items():
                    if isinstance(v, dict):
                        mn = _tg_num_or_none(v.get("min_c"))
                        mx = _tg_num_or_none(v.get("max_c"))
                        if mn is not None and mx is not None:
                            clean[str(k)] = {"min_c": round(mn, 1), "max_c": round(mx, 1)}
                _temp_daily = {"date": today, "items": clean}
                return
        except Exception:
            pass
        _temp_daily = {"date": today, "items": {}}
    elif _temp_daily.get("date") != today:
        _temp_daily = {"date": today, "items": {}}
        _save_temp_daily_locked()


def record_temp_daily(key, temp_c, now_dt=None):
    """Registra leitura de temperatura da CPU para o dia atual (America/Sao_Paulo).
    Persiste em data/temp_daily.json somente quando min_c, max_c ou a data mudam."""
    t = _tg_num_or_none(temp_c)
    if t is None or t <= -50.0 or t >= 200.0 or not key:
        return None, None
    val = round(float(t), 1)
    k = str(key)
    today = _temp_daily_day(now_dt)
    with _temp_daily_lock:
        prev_date = _temp_daily.get("date")
        _load_temp_daily_locked(today)
        changed = (prev_date is not None and prev_date != today)
        ent = _temp_daily["items"].get(k)
        if not isinstance(ent, dict):
            ent = {"min_c": val, "max_c": val}
            _temp_daily["items"][k] = ent
            changed = True
        else:
            if val < ent["min_c"]:
                ent["min_c"] = val
                changed = True
            if val > ent["max_c"]:
                ent["max_c"] = val
                changed = True
        if changed:
            _save_temp_daily_locked()
        return ent["min_c"], ent["max_c"]


def get_temp_daily(key, now_dt=None):
    """Retorna (min_c, max_c) do dia atual para a chave do NAS, ou (None, None)."""
    if not key:
        return None, None
    today = _temp_daily_day(now_dt)
    with _temp_daily_lock:
        _load_temp_daily_locked(today)
        ent = _temp_daily["items"].get(str(key))
        if isinstance(ent, dict):
            return ent.get("min_c"), ent.get("max_c")
    return None, None



# ==== BSL-42: amostra da temperatura média da CPU a cada 1 minuto (persistente) ====
CPU_SAMPLE_INTERVAL_SEC = 60.0
CPU_HISTORY_KEEP_SEC = 48 * 3600.0     # retenção: últimas 48 h por servidor
CPU_SAMPLE_MAX_GAP_SEC = 150.0         # intervalo maior que isso entre amostras = sequência quebrada
CPU_ALERT_SEQ = 3                     # 3 amostras consecutivas acima do limite
CPU_SEQ_ABOVE_C = 59.0                # "acima de 59" (> 59,0)
_cpu_hist_lock = threading.RLock()
_cpu_hist_loaded = False
_cpu_hist = {"interval_sec": 60, "keep_hours": 48, "servers": {}}
_cpu_hist_last_bucket = None


def _cpu_hist_load_locked():
    global _cpu_hist_loaded, _cpu_hist
    if _cpu_hist_loaded:
        return
    _cpu_hist_loaded = True
    try:
        with open(CPU_TEMP_HISTORY_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("servers"), dict):
            clean = {}
            for k, arr in d["servers"].items():
                if not isinstance(arr, list):
                    continue
                rows = []
                for row in arr:
                    try:
                        rows.append([int(row[0]), round(float(row[1]), 1)])
                    except Exception:
                        continue
                rows.sort(key=lambda r: r[0])
                clean[str(k)] = rows
            _cpu_hist = {"interval_sec": 60, "keep_hours": 48, "servers": clean}
    except Exception:
        pass


def _cpu_hist_save_locked():
    try:
        os.makedirs(DATA_DIR, exist_ok=True); os.makedirs(CONFIG_DIR, exist_ok=True); os.makedirs(HISTORY_DIR, exist_ok=True)
        tmp = CPU_TEMP_HISTORY_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_cpu_hist, f, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        os.replace(tmp, CPU_TEMP_HISTORY_PATH)
    except Exception:
        pass


def cpu_history_add(samples, now=None):
    """Grava uma amostra (minuto) por servidor. samples: {chave: temp_c}. Uma amostra por minuto por servidor."""
    global _cpu_hist_last_bucket
    now = time.time() if now is None else float(now)
    bucket = int(now // 60)
    with _cpu_hist_lock:
        _cpu_hist_load_locked()
        changed = False
        cutoff_bucket = int((now - CPU_HISTORY_KEEP_SEC) // 60)
        for k, v in (samples or {}).items():
            t = _tg_num_or_none(v)
            if t is None or t <= -50.0 or t >= 200.0 or not k:
                continue
            arr = _cpu_hist["servers"].setdefault(str(k), [])
            if arr and arr[-1][0] >= bucket:
                continue  # já existe amostra deste minuto
            arr.append([bucket, round(float(t), 1)])
            changed = True
        for k in list(_cpu_hist["servers"].keys()):
            arr = _cpu_hist["servers"][k]
            keep = [r for r in arr if r[0] >= cutoff_bucket]
            if len(keep) != len(arr):
                changed = True
            if keep:
                _cpu_hist["servers"][k] = keep
            else:
                del _cpu_hist["servers"][k]
                changed = True
        _cpu_hist_last_bucket = bucket
        if changed:
            _cpu_hist_save_locked()


def cpu_history_get(key):
    with _cpu_hist_lock:
        _cpu_hist_load_locked()
        return [list(r) for r in _cpu_hist["servers"].get(str(key), [])]


def cpu_hot_sequence(samples, now=None, limit=CPU_SEQ_ABOVE_C, gap=CPU_SAMPLE_MAX_GAP_SEC):
    """Sequência final de amostras consecutivas (1/min, sem buracos) acima de 'limit'.
    Retorna (lista das amostras da sequência final [(bucket, temp)], última amostra ou None).
    Se a última amostra estiver velha (servidor sem leitura recente), a sequência é vazia."""
    now = time.time() if now is None else float(now)
    rows = []
    for r in samples or []:
        try:
            rows.append((int(r[0]), float(r[1])))
        except Exception:
            continue
    if not rows:
        return [], None
    rows.sort(key=lambda r: r[0])
    last = rows[-1]
    if now - last[0] * 60 > 60 + gap:
        return [], last
    seq = []
    prev_bucket = None
    for b, t in reversed(rows):
        if t <= limit:
            break
        if prev_bucket is not None and (prev_bucket - b) * 60 > gap:
            break
        seq.append((b, t))
        prev_bucket = b
    seq.reverse()
    return seq, last


def _cpu_sampler_collect():
    """Temperatura média atual de cada NAS online (mesmas chaves do temp_daily.json)."""
    out = {}
    with _metrics_lock:
        loc = dict(_metrics.get("local") or {})
        rem = {k: dict(v) for k, v in (_metrics.get("remote") or {}).items() if isinstance(v, dict)}
    if loc.get("temp_c") is not None:
        out[LOCAL_IP] = loc.get("temp_c")
    for ip, r in rem.items():
        if r.get("online") is False:
            continue
        if r.get("temp_c") is not None:
            out[ip] = r.get("temp_c")
    try:
        for r in remote_list(include_metrics=True):
            m = r.get("metrics")
            if r.get("online") and isinstance(m, dict) and m.get("temp_c") is not None:
                out["remote:" + str(r.get("nas_id"))] = m.get("temp_c")
    except Exception:
        pass
    return out


def cpu_sampler_loop():
    """A cada minuto (alinhado ao relógio) salva a temperatura média da CPU de cada NAS e avalia os alertas."""
    time.sleep(20.0)  # espera a primeira coleta de métricas
    while True:
        try:
            now = time.time()
            bucket = int(now // 60)
            if bucket != _cpu_hist_last_bucket:
                cpu_history_add(_cpu_sampler_collect(), now)
                try:
                    _tg_check_useful()
                except Exception as e:
                    log("telegram alertas úteis (amostra CPU):", type(e).__name__)
        except Exception as e:
            log("amostra temperatura CPU:", repr(e))
        now = time.time()
        time.sleep(max(1.0, 60.0 - (now % 60.0) + 2.0))  # acorda ~2 s após o próximo minuto

def _temp_daily_key_from_tg_key(tg_key):
    k = str(tg_key or "")
    if k.startswith("local:"):
        return k[6:]
    if k.startswith("remoto:"):
        return "remote:" + k[7:]
    return k


def _fmt_temp_br(v):
    return ("%.1f" % float(v)).replace(".", ",")


def _tg_eval_useful(servers):
    """Avalia as 5 notificações úteis. servers: lista de dicts
    {key, srv(html), online, streak_needed, metrics, zfs_pools}. Retorna lista de mensagens."""
    ts = now_local().strftime("%d/%m/%Y %H:%M")
    msgs = []
    can = _tg_can_send()
    with _tg_lock:
        _load_tg_state()
        us = _tg_state.get(TG_USEFUL_KEY)
        if not isinstance(us, dict):
            us = {}
        before = json.dumps(us, sort_keys=True)
        for s in servers:
            key = s["key"]
            srv = s["srv"]
            online = bool(s.get("online"))
            m = s.get("metrics") if isinstance(s.get("metrics"), dict) else {}
            st = us.get(key)
            if not isinstance(st, dict):
                # primeira observação: baseline (offline já existente será alertado após as verificações seguintes)
                st = {"online": True, "streak": 0, "offline_alerted": False, "cpu_hot": False, "disks": None}
                us[key] = st
            pend = []

            # 1) / 2) offline / online
            if online:
                if st.get("offline_alerted"):
                    if can:
                        pend.append("✅ <b>Servidor online</b>\n%s\n• Voltou a responder.%s" % (srv, _tg_foot(ts)))
                        st["offline_alerted"] = False
                st["streak"] = 0
                st["last_obs"] = None
                st["online"] = True
            else:
                obs = s.get("obs")
                if obs is None or st.get("last_obs") != obs:
                    st["streak"] = int(st.get("streak") or 0) + 1
                    st["last_obs"] = obs
                need = int(s.get("streak_needed") or 2)
                if st["streak"] >= need and not st.get("offline_alerted"):
                    if can:
                        why = s.get("offline_reason") or ("Sem resposta em %d verificações seguidas." % st["streak"])
                        pend.append("🚨 <b>Servidor offline</b>\n%s\n• %s%s" % (srv, _tg_e(why), _tg_foot(ts)))
                        st["offline_alerted"] = True
                        st["online"] = False
                st["cpu_hot_since"] = None  # offline: zera a contagem de temperatura alta
                continue_offline = True  # offline: não avalia CPU/HD com dados antigos
                if pend:
                    msgs.extend(pend)
                continue

            # 3) BSL-42: CPU acima de 59 °C em 3 amostras consecutivas de 1 em 1 min (cpu_temp_history.json)
            #    + re-alerta a cada 15 min enquanto continuar acima de 59 °C; leitura <= 59 °C zera a sequência
            #    e, se houve alerta, envia "normalizada".
            dk_hist = _temp_daily_key_from_tg_key(key)
            seq, last_s = cpu_hot_sequence(cpu_history_get(dk_hist))
            if last_s is not None:
                now_t = time.time()
                t = float(last_s[1])
                d_min, d_max = get_temp_daily(dk_hist)
                mm_line = ""
                if d_min is not None and d_max is not None:
                    mm_line = "\n• Mín/Máx do dia: <b>%s °C</b> / <b>%s °C</b>" % (
                        _tg_e(_fmt_temp_br(d_min)), _tg_e(_fmt_temp_br(d_max)))
                lbl_s = (" (%s)" % _tg_e(m.get("temp_label"))) if m.get("temp_label") else ""
                lim_txt = _tg_e(_fmt_temp_br(CPU_SEQ_ABOVE_C).replace(",0", ""))
                if t > CPU_SEQ_ABOVE_C:
                    if len(seq) >= CPU_ALERT_SEQ:
                        three = seq[-CPU_ALERT_SEQ:]
                        seq_txt = " → ".join("%s °C" % _tg_e(_fmt_temp_br(v)) for _, v in three)
                        avg3 = sum(v for _, v in three) / float(len(three))
                        since_b = seq[0][0]
                        if not st.get("cpu_hot"):
                            if can:
                                pend.append(
                                    "🌡️ <b>CPU acima de %s °C em %d leituras seguidas</b>\n%s"
                                    "\n• Temperatura média da CPU: <b>%s °C</b>%s"
                                    "\n• Leituras de 1 em 1 min: %s (média %s °C)%s%s" % (
                                        lim_txt, CPU_ALERT_SEQ, srv, _tg_e(_fmt_temp_br(t)), lbl_s,
                                        seq_txt, _tg_e(_fmt_temp_br(avg3)), mm_line, _tg_foot(ts)))
                                st["cpu_hot"] = True
                                st["cpu_hot_last_alert"] = now_t
                                st["cpu_hot_alert_bucket"] = last_s[0]
                        else:
                            last_al = _tg_num_or_none(st.get("cpu_hot_last_alert")) or 0.0
                            if (now_t - last_al) >= TG_CPU_HOT_REPEAT_SEC and can:
                                mins = max(1, int(last_s[0] - since_b) + 1)
                                pend.append(
                                    "🌡️ <b>CPU continua acima de %s °C</b>\n%s"
                                    "\n• Temperatura média da CPU: <b>%s °C</b>%s"
                                    "\n• Leituras de 1 em 1 min: %s"
                                    "\n• Acima de %s °C há %d min (novo aviso a cada %d min).%s%s" % (
                                        lim_txt, srv, _tg_e(_fmt_temp_br(t)), lbl_s, seq_txt,
                                        lim_txt, mins, max(1, int(round(TG_CPU_HOT_REPEAT_SEC / 60.0))),
                                        mm_line, _tg_foot(ts)))
                                st["cpu_hot_last_alert"] = now_t
                elif now_t - last_s[0] * 60 <= 60 + CPU_SAMPLE_MAX_GAP_SEC:
                    # última amostra <= 59 °C: sequência zerada
                    st["cpu_hot_since"] = None
                    if st.get("cpu_hot"):
                        if can:
                            pend.append("✅ <b>Temperatura da CPU normalizada</b>\n%s\n• Temperatura média da CPU: <b>%s °C</b>%s%s%s" % (
                                srv, _tg_e(_fmt_temp_br(t)), lbl_s, mm_line, _tg_foot(ts)))
                            st["cpu_hot"] = False
                            st["cpu_hot_last_alert"] = 0

            # 4) / 5) HD/pool UNAVAIL e FAULTED
            dk = m.get("disks") if isinstance(m.get("disks"), dict) else None
            zp = s.get("zfs_pools") if isinstance(s.get("zfs_pools"), list) else None
            if dk is not None or zp is not None:
                cur = _tg_disk_states(dk, zp)
                prev = st.get("disks")
                if not isinstance(prev, dict):
                    if can or not any(v["st"] for v in cur.values()):
                        st["disks"] = {k: v["st"] for k, v in cur.items()}
                        # baseline durante aquecimento com problema ativo: reavalia depois
                        if not can and any(v["st"] for v in cur.values()):
                            st["disks"] = None
                else:
                    newprev = dict(prev)
                    for k, v in cur.items():
                        old = prev.get(k)
                        if v["st"] and v["st"] != old:
                            if can:
                                title = "HD com status %s" % v["st"] if k.startswith("hd:") else "Pool ZFS com status %s" % v["st"]
                                pend.append("💽 <b>%s</b>\n%s\n• %s — status <b>%s</b>\n• %s%s" % (
                                    title, srv, v["label"], v["st"], _TG_DISK_NOTE[v["st"]], _tg_foot(ts)))
                                newprev[k] = v["st"]
                        elif not v["st"] and old in _TG_BAD_DISK:
                            if can:
                                pend.append("✅ <b>%s normalizado</b>\n%s\n• %s — status <b>%s</b> resolvido.%s" % (
                                    "HD" if k.startswith("hd:") else "Pool ZFS", srv, v["label"], old, _tg_foot(ts)))
                                newprev[k] = None
                    for k, old in prev.items():
                        if k not in cur and old in _TG_BAD_DISK and can and dk is not None and (dk.get("items") or dk.get("pools")):
                            # sumiu da lista (ex.: disco removido/substituído) — encerra o alerta
                            newprev[k] = None
                    if can:
                        st["disks"] = newprev
            msgs.extend(pend)
        # remove estados de servidores que não existem mais? mantém (poucos servidores)
        if json.dumps(us, sort_keys=True) != before:
            _tg_state[TG_USEFUL_KEY] = us
            _save_tg_state()
    for msg in msgs:
        _tg_send_async(msg)
    return msgs


def _tg_useful_local_servers(local_m, remote_map):
    app_cfg = load_config()
    aliases = app_cfg.get("host_aliases") or {}
    out = []
    allsrv = {}
    if isinstance(local_m, dict) and local_m.get("ip"):
        allsrv[local_m["ip"]] = dict(local_m, online=True)
    for ip, rm in (remote_map or {}).items():
        if isinstance(rm, dict):
            allsrv[ip] = rm
    with _metrics_lock:
        seq = _metrics.get("remote_seq")
    for ip, m in sorted(allsrv.items(), key=lambda kv: ip_key(kv[0])):
        name = aliases.get(ip) or DEFAULT_ALIASES.get(ip) or ("NAS .%d" % ip_key(ip)[3] if len(ip_key(ip)) == 4 else ip)
        online = bool(m.get("online")) if m.get("online") is not None else (ip == LOCAL_IP)
        out.append({"key": "local:" + ip, "srv": _tg_srv(name, ip), "online": online, "streak_needed": 2, "metrics": m,
                    "obs": "r%d" % int(seq or 0)})
    return out


def _tg_useful_remote_servers():
    out = []
    try:
        lst = remote_list(include_metrics=True)
    except Exception:
        return out
    for r in lst:
        age = r.get("last_seen_sec")
        out.append({"key": "remoto:" + str(r.get("nas_id")), "srv": _tg_remote_srv(r), "online": bool(r.get("online")),
                    "streak_needed": 1,  # a janela REMOTE_ONLINE_SEC já equivale a vários envios perdidos
                    "offline_reason": "Sem envio do agente %s (limite: %d s). Último envio: %s" % (
                        ("há %d s" % age) if age is not None else "nunca", int(REMOTE_ONLINE_SEC), r.get("last_seen_brt") or "–"),
                    "metrics": r.get("metrics"), "zfs_pools": r.get("zfs_pools")})
    return out


def _tg_check_useful():
    tgc = _load_telegram()
    if not tgc or not tgc.get("enabled", True):
        return []
    with _metrics_lock:
        loc = dict(_metrics.get("local") or {})
        rem = {k: dict(v) for k, v in (_metrics.get("remote") or {}).items() if isinstance(v, dict)}
    return _tg_eval_useful(_tg_useful_local_servers(loc, rem) + _tg_useful_remote_servers())


def _tg_check_servers(local_m, remote_map):
    """Desativado (BSL-25): Telegram envia somente as 5 notificações úteis."""
    return []
    cfg = _load_telegram()
    if not cfg or not cfg.get("enabled", True):
        return
    all_srv = {}
    if isinstance(local_m, dict) and local_m.get("ip"):
        all_srv[local_m["ip"]] = dict(local_m, online=True)
    for ip, rm in (remote_map or {}).items():
        if isinstance(rm, dict):
            all_srv[ip] = rm
    if not all_srv:
        return

    app_cfg = load_config()
    aliases = app_cfg.get("host_aliases") or {}
    now = time.time()
    ts = now_local().strftime("%d/%m/%Y %H:%M")
    msgs = []

    with _tg_lock:
        _load_tg_state()
        changed = False
        for ip, m in sorted(all_srv.items(), key=lambda kv: ip_key(kv[0])):
            name = aliases.get(ip) or ("NAS .%d" % ip_key(ip)[3] if len(ip_key(ip)) == 4 else ip)
            online = bool(m.get("online")) if m.get("online") is not None else (ip == LOCAL_IP)
            cur_errs = sorted(set(str(e).strip() for e in (m.get("errors") or []) if str(e).strip()))
            prev = _tg_state.get(ip)

            if prev is None:
                _tg_state[ip] = {
                    "online": online,
                    "offline_streak": 0 if online else 1,
                    "offline_alerted": False,
                    "errors": cur_errs,
                    "last_alert_at": 0,
                }
                changed = True
                continue

            # 1) Queda / Recuperação de NAS (exige >= 2 ciclos consecutivos offline)
            if online:
                if prev.get("offline_alerted"):
                    msgs.append("✅ <b>NAS online novamente</b>\n%s\n• Voltou a responder às verificações.%s" % (_tg_srv(name, ip), _tg_foot(ts)))
                    prev["offline_alerted"] = False
                    changed = True
                if prev.get("offline_streak", 0) != 0 or not prev.get("online"):
                    prev["offline_streak"] = 0
                    prev["online"] = True
                    changed = True
            else:
                streak = int(prev.get("offline_streak") or 0) + 1
                prev["offline_streak"] = streak
                if prev.get("online") and streak >= 2 and not prev.get("offline_alerted"):
                    msgs.append("🚨 <b>NAS offline</b>\n%s\n• Sem resposta há %d verificações seguidas.%s" % (_tg_srv(name, ip), streak, _tg_foot(ts)))
                    prev["offline_alerted"] = True
                    prev["online"] = False
                    prev["last_alert_at"] = now
                    changed = True
                elif streak >= 2:
                    prev["online"] = False
                    changed = True

            # 2) Mudança de erros de sistema / HD / ZFS
            prev_errs = set(prev.get("errors") or [])
            cur_set = set(cur_errs)
            added = sorted(cur_set - prev_errs)
            if added and (now - float(prev.get("last_alert_at") or 0) >= 60):
                bullets = "\n".join("• %s" % _tg_e(e) for e in added[:10])
                msgs.append("⚠️ <b>Novos erros detectados</b>\n%s\n%s%s" % (_tg_srv(name, ip), bullets, _tg_foot(ts)))
                prev["errors"] = cur_errs
                prev["last_alert_at"] = now
                changed = True
            elif prev_errs and not cur_set and online:
                msgs.append("✅ <b>NAS normalizado</b>\n%s\n• Todos os alertas anteriores foram resolvidos.%s" % (_tg_srv(name, ip), _tg_foot(ts)))
                prev["errors"] = []
                changed = True
            elif cur_set != prev_errs:
                prev["errors"] = cur_errs
                changed = True

        if changed:
            _save_tg_state()

    for msg in msgs:
        _tg_send_async(msg)


TG_DOCKER_CHECK_SEC = float(os.environ.get("TG_DOCKER_CHECK_SEC", "60"))
_tg_docker_next = [0.0]
_TG_DOCKER_BAD_STATES = {"exited", "dead", "restarting", "paused", "removing", "created"}


_TG_ONESHOT_NAME_RE = re.compile(r"-(init|permissions|setup|migrate)(-\d+)?$", re.I)


def _tg_image_short(img):
    """Remove o digest @sha256:... do nome da imagem para exibição."""
    return str(img or "").split("@", 1)[0]


def _tg_docker_oneshot_ok(c):
    """Container auxiliar one-shot (TrueNAS/Compose) que encerrou normalmente com código 0."""
    st = str(c.get("state") or "").lower()
    status = str(c.get("status") or "")
    if st != "exited" or not re.search(r"exited \(0\)", status, re.I):
        return False
    name = str(c.get("name") or "")
    image = str(c.get("image") or "").lower()
    return bool(_TG_ONESHOT_NAME_RE.search(name)) or "container-utils" in image


def _tg_docker_bad(c):
    st = str(c.get("state") or "").lower()
    status = str(c.get("status") or "").lower()
    if "unhealthy" in status:
        return True
    if _tg_docker_oneshot_ok(c):
        return False
    if st == "running":
        return False
    return st in _TG_DOCKER_BAD_STATES or bool(st)


def _tg_port_name(ip, port, pobj, cfg):
    labels = (cfg or {}).get("port_labels") or {}
    lab = labels.get("%s:%d" % (ip, int(port)))
    if lab:
        return str(lab)
    pobj = pobj or {}
    d = pobj.get("docker") or {}
    if isinstance(d, dict) and d.get("container"):
        return str(d["container"])
    if pobj.get("well_known"):
        return str(pobj["well_known"])
    if pobj.get("title"):
        return str(pobj["title"])[:40]
    return WELL_KNOWN.get(int(port)) or "serviço"


def _tg_check_services(hosts, docker_info, cfg=None):
    """Desativado (BSL-25): Telegram envia somente as 5 notificações úteis."""
    return []
    """Vigia serviços: containers Docker do NAS-1 e portas de serviço dos NAS (.91-.96).
    hosts=None -> verifica somente containers Docker (checagem periódica).
    Persiste baseline/estado em data/telegram_state.json (chave "_services"), com deduplicação."""
    tgc = _load_telegram()
    if not tgc or not tgc.get("enabled", True):
        return []
    if cfg is None:
        cfg = load_config()
    aliases = cfg.get("host_aliases") or {}
    ranges = {ip: True for ip in dedicated_ips_of(cfg)} or DEFAULT_IP_RANGES
    ts = now_local().strftime("%d/%m/%Y %H:%M")
    msgs = []

    with _tg_lock:
        _load_tg_state()
        svc = _tg_state.get("_services")
        if not isinstance(svc, dict):
            svc = {}
        changed = False

        # ---- containers Docker (NAS-1)
        if isinstance(docker_info, dict) and docker_info.get("available") and isinstance(docker_info.get("container_list"), list):
            cur = {}
            for c in docker_info["container_list"]:
                if isinstance(c, dict) and c.get("name"):
                    cur[str(c["name"])] = c
            dk = svc.get("docker")
            if not isinstance(dk, dict) or not dk.get("baseline"):
                svc["docker"] = {"baseline": True, "containers": {
                    n: {"bad": _tg_docker_bad(c), "state": c.get("state"), "alerted": _tg_docker_bad(c),
                        "image": c.get("image"), "ports": c.get("ports") or []}
                    for n, c in cur.items()}}
                changed = True
            else:
                prevc = dk.get("containers") or {}
                probs, recs = [], []
                newc = {}
                for n, c in cur.items():
                    bad = _tg_docker_bad(c)
                    p = prevc.get(n) or {}
                    alerted = bool(p.get("alerted"))
                    st = str(c.get("state") or "?")
                    status = str(c.get("status") or "")
                    ports = c.get("ports") or p.get("ports") or []
                    extra = []
                    if c.get("image"):
                        extra.append("imagem <code>%s</code>" % _tg_e(_tg_image_short(c.get("image"))))
                    if ports:
                        extra.append("porta <code>%s</code>" % _tg_e(", ".join(str(x) for x in ports)))
                    desc = "<code>%s</code>" % _tg_e(n)
                    if extra:
                        desc += " (%s)" % ", ".join(extra)
                    desc += " — estado: <b>%s</b>%s" % (_tg_e(st), (" [%s]" % _tg_e(status)) if status and status.lower() != st.lower() else "")
                    prev_bad = bool(p.get("bad")) if n in prevc else False
                    if bad and not alerted and not prev_bad:
                        probs.append(desc)
                        alerted = True
                    elif not bad and alerted:
                        recs.append("<code>%s</code> — estado: <b>%s</b>" % (_tg_e(n), _tg_e(st)))
                        alerted = False
                    newc[n] = {"bad": bad, "state": c.get("state"), "alerted": alerted,
                               "image": c.get("image"), "ports": ports}
                for n, p in prevc.items():
                    if n in cur:
                        continue
                    # container removido: se estava em execução e saudável, avisa; se já alertado, considera resolvido
                    if not p.get("bad") and not p.get("alerted") and str(p.get("state") or "").lower() == "running":
                        probs.append("<code>%s</code>%s — <b>removido do Docker</b>" % (_tg_e(n), (" (imagem <code>%s</code>)" % _tg_e(_tg_image_short(p["image"]))) if p.get("image") else ""))
                if probs:
                    msgs.append("🐳 <b>Serviço Docker com problema</b>\n%s\n%s%s" % (
                        _tg_srv(aliases.get(LOCAL_IP) or "NAS local", LOCAL_IP), "\n".join("• %s" % x for x in probs[:15]), _tg_foot(ts)))
                if recs:
                    msgs.append("✅ <b>Serviço Docker normalizado</b>\n%s\n%s%s" % (
                        _tg_srv(aliases.get(LOCAL_IP) or "NAS local", LOCAL_IP), "\n".join("• %s" % x for x in recs[:15]), _tg_foot(ts)))
                dk["containers"] = newc
                changed = True

        # ---- portas de serviço dos NAS (.91-.96)
        if hosts is not None:
            pk = svc.get("ports")
            if not isinstance(pk, dict):
                pk = {}
            for h in hosts:
                if not isinstance(h, dict):
                    continue
                ip = h.get("ip")
                if ip not in ranges:
                    continue
                if not h.get("online"):
                    continue  # NAS offline: tratado pelo alerta de queda; não mexe no baseline de portas
                name = aliases.get(ip) or DEFAULT_ALIASES.get(ip) or ip
                openp, names = set(), {}
                for p in h.get("ports") or []:
                    try:
                        pn = int(p.get("port"))
                    except Exception:
                        continue
                    openp.add(pn)
                    names[str(pn)] = _tg_port_name(ip, pn, p, cfg)
                prev = pk.get(ip)
                if not isinstance(prev, dict) or not prev.get("baseline"):
                    pk[ip] = {"baseline": True, "open": sorted(openp), "down": [], "names": names}
                    changed = True
                    continue
                popen = set(int(x) for x in (prev.get("open") or []))
                down = set(int(x) for x in (prev.get("down") or []))
                pnames = dict(prev.get("names") or {})
                newly_down = sorted((popen - openp) - down)
                recovered = sorted(down & openp)
                still_down = (down | set(newly_down)) - openp
                pnames.update(names)
                if newly_down:
                    lst = "\n".join("• Porta <code>%d</code> — %s" % (x, _tg_e(pnames.get(str(x)) or WELL_KNOWN.get(x) or "serviço")) for x in newly_down)
                    msgs.append("🔌 <b>Serviço(s) fora do ar</b>\n%s\n%s%s" % (_tg_srv(name, ip), lst, _tg_foot(ts)))
                if recovered:
                    lst = "\n".join("• Porta <code>%d</code> — %s" % (x, _tg_e(pnames.get(str(x)) or WELL_KNOWN.get(x) or "serviço")) for x in recovered)
                    msgs.append("✅ <b>Serviço(s) restaurado(s)</b>\n%s\n%s%s" % (_tg_srv(name, ip), lst, _tg_foot(ts)))
                keep_names = {k: v for k, v in pnames.items() if int(k) in openp or int(k) in still_down}
                pk[ip] = {"baseline": True, "open": sorted(openp), "down": sorted(still_down), "names": keep_names}
                changed = True
            svc["ports"] = pk

        if changed:
            _tg_state["_services"] = svc
            _save_tg_state()

    for msg in msgs:
        _tg_send_async(msg)
    return msgs


def _tg_remote_srv(r):
    name = r.get("nas_name") or r.get("nas_id")
    sub = "remoto" + ((" · " + r["site"]) if r.get("site") else "")
    return "<b>%s</b> · <code>%s</code> (%s)" % (_tg_e(name), _tg_e(r.get("nas_id")), _tg_e(sub))


def _tg_remote_disk_issues(r):
    """Problemas de HD / pools ZFS de um NAS remoto (pool fora de ONLINE, erros R/W/C, discos com erro)."""
    m = r.get("metrics") if isinstance(r.get("metrics"), dict) else {}
    dk = m.get("disks") if isinstance(m.get("disks"), dict) else {}
    issues = []
    pools = r.get("zfs_pools") if isinstance(r.get("zfs_pools"), list) else (dk.get("pools") or [])
    for p in pools:
        if isinstance(p, dict):
            st = str(p.get("status") or "").upper()
            if st and st != "ONLINE":
                issues.append("Pool ZFS %s: %s" % (p.get("name"), st))
    for it in dk.get("items") or []:
        if not isinstance(it, dict):
            continue
        re_, we_, ce_ = (int(_remote_num(it.get(k)) or 0) for k in ("read_errors", "write_errors", "checksum_errors"))
        st = str(it.get("status") or "").upper()
        vs = str(it.get("vdev_status") or "").upper()
        if re_ + we_ + ce_ > 0 or st in ("ERROR", "FAILED", "FAULTED", "DEGRADED") or (vs and vs != "ONLINE"):
            lbl = "HD %s" % (it.get("dev") or "?")
            if it.get("id") and it.get("id") != it.get("dev"):
                lbl += " (ID %s)" % it.get("id")
            det = []
            if re_ + we_ + ce_ > 0:
                det.append("erros R/W/C %d/%d/%d" % (re_, we_, ce_))
            if vs and vs != "ONLINE":
                det.append("status %s" % vs)
            elif st and st not in ("OK", "ONLINE"):
                det.append("status %s" % st)
            issues.append(lbl + (": " + ", ".join(det) if det else ""))
    for e in dk.get("error_disks") or []:
        if isinstance(e, dict) and not e.get("dev") and e.get("reason"):
            issues.append(str(e["reason"]))
    out = []
    for i in issues:
        i = str(i).strip()
        if i and i not in out:
            out.append(i)
    return out


def _tg_check_remote_nas():
    """Desativado (BSL-25): Telegram envia somente as 5 notificações úteis."""
    return []
    """Vigia NAS remotos (push): offline/online (>60 s sem envio), containers Docker parados e erros de HD/ZFS.
    Avisa só na mudança de estado e na recuperação; respeita o aquecimento inicial (STARTUP_ALERT_DELAY_SEC)."""
    tgc = _load_telegram()
    if not tgc or not tgc.get("enabled", True):
        return []
    lst = remote_list(include_metrics=True)
    ts = now_local().strftime("%d/%m/%Y %H:%M")
    msgs = []
    with _tg_lock:
        _load_tg_state()
        rs = _tg_state.get("_remote_push")
        if not isinstance(rs, dict):
            rs = {}
        changed = False
        ids = set()
        for r in lst:
            rid = r["nas_id"]
            ids.add(rid)
            online = bool(r.get("online"))
            age = r.get("last_seen_sec")
            prev = rs.get(rid)
            m = r.get("metrics") if isinstance(r.get("metrics"), dict) else {}
            srv = _tg_remote_srv(r)
            if not isinstance(prev, dict):
                rs[rid] = {"online": online, "offline_alerted": False, "containers": None, "disks": None,
                           "name": r.get("nas_name")}
                changed = True
                prev = rs[rid]
                # primeira observação: baseline; problemas ativos entram no resumo pós-aquecimento

            # 1) offline / online
            if not online:
                if prev.get("online") and not prev.get("offline_alerted"):
                    ago = ("há %d s" % age) if age is not None else "há mais de %d s" % REMOTE_ONLINE_SEC
                    msgs.append("🚨 <b>NAS remoto offline</b>\n%s\n• Sem envio do agente %s (limite: %d s).\n• Último envio: %s%s" % (
                        srv, ago, REMOTE_ONLINE_SEC, _tg_e(r.get("last_seen_brt") or "–"), _tg_foot(ts)))
                    prev["offline_alerted"] = True
                prev["online"] = False
                changed = True
                continue  # offline: não avalia containers/discos com dados antigos
            if prev.get("offline_alerted"):
                msgs.append("✅ <b>NAS remoto online novamente</b>\n%s\n• O agente voltou a enviar métricas.%s" % (srv, _tg_foot(ts)))
                prev["offline_alerted"] = False
            prev["online"] = True

            # 2) containers Docker parados
            conts = r.get("docker_containers")
            if isinstance(conts, list):
                cur = {}
                for c in conts:
                    if isinstance(c, dict) and c.get("name"):
                        cur[str(c["name"])] = c
                pc = prev.get("containers")
                if not isinstance(pc, dict):
                    prev["containers"] = {n: {"bad": _tg_docker_bad(c), "state": c.get("state"), "alerted": _tg_docker_bad(c),
                                              "image": c.get("image")} for n, c in cur.items()}
                else:
                    probs, recs, newc = [], [], {}
                    for n, c in cur.items():
                        bad = _tg_docker_bad(c)
                        p = pc.get(n) or {}
                        alerted = bool(p.get("alerted"))
                        st = str(c.get("state") or "?")
                        status = str(c.get("status") or "")
                        prev_bad = bool(p.get("bad")) if n in pc else False
                        if bad and not alerted and not prev_bad:
                            desc = "<code>%s</code>" % _tg_e(n)
                            if c.get("image"):
                                desc += " (imagem <code>%s</code>)" % _tg_e(_tg_image_short(c.get("image")))
                            desc += " — estado: <b>%s</b>%s" % (_tg_e(st), (" [%s]" % _tg_e(status)) if status and status.lower() != st.lower() else "")
                            probs.append(desc)
                            alerted = True
                        elif not bad and alerted:
                            recs.append("<code>%s</code> — estado: <b>%s</b>" % (_tg_e(n), _tg_e(st)))
                            alerted = False
                        newc[n] = {"bad": bad, "state": c.get("state"), "alerted": alerted, "image": c.get("image")}
                    for n, p in pc.items():
                        if n in cur:
                            continue
                        if not p.get("bad") and not p.get("alerted") and str(p.get("state") or "").lower() == "running":
                            probs.append("<code>%s</code>%s — <b>removido do Docker</b>" % (_tg_e(n), (" (imagem <code>%s</code>)" % _tg_e(_tg_image_short(p["image"]))) if p.get("image") else ""))
                        elif p.get("alerted"):
                            recs.append("<code>%s</code> — <b>removido do Docker</b> (alerta encerrado)" % _tg_e(n))
                    if probs:
                        msgs.append("🐳 <b>Container Docker parado (NAS remoto)</b>\n%s\n%s%s" % (srv, "\n".join("• %s" % x for x in probs[:15]), _tg_foot(ts)))
                    if recs:
                        msgs.append("✅ <b>Container Docker normalizado (NAS remoto)</b>\n%s\n%s%s" % (srv, "\n".join("• %s" % x for x in recs[:15]), _tg_foot(ts)))
                    prev["containers"] = newc

            # 3) HD / pools ZFS
            dk = m.get("disks") if isinstance(m.get("disks"), dict) else None
            if dk is not None or isinstance(r.get("zfs_pools"), list):
                cur_d = _tg_remote_disk_issues(r)
                pd = prev.get("disks")
                if not isinstance(pd, list):
                    prev["disks"] = cur_d
                else:
                    added = [x for x in cur_d if x not in pd]
                    if added:
                        msgs.append("⚠️ <b>Erro de HD / ZFS (NAS remoto)</b>\n%s\n%s%s" % (srv, "\n".join("• %s" % _tg_e(x) for x in added[:10]), _tg_foot(ts)))
                    elif pd and not cur_d:
                        msgs.append("✅ <b>HDs / ZFS normalizados (NAS remoto)</b>\n%s\n• Os erros anteriores de HD / pools ZFS foram resolvidos.%s" % (srv, _tg_foot(ts)))
                    if cur_d != pd:
                        prev["disks"] = cur_d
            changed = True
        for rid in list(rs.keys()):
            if rid not in ids:
                rs.pop(rid, None)
                changed = True
        if changed:
            _tg_state["_remote_push"] = rs
            _save_tg_state()
    for msg in msgs:
        _tg_send_async(msg)
    return msgs


def _tg_remote_summary_sections():
    """Seções de problemas ativos de NAS remotos para o resumo pós-aquecimento."""
    try:
        lst = remote_list(include_metrics=True)
    except Exception:
        return []
    off, cont, disk = [], [], []
    for r in lst:
        srv = _tg_remote_srv(r)
        if not r.get("online"):
            age = r.get("last_seen_sec")
            off.append("%s\n• Sem envio do agente %s · último envio: %s" % (srv, ("há %d s" % age) if age is not None else "nunca", _tg_e(r.get("last_seen_brt") or "–")))
            continue
        bad = []
        for c in r.get("docker_containers") or []:
            if isinstance(c, dict) and c.get("name") and _tg_docker_bad(c):
                st = str(c.get("state") or "?")
                status = str(c.get("status") or "")
                d = "<code>%s</code>" % _tg_e(c["name"])
                if c.get("image"):
                    d += " (imagem <code>%s</code>)" % _tg_e(_tg_image_short(c.get("image")))
                d += " — estado: <b>%s</b>%s" % (_tg_e(st), (" [%s]" % _tg_e(status)) if status and status.lower() != st.lower() else "")
                bad.append(d)
        if bad:
            cont.append("%s\n%s" % (srv, "\n".join("• %s" % x for x in bad[:15])))
        di = _tg_remote_disk_issues(r)
        if di:
            disk.append("%s\n%s" % (srv, "\n".join("• %s" % _tg_e(x) for x in di[:10])))
    out = []
    if off:
        out.append("📡 <b>NAS remotos offline</b>\n" + "\n\n".join(off))
    if cont:
        out.append("🐳 <b>Containers Docker parados (NAS remotos)</b>\n" + "\n\n".join(cont))
    if disk:
        out.append("💾 <b>Erros de HD / ZFS (NAS remotos)</b>\n" + "\n\n".join(disk))
    return out


# ---- resumo inicial de problemas ativos (uma vez por inicialização do container)
_tg_boot = {"scan": False, "metrics": False, "done": False, "docker": None, "t0": time.time()}
TG_BOOT_WAIT_SEC = float(os.environ.get("TG_BOOT_WAIT_SEC", "90"))


def _tg_startup_summary():
    """BSL-25: sem resumo de inicialização (ruidoso). Apenas libera os alertas úteis após o aquecimento."""
    _tg_boot["done"] = True
    return None
    """Após o boot: quando o primeiro scan e a primeira coleta de métricas terminarem,
    envia UMA vez um resumo dos erros/problemas que já estão ativos. Em memória (não persiste),
    então cada reinício do container gera no máximo um resumo."""
    if _tg_boot["done"]:
        return None
    if _tg_warming():
        return None
    if not _tg_boot["scan"]:
        return None
    if not _tg_boot["metrics"] and time.time() - _tg_boot["t0"] < TG_BOOT_WAIT_SEC:
        return None
    tgc = _load_telegram()
    if not tgc or not tgc.get("enabled", True):
        _tg_boot["done"] = True
        return None
    _tg_boot["done"] = True
    cfg = load_config()
    aliases = cfg.get("host_aliases") or {}
    ts = now_local().strftime("%d/%m/%Y %H:%M")

    def nm(ip):
        return aliases.get(ip) or DEFAULT_ALIASES.get(ip) or ip

    sections = []
    # erros de sistema / HD / ZFS / alertas TrueNAS por servidor
    with _metrics_lock:
        loc = dict(_metrics.get("local") or {})
        rem = {k: dict(v) for k, v in (_metrics.get("remote") or {}).items() if isinstance(v, dict)}
    servers = {}
    if loc:
        servers[LOCAL_IP] = loc
    servers.update(rem)
    err_blocks = []
    for ip, m in sorted(servers.items(), key=lambda kv: ip_key(kv[0])):
        errs = []
        for e in m.get("errors") or []:
            e = str(e).strip()
            if e and e not in errs:
                errs.append(e)
        online = m.get("online")
        lines = ["• %s" % _tg_e(e) for e in errs[:10]]
        if ip != LOCAL_IP and online is False:
            lines.insert(0, "• Sem resposta (offline)")
        if lines:
            err_blocks.append("%s\n%s" % (_tg_srv(nm(ip), ip), "\n".join(lines)))
    if err_blocks:
        sections.append("⚠️ <b>Erros ativos nos servidores</b>\n" + "\n\n".join(err_blocks))

    # containers Docker do NAS-1 com problema
    di = _tg_boot.get("docker")
    bad_c = []
    if isinstance(di, dict) and di.get("available"):
        for c in di.get("container_list") or []:
            if isinstance(c, dict) and c.get("name") and _tg_docker_bad(c):
                st = str(c.get("state") or "?")
                status = str(c.get("status") or "")
                extra = []
                if c.get("image"):
                    extra.append("imagem <code>%s</code>" % _tg_e(_tg_image_short(c.get("image"))))
                if c.get("ports"):
                    extra.append("porta <code>%s</code>" % _tg_e(", ".join(str(x) for x in c["ports"])))
                d = "<code>%s</code>" % _tg_e(c["name"])
                if extra:
                    d += " (%s)" % ", ".join(extra)
                d += " — estado: <b>%s</b>%s" % (_tg_e(st), (" [%s]" % _tg_e(status)) if status and status.lower() != st.lower() else "")
                bad_c.append(d)
    if bad_c:
        sections.append("🐳 <b>Containers Docker com problema</b>\n%s\n%s" % (
            _tg_srv(nm(LOCAL_IP), LOCAL_IP), "\n".join("• %s" % x for x in bad_c[:15])))

    # portas de serviço que continuam fora do ar (estado persistido de execuções anteriores)
    down_blocks = []
    with _tg_lock:
        _load_tg_state()
        pk = ((_tg_state.get("_services") or {}).get("ports") or {})
        pk = json.loads(json.dumps(pk))
    for ip, pv in sorted(pk.items(), key=lambda kv: ip_key(kv[0])):
        down = [int(x) for x in (pv or {}).get("down") or []]
        if down:
            names = (pv or {}).get("names") or {}
            down_blocks.append("%s\n%s" % (_tg_srv(nm(ip), ip), "\n".join(
                "• Porta <code>%d</code> — %s" % (x, _tg_e(names.get(str(x)) or WELL_KNOWN.get(x) or "serviço")) for x in sorted(down))))
    if down_blocks:
        sections.append("🔌 <b>Serviços fora do ar</b>\n" + "\n\n".join(down_blocks))

    # NAS remotos (push): offline, containers parados, erros de HD/ZFS
    try:
        sections.extend(_tg_remote_summary_sections())
    except Exception:
        pass

    if not sections:
        return None
    msg = "🚨 <b>Monitor NAS iniciado — problemas ativos</b>\n\n" + "\n\n".join(sections) + _tg_foot(ts)
    _tg_send_async(msg)
    return msg


def _scan_diag_freshness(st=None):
    now = time.time()
    if st is None:
        with _lock:
            scanning = bool(_state.get("scanning"))
            last_ep = _state.get("last_scan_epoch")
    else:
        scanning = bool(st.get("scanning"))
        last_ep = st.get("last_scan_epoch")
    if last_ep is None:
        return {"scan_age_sec": None, "diag_fresh": False, "diag_fresh_remaining_sec": 0, "diag_fresh_window_sec": DIAG_FRESH_SEC}
    age = max(0, int(now - float(last_ep)))
    rem = 0 if scanning else max(0, DIAG_FRESH_SEC - age)
    return {"scan_age_sec": age, "diag_fresh": rem > 0, "diag_fresh_remaining_sec": rem, "diag_fresh_window_sec": DIAG_FRESH_SEC}


def load_last_scan():
    try:
        with open(LAST_SCAN_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        with _lock:
            _state["hosts"] = d.get("hosts") or []
            _state["docker"] = d.get("docker") or _state["docker"]
            _state["local_sockets"] = d.get("local_sockets") or _state["local_sockets"]
            _state["last_scan_at"] = d.get("last_scan_at")
            _state["last_scan_epoch"] = d.get("last_scan_epoch")
            _state["last_duration_sec"] = d.get("last_duration_sec")
    except Exception:
        pass


# ---------------------------------------------------------------- API view
# ---------------------------------------------------------------- apps do TrueNAS (upgrade disponível) — somente leitura da API Key
APPS_TTL_SEC = float(os.environ.get("APPS_TTL_SEC", "900"))
_apps_lock = threading.Lock()
_apps_cache = {}   # ip -> {"next": epoch, "apps": [...], "updated": epoch}
_apps_refreshing = set()
APP_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")


def _app_ports(app):
    ports = set()
    portals = app.get("portals")
    if isinstance(portals, dict):
        for u in portals.values():
            if isinstance(u, str):
                m = re.search(r"://[^/]*?:(\d+)(?:[/]|$)", u)
                if m:
                    ports.add(int(m.group(1)))
                elif u.startswith("https://"):
                    ports.add(443)
                elif u.startswith("http://"):
                    ports.add(80)
    aw = app.get("active_workloads")
    if isinstance(aw, dict):
        for up in aw.get("used_ports") or []:
            if not isinstance(up, dict):
                continue
            for hp in up.get("host_ports") or []:
                try:
                    if isinstance(hp, dict) and hp.get("host_port"):
                        ports.add(int(hp["host_port"]))
                    elif isinstance(hp, int):
                        ports.add(hp)
                except Exception:
                    pass
    return sorted(ports)


def _app_containers(app):
    names = set()
    aw = app.get("active_workloads")
    if isinstance(aw, dict):
        for cd in aw.get("container_details") or []:
            if not isinstance(cd, dict):
                continue
            for k in ("service_name", "name", "container_name"):
                v = cd.get(k)
                if isinstance(v, str) and v.strip():
                    names.add(v.strip().lstrip("/").lower())
    return sorted(names)


def _normalize_apps(raw):
    out = []
    if not isinstance(raw, list):
        return out
    for a in raw:
        if not isinstance(a, dict) or not a.get("name"):
            continue
        cat_up = bool(a.get("upgrade_available") or a.get("update_available"))
        img_up = bool(a.get("image_updates_available"))
        up = bool(cat_up or img_up)
        custom_app = bool(a.get("custom_app"))
        meta = a.get("metadata") if isinstance(a.get("metadata"), dict) else {}
        cur = a.get("human_version") or a.get("version") or meta.get("app_version")
        latest = a.get("available_version") or a.get("latest_version") or a.get("human_latest_version")
        state = str(a.get("state") or "").strip() or None
        out.append({
            "name": str(a.get("name")),
            "upgrade_available": up,
            "catalog_upgrade_available": cat_up,
            "image_updates_available": img_up,
            "custom_app": custom_app,
            "state": state,
            "version": str(cur) if cur else None,
            "latest_version": str(latest) if latest else None,
            "ports": _app_ports(a),
            "containers": _app_containers(a),
        })
    return out


def _refresh_apps(ip, tn):
    try:
        raw, status = _tn_request(ip, tn, "GET", "/api/v2.0/app")
        if isinstance(raw, list):
            apps = _normalize_apps(raw)
            with _apps_lock:
                _apps_cache[ip] = {"next": time.time() + APPS_TTL_SEC, "apps": apps, "updated": time.time()}
        else:
            with _apps_lock:
                prev = _apps_cache.get(ip) or {"apps": []}
                prev["next"] = time.time() + 300
                _apps_cache[ip] = prev
    except Exception:
        pass
    finally:
        with _apps_lock:
            _apps_refreshing.discard(ip)


def get_apps(ip, tn):
    """Retorna apps em cache; dispara atualização em segundo plano quando vencido (TTL 15 min)."""
    if not isinstance(tn, dict) or not tn.get("key"):
        return []
    with _apps_lock:
        ent = _apps_cache.get(ip)
        stale = (ent is None) or time.time() >= float(ent.get("next") or 0)
        if stale and ip not in _apps_refreshing:
            _apps_refreshing.add(ip)
            threading.Thread(target=_refresh_apps, args=(ip, dict(tn)), daemon=True).start()
        return list((ent or {}).get("apps") or [])


def invalidate_apps(ip):
    with _apps_lock:
        if ip in _apps_cache:
            _apps_cache[ip]["next"] = 0


def invalidate_all_apps(cfg=None):
    """Invalida cache de apps TrueNAS (usado no scan manual) e dispara atualização em segundo plano."""
    with _apps_lock:
        for ent in _apps_cache.values():
            ent["next"] = 0
    if isinstance(cfg, dict):
        for ip, tn in (cfg.get("truenas_keys") or {}).items():
            if isinstance(tn, dict) and tn.get("key"):
                get_apps(ip, tn)


def _get_cached_app(ip, app_name):
    target = str(app_name or "").lower()
    with _apps_lock:
        apps = list((_apps_cache.get(ip) or {}).get("apps") or [])
    for a in apps:
        if str(a.get("name") or "").lower() == target:
            return dict(a)
    return None


def _match_app_for_container(container, apps):
    c = str(container or "").strip().lstrip("/").lower()
    if not c:
        return None
    best = None
    best_score = -1
    for a in apps:
        n = str(a.get("name") or "").lower()
        if not n:
            continue
        score = -1
        if c in (a.get("containers") or []):
            score = 3000 + len(n)
        elif c == n:
            score = 2000 + len(n)
        elif c == "ix-" + n or c.startswith("ix-" + n + "-"):
            score = 1000 + len(n)
        if score > best_score:
            best_score = score
            best = a
    return best


def annotate_app_upgrades(st, cfg):
    keys = cfg.get("truenas_keys") or {}
    for h in st.get("hosts") or []:
        ip = h.get("ip")
        tn = keys.get(ip)
        if not isinstance(tn, dict) or not tn.get("key"):
            continue
        apps = get_apps(ip, tn)
        if not apps:
            continue
        by_port = {}
        for a in apps:
            for p in a.get("ports") or []:
                by_port.setdefault(int(p), a)
        for p in h.get("ports") or []:
            app = None
            d = p.get("docker")
            if isinstance(d, dict) and d.get("container"):
                app = _match_app_for_container(d.get("container"), apps)
            if app is None:
                try:
                    app = by_port.get(int(p.get("port")))
                except Exception:
                    app = None
            if app is None:
                continue
            p["app_name"] = app["name"]
            p["upgrade_available"] = bool(app.get("upgrade_available"))
            if app.get("custom_app"):
                p["app_custom"] = True
            if app.get("image_updates_available"):
                p["image_updates_available"] = True
            if app.get("version"):
                p["app_version"] = app["version"]
            if app.get("latest_version"):
                p["app_latest_version"] = app["latest_version"]
        ups = []
        for a in apps:
            if not a.get("upgrade_available"):
                continue
            ups.append({
                "name": a["name"],
                "custom_app": bool(a.get("custom_app")),
                "catalog_upgrade_available": bool(a.get("catalog_upgrade_available")),
                "image_updates_available": bool(a.get("image_updates_available")),
                "version": a.get("version"),
                "latest_version": a.get("latest_version"),
                "state": a.get("state"),
                "ports": list(a.get("ports") or []),
            })
        if ups:
            h["app_upgrades"] = ups


def _tn_post_json(ip, cfg_tn, path, payload):
    """POST JSON via cliente híbrido TrueNAS. Retorna (status, raw_bytes, err_name)."""
    try:
        from truenas_client import client_from_cfg
        cli = client_from_cfg(ip, cfg_tn or {}, timeout=max(TRUENAS_TIMEOUT, 12.0))
        try:
            return cli.post_json(path, payload)
        finally:
            cli.close()
    except Exception as e:
        return 0, b"", type(e).__name__


def _tn_extract_job(raw):
    try:
        v = json.loads(raw.decode("utf-8", "replace"))
        if isinstance(v, int):
            return v
        if isinstance(v, dict) and isinstance(v.get("job_id"), int):
            return v["job_id"]
    except Exception:
        pass
    return None


def _tn_app_upgrade(ip, cfg_tn, app_name, app_info=None):
    """Atualiza app no TrueNAS: app/upgrade (catálogo) ou app/pull_images (Custom App/imagem Docker).
    Retorna (ok, detalhe, job_id). Nunca inclui a API Key."""
    info = app_info if isinstance(app_info, dict) else _get_cached_app(ip, app_name)
    is_custom = bool(info and info.get("custom_app"))
    img_only = bool(info and info.get("image_updates_available") and not info.get("catalog_upgrade_available"))
    key = cfg_tn.get("key") or ""

    # Custom Apps ou atualizações apenas de imagem Docker: pull_images (redeploy=True) com fallback para app/upgrade
    if is_custom or img_only:
        attempts = [
            ("/api/v2.0/app/pull_images", {"app_name": app_name, "options": {"redeploy": True}}),
            ("/api/v2.0/app/upgrade", {"app_name": app_name}),
        ]
    else:
        attempts = [
            ("/api/v2.0/app/upgrade", {"app_name": app_name}),
        ]
        if info and info.get("image_updates_available"):
            attempts.append(("/api/v2.0/app/pull_images", {"app_name": app_name, "options": {"redeploy": True}}))

    last_status, last_raw, last_err = 0, b"", None
    for idx, (ep, payload) in enumerate(attempts):
        status, raw, err = _tn_post_json(ip, cfg_tn, ep, payload)
        last_status, last_raw, last_err = status, raw, err
        if err:
            return False, "Falha ao contatar a API do TrueNAS (%s)." % err, None
        if status in (200, 201, 202):
            return True, "HTTP %d (%s)" % (status, ep.rsplit("/", 1)[-1]), _tn_extract_job(raw)
        if status in (401, 403):
            return False, "A API Key do TrueNAS deste servidor não tem permissão para atualizar apps (HTTP %d)." % status, None
        if idx + 1 < len(attempts) and status in (400, 404, 405, 422):
            continue
        break

    snip = _tn_snippet(last_raw, key)
    tail = (" (%s)" % snip) if snip else ""
    if last_status == 404:
        return False, "Endpoint de upgrade de apps não encontrado na API do TrueNAS (HTTP 404).%s" % tail, None
    return False, "A API do TrueNAS recusou o upgrade (HTTP %d).%s" % (last_status, tail), None


# ---------------------------------------------------------------- tipo de dispositivo (Outros dispositivos da rede)
OUI_VENDORS = {
    '00000C': ('Cisco', 'ap'), '000048': ('Epson', 'printer'), '000085': ('Canon', 'printer'), '000095': ('Sony', 'tv'), '000097': ('Dell', 'pc'), '0000DD': ('TCL', 'tv'),
    '0000F0': ('Samsung', 'phone'), '000142': ('Cisco', 'ap'), '000143': ('Cisco', 'ap'), '000144': ('Dell', 'pc'), '00014A': ('Sony', 'tv'), '000163': ('Cisco', 'ap'),
    '000164': ('Cisco', 'ap'), '000196': ('Cisco', 'ap'), '000197': ('Cisco', 'ap'), '0001C7': ('Cisco', 'ap'), '0001C9': ('Cisco', 'ap'), '0001E6': ('HP', 'pc'),
    '0001E7': ('HP', 'pc'), '000216': ('Cisco', 'ap'), '000217': ('Cisco', 'ap'), '000220': ('Canon', 'printer'), '00023D': ('Cisco', 'ap'), '00024A': ('Cisco', 'ap'),
    '00024B': ('Cisco', 'ap'), '00026C': ('Philips', 'tv'), '000278': ('Samsung', 'phone'), '00027D': ('Cisco', 'ap'), '00027E': ('Cisco', 'ap'), '0002A5': ('HP', 'pc'),
    '0002B9': ('Cisco', 'ap'), '0002BA': ('Cisco', 'ap'), '0002FC': ('Cisco', 'ap'), '0002FD': ('Cisco', 'ap'), '000331': ('Cisco', 'ap'), '000332': ('Cisco', 'ap'),
    '00036B': ('Cisco', 'ap'), '00036C': ('Cisco', 'ap'), '000393': ('Apple', 'phone'), '00039F': ('Cisco', 'ap'), '0003A0': ('Cisco', 'ap'), '0003E3': ('Cisco', 'ap'),
    '0003E4': ('Cisco', 'ap'), '0003FD': ('Cisco', 'ap'), '0003FE': ('Cisco', 'ap'), '0003FF': ('Microsoft', 'pc'), '00040F': ('ASUSTek', 'pc'), '00041F': ('Sony', 'tv'),
    '000427': ('Cisco', 'ap'), '000428': ('Cisco', 'ap'), '00044D': ('Cisco', 'ap'), '00044E': ('Cisco', 'ap'), '00046D': ('Cisco', 'ap'), '00046E': ('Cisco', 'ap'),
    '00047D': ('Motorola', 'phone'), '00049A': ('Cisco', 'ap'), '00049B': ('Cisco', 'ap'), '0004C0': ('Cisco', 'ap'), '0004C1': ('Cisco', 'ap'), '0004DD': ('Cisco', 'ap'),
    '0004DE': ('Cisco', 'ap'), '0004EA': ('HP', 'pc'), '000500': ('Cisco', 'ap'), '000501': ('Cisco', 'ap'), '000502': ('Apple', 'phone'), '000531': ('Cisco', 'ap'),
    '000532': ('Cisco', 'ap'), '00054E': ('Philips', 'tv'), '00055D': ('D-Link', 'router'), '00055E': ('Cisco', 'ap'), '00055F': ('Cisco', 'ap'), '000573': ('Cisco', 'ap'),
    '000574': ('Cisco', 'ap'), '00059A': ('Cisco', 'ap'), '00059B': ('Cisco', 'ap'), '0005DC': ('Cisco', 'ap'), '0005DD': ('Cisco', 'ap'), '0005FC': ('ASUSTek', 'pc'),
    '00061B': ('Lenovo', 'pc'), '000628': ('Cisco', 'ap'), '00062A': ('Cisco', 'ap'), '000652': ('Cisco', 'ap'), '000653': ('Cisco', 'ap'), '00065B': ('Dell', 'pc'),
    '00067C': ('Cisco', 'ap'), '0006C1': ('Cisco', 'ap'), '0006D6': ('Cisco', 'ap'), '0006D7': ('Cisco', 'ap'), '0006F6': ('Cisco', 'ap'), '00070D': ('Cisco', 'ap'),
    '00070E': ('Cisco', 'ap'), '00074F': ('Cisco', 'ap'), '000750': ('Cisco', 'ap'), '00077D': ('Cisco', 'ap'), '000784': ('Cisco', 'ap'), '000785': ('Cisco', 'ap'),
    '0007AB': ('Samsung', 'phone'), '0007B3': ('Cisco', 'ap'), '0007B4': ('Cisco', 'ap'), '0007EB': ('Cisco', 'ap'), '0007EC': ('Cisco', 'ap'), '000802': ('HP', 'pc'),
    '000820': ('Cisco', 'ap'), '000821': ('Cisco', 'ap'), '00082F': ('Cisco', 'ap'), '000830': ('Cisco', 'ap'), '000831': ('Cisco', 'ap'), '000832': ('Cisco', 'ap'),
    '000874': ('Dell', 'pc'), '00087C': ('Cisco', 'ap'), '00087D': ('Cisco', 'ap'), '000883': ('HP', 'pc'), '0008A3': ('Cisco', 'ap'), '0008A4': ('Cisco', 'ap'),
    '0008C2': ('Cisco', 'ap'), '0008C6': ('Philips', 'tv'), '0008C7': ('HP', 'pc'), '0008E2': ('Cisco', 'ap'), '0008E3': ('Cisco', 'ap'), '000911': ('Cisco', 'ap'),
    '000912': ('Cisco', 'ap'), '000918': ('Samsung', 'phone'), '000943': ('Cisco', 'ap'), '000944': ('Cisco', 'ap'), '000947': ('ZTE', 'router'), '00095B': ('Netgear', 'router'),
    '00095C': ('Philips', 'tv'), '00097B': ('Cisco', 'ap'), '00097C': ('Cisco', 'ap'), '0009B6': ('Cisco', 'ap'), '0009B7': ('Cisco', 'ap'), '0009BF': ('Nintendo', 'console'),
    '0009E8': ('Cisco', 'ap'), '0009E9': ('Cisco', 'ap'), '0009FB': ('Philips', 'tv'), '000A27': ('Apple', 'phone'), '000A28': ('Motorola', 'phone'), '000A41': ('Cisco', 'ap'),
    '000A42': ('Cisco', 'ap'), '000A57': ('HP', 'pc'), '000A8A': ('Cisco', 'ap'), '000A8B': ('Cisco', 'ap'), '000A95': ('Apple', 'phone'), '000AB7': ('Cisco', 'ap'),
    '000AB8': ('Cisco', 'ap'), '000AD9': ('Sony', 'tv'), '000AEB': ('TP-Link', 'router'), '000AF3': ('Cisco', 'ap'), '000AF4': ('Cisco', 'ap'), '000B45': ('Cisco', 'ap'),
    '000B46': ('Cisco', 'ap'), '000B5F': ('Cisco', 'ap'), '000B60': ('Cisco', 'ap'), '000B85': ('Cisco', 'ap'), '000B86': ('HP', 'pc'), '000BBE': ('Cisco', 'ap'),
    '000BBF': ('Cisco', 'ap'), '000BCD': ('HP', 'pc'), '000BDB': ('Dell', 'pc'), '000BFC': ('Cisco', 'ap'), '000BFD': ('Cisco', 'ap'), '000C30': ('Cisco', 'ap'),
    '000C31': ('Cisco', 'ap'), '000C41': ('Cisco', 'ap'), '000C6E': ('ASUSTek', 'pc'), '000C76': ('MSI', 'pc'), '000C85': ('Cisco', 'ap'), '000C86': ('Cisco', 'ap'),
    '000CCE': ('Cisco', 'ap'), '000CCF': ('Cisco', 'ap'), '000D28': ('Cisco', 'ap'), '000D29': ('Cisco', 'ap'), '000D3A': ('Microsoft', 'pc'), '000D4B': ('Roku', 'tv'),
    '000D56': ('Dell', 'pc'), '000D65': ('Cisco', 'ap'), '000D66': ('Cisco', 'ap'), '000D88': ('D-Link', 'router'), '000D93': ('Apple', 'phone'), '000D9D': ('HP', 'pc'),
    '000DAE': ('Samsung', 'phone'), '000DBC': ('Cisco', 'ap'), '000DBD': ('Cisco', 'ap'), '000DE5': ('Samsung', 'phone'), '000DEC': ('Cisco', 'ap'), '000DED': ('Cisco', 'ap'),
    '000E07': ('Sony', 'tv'), '000E08': ('Cisco', 'ap'), '000E1F': ('TCL', 'tv'), '000E38': ('Cisco', 'ap'), '000E39': ('Cisco', 'ap'), '000E7F': ('HP', 'pc'),
    '000E83': ('Cisco', 'ap'), '000E84': ('Cisco', 'ap'), '000EA6': ('ASUSTek', 'pc'), '000EB3': ('HP', 'pc'), '000EC7': ('Motorola', 'phone'), '000ED6': ('Cisco', 'ap'),
    '000ED7': ('Cisco', 'ap'), '000F1F': ('Dell', 'pc'), '000F20': ('HP', 'pc'), '000F23': ('Cisco', 'ap'), '000F24': ('Cisco', 'ap'), '000F34': ('Cisco', 'ap'),
    '000F35': ('Cisco', 'ap'), '000F3D': ('D-Link', 'router'), '000F61': ('HP', 'pc'), '000F66': ('Cisco', 'ap'), '000F8F': ('Cisco', 'ap'), '000F90': ('Cisco', 'ap'),
    '000FA0': ('Canon', 'printer'), '000FB5': ('Netgear', 'router'), '000FDE': ('Sony', 'tv'), '000FF7': ('Cisco', 'ap'), '000FF8': ('Cisco', 'ap'), '001007': ('Cisco', 'ap'),
    '00100B': ('Cisco', 'ap'), '00100D': ('Cisco', 'ap'), '001011': ('Cisco', 'ap'), '001014': ('Cisco', 'ap'), '00101F': ('Cisco', 'ap'), '001029': ('Cisco', 'ap'),
    '00102F': ('Cisco', 'ap'), '001054': ('Cisco', 'ap'), '001079': ('Cisco', 'ap'), '00107B': ('Cisco', 'ap'), '001083': ('HP', 'pc'), '0010A6': ('Cisco', 'ap'),
    '0010DC': ('MSI', 'pc'), '0010E3': ('HP', 'pc'), '0010F6': ('Cisco', 'ap'), '0010FA': ('Apple', 'phone'), '0010FF': ('Cisco', 'ap'), '001109': ('MSI', 'pc'),
    '00110A': ('HP', 'pc'), '001120': ('Cisco', 'ap'), '001121': ('Cisco', 'ap'), '001124': ('Apple', 'phone'), '00112F': ('ASUSTek', 'pc'), '001143': ('Dell', 'pc'),
    '00115C': ('Cisco', 'ap'), '00115D': ('Cisco', 'ap'), '001185': ('HP', 'pc'), '001192': ('Cisco', 'ap'), '001193': ('Cisco', 'ap'), '001195': ('D-Link', 'router'),
    '0011BB': ('Cisco', 'ap'), '0011BC': ('Cisco', 'ap'), '0011D8': ('ASUSTek', 'pc'), '001200': ('Cisco', 'ap'), '001201': ('Cisco', 'ap'), '001217': ('Cisco', 'ap'),
    '00123F': ('Dell', 'pc'), '001243': ('Cisco', 'ap'), '001244': ('Cisco', 'ap'), '001247': ('Samsung', 'phone'), '001248': ('Dell', 'pc'), '00125A': ('Microsoft', 'pc'),
    '001279': ('HP', 'pc'), '00127F': ('Cisco', 'ap'), '001280': ('Cisco', 'ap'), '0012D9': ('Cisco', 'ap'), '0012DA': ('Cisco', 'ap'), '0012EE': ('Sony', 'tv'),
    '0012F0': ('Intel', 'pc'), '0012FB': ('Samsung', 'phone'), '0012FE': ('Lenovo', 'pc'), '001302': ('Intel', 'pc'), '001310': ('Cisco', 'ap'), '001315': ('Sony', 'tv'),
    '001319': ('Cisco', 'ap'), '00131A': ('Cisco', 'ap'), '001320': ('Intel', 'pc'), '001321': ('HP', 'pc'), '001346': ('D-Link', 'router'), '001352': ('ZTE', 'router'),
    '00135F': ('Cisco', 'ap'), '001360': ('Cisco', 'ap'), '001372': ('Dell', 'pc'), '001377': ('Samsung', 'phone'), '00137F': ('Cisco', 'ap'), '001380': ('Cisco', 'ap'),
    '0013A9': ('Sony', 'tv'), '0013C3': ('Cisco', 'ap'), '0013C4': ('Cisco', 'ap'), '0013CE': ('Intel', 'pc'), '0013D3': ('MSI', 'pc'), '0013D4': ('ASUSTek', 'pc'),
    '0013E8': ('Intel', 'pc'), '00141B': ('Cisco', 'ap'), '00141C': ('Cisco', 'ap'), '001422': ('Dell', 'pc'), '001438': ('HP', 'pc'), '001451': ('Apple', 'phone'),
    '001469': ('Cisco', 'ap'), '00146A': ('Cisco', 'ap'), '00146C': ('Netgear', 'router'), '001478': ('TP-Link', 'router'), '0014A8': ('Cisco', 'ap'), '0014A9': ('Cisco', 'ap'),
    '0014BF': ('Cisco', 'ap'), '0014C2': ('HP', 'pc'), '0014F1': ('Cisco', 'ap'), '0014F2': ('Cisco', 'ap'), '001500': ('Intel', 'pc'), '001517': ('Intel', 'pc'),
    '00152B': ('Cisco', 'ap'), '00152C': ('Cisco', 'ap'), '001530': ('Dell', 'pc'), '00155D': ('Microsoft', 'pc'), '001560': ('HP', 'pc'), '001562': ('Cisco', 'ap'),
    '001563': ('Cisco', 'ap'), '00156D': ('Ubiquiti', 'ap'), '001599': ('Samsung', 'phone'), '0015B9': ('Samsung', 'phone'), '0015C1': ('Sony', 'tv'), '0015C5': ('Dell', 'pc'),
    '0015C6': ('Cisco', 'ap'), '0015C7': ('Cisco', 'ap'), '0015E9': ('D-Link', 'router'), '0015EB': ('ZTE', 'router'), '0015F2': ('ASUSTek', 'pc'), '0015F9': ('Cisco', 'ap'),
    '0015FA': ('Cisco', 'ap'), '001620': ('Sony', 'tv'), '001632': ('Samsung', 'phone'), '001635': ('HP', 'pc'), '001646': ('Cisco', 'ap'), '001647': ('Cisco', 'ap'),
    '001656': ('Nintendo', 'console'), '00166B': ('Samsung', 'phone'), '00166C': ('Samsung', 'phone'), '00166F': ('Intel', 'pc'), '001676': ('Intel', 'pc'), '00169C': ('Cisco', 'ap'),
    '00169D': ('Cisco', 'ap'), '0016B6': ('Cisco', 'ap'), '0016B8': ('Sony', 'tv'), '0016C7': ('Cisco', 'ap'), '0016C8': ('Cisco', 'ap'), '0016CB': ('Apple', 'phone'),
    '0016DB': ('Samsung', 'phone'), '0016EA': ('Intel', 'pc'), '0016EB': ('Intel', 'pc'), '0016F0': ('Dell', 'pc'), '001708': ('HP', 'pc'), '00170E': ('Cisco', 'ap'),
    '00170F': ('Cisco', 'ap'), '001731': ('ASUSTek', 'pc'), '00173B': ('Cisco', 'ap'), '001759': ('Cisco', 'ap'), '00175A': ('Cisco', 'ap'), '001787': ('Brother', 'printer'),
    '001788': ('Philips', 'tv'), '001794': ('Cisco', 'ap'), '001795': ('Cisco', 'ap'), '00179A': ('D-Link', 'router'), '0017A4': ('HP', 'pc'), '0017AB': ('Nintendo', 'console'),
    '0017C9': ('Samsung', 'phone'), '0017D5': ('Samsung', 'phone'), '0017DF': ('Cisco', 'ap'), '0017E0': ('Cisco', 'ap'), '0017F2': ('Apple', 'phone'), '0017FA': ('Microsoft', 'pc'),
    '00180A': ('Cisco', 'ap'), '001813': ('Sony', 'tv'), '001818': ('Cisco', 'ap'), '001819': ('Cisco', 'ap'), '001839': ('Cisco', 'ap'), '00184D': ('Netgear', 'router'),
    '001868': ('Cisco', 'ap'), '001871': ('HP', 'pc'), '001873': ('Cisco', 'ap'), '001874': ('Cisco', 'ap'), '001882': ('Huawei', 'router'), '001885': ('Motorola', 'phone'),
    '00188B': ('Dell', 'pc'), '0018AF': ('Samsung', 'phone'), '0018B9': ('Cisco', 'ap'), '0018BA': ('Cisco', 'ap'), '0018DE': ('Intel', 'pc'), '0018F3': ('ASUSTek', 'pc'),
    '0018F8': ('Cisco', 'ap'), '0018FE': ('HP', 'pc'), '001906': ('Cisco', 'ap'), '001907': ('Cisco', 'ap'), '00191D': ('Nintendo', 'console'), '00192F': ('Cisco', 'ap'),
    '001930': ('Cisco', 'ap'), '001947': ('Cisco', 'ap'), '001955': ('Cisco', 'ap'), '001956': ('Cisco', 'ap'), '00195B': ('D-Link', 'router'), '001963': ('Sony', 'tv'),
    '0019A9': ('Cisco', 'ap'), '0019AA': ('Cisco', 'ap'), '0019B9': ('Dell', 'pc'), '0019BB': ('HP', 'pc'), '0019C5': ('Sony', 'tv'), '0019C6': ('ZTE', 'router'),
    '0019D1': ('Intel', 'pc'), '0019D2': ('Intel', 'pc'), '0019DB': ('MSI', 'pc'), '0019E0': ('TP-Link', 'router'), '0019E3': ('Apple', 'phone'), '0019E7': ('Cisco', 'ap'),
    '0019E8': ('Cisco', 'ap'), '0019FD': ('Nintendo', 'console'), '001A11': ('Google', 'phone'), '001A1E': ('HP', 'pc'), '001A2F': ('Cisco', 'ap'), '001A30': ('Cisco', 'ap'),
    '001A3F': ('Intelbras', 'router'), '001A4B': ('HP', 'pc'), '001A6C': ('Cisco', 'ap'), '001A6D': ('Cisco', 'ap'), '001A70': ('Cisco', 'ap'), '001A75': ('Sony', 'tv'),
    '001A80': ('Sony', 'tv'), '001A83': ('ASUSTek', 'pc'), '001A8A': ('Samsung', 'phone'), '001A92': ('ASUSTek', 'pc'), '001AA0': ('Dell', 'pc'), '001AA1': ('Cisco', 'ap'),
    '001AA2': ('Cisco', 'ap'), '001AE2': ('Cisco', 'ap'), '001AE3': ('Cisco', 'ap'), '001AE7': ('ZTE', 'router'), '001AE9': ('Nintendo', 'console'), '001AEE': ('ZTE', 'router'),
    '001B0C': ('Cisco', 'ap'), '001B0D': ('Cisco', 'ap'), '001B11': ('D-Link', 'router'), '001B21': ('Intel', 'pc'), '001B2A': ('Cisco', 'ap'), '001B2B': ('Cisco', 'ap'),
    '001B2F': ('Netgear', 'router'), '001B53': ('Cisco', 'ap'), '001B54': ('Cisco', 'ap'), '001B59': ('Sony', 'tv'), '001B63': ('Apple', 'phone'), '001B67': ('Cisco', 'ap'),
    '001B77': ('Intel', 'pc'), '001B78': ('HP', 'pc'), '001B7A': ('Nintendo', 'console'), '001B8F': ('Cisco', 'ap'), '001B90': ('Cisco', 'ap'), '001B98': ('Samsung', 'phone'),
    '001BA9': ('Brother', 'printer'), '001BD4': ('Cisco', 'ap'), '001BD5': ('Cisco', 'ap'), '001BD7': ('Cisco', 'ap'), '001BEA': ('Nintendo', 'console'), '001BFC': ('ASUSTek', 'pc'),
    '001C0E': ('Cisco', 'ap'), '001C0F': ('Cisco', 'ap'), '001C10': ('Cisco', 'ap'), '001C23': ('Dell', 'pc'), '001C43': ('Samsung', 'phone'), '001C50': ('TCL', 'tv'),
    '001C57': ('Cisco', 'ap'), '001C58': ('Cisco', 'ap'), '001C62': ('LG', 'tv'), '001CA4': ('Sony', 'tv'), '001CB0': ('Cisco', 'ap'), '001CB1': ('Cisco', 'ap'),
    '001CB3': ('Apple', 'phone'), '001CBE': ('Nintendo', 'console'), '001CBF': ('Intel', 'pc'), '001CC0': ('Intel', 'pc'), '001CC4': ('HP', 'pc'), '001CF0': ('D-Link', 'router'),
    '001CF6': ('Cisco', 'ap'), '001CF9': ('Cisco', 'ap'), '001D09': ('Dell', 'pc'), '001D0D': ('Sony', 'tv'), '001D0F': ('TP-Link', 'router'), '001D25': ('Samsung', 'phone'),
    '001D28': ('Sony', 'tv'), '001D45': ('Cisco', 'ap'), '001D46': ('Cisco', 'ap'), '001D4F': ('Apple', 'phone'), '001D60': ('ASUSTek', 'pc'), '001D70': ('Cisco', 'ap'),
    '001D71': ('Cisco', 'ap'), '001D7E': ('Cisco', 'ap'), '001D92': ('MSI', 'pc'), '001DA1': ('Cisco', 'ap'), '001DA2': ('Cisco', 'ap'), '001DBA': ('Sony', 'tv'),
    '001DBC': ('Nintendo', 'console'), '001DD8': ('Microsoft', 'pc'), '001DE0': ('Intel', 'pc'), '001DE1': ('Intel', 'pc'), '001DE5': ('Cisco', 'ap'), '001DE6': ('Cisco', 'ap'),
    '001DF6': ('Samsung', 'phone'), '001DFB': ('TCL', 'tv'), '001E0B': ('HP', 'pc'), '001E10': ('Huawei', 'router'), '001E13': ('Cisco', 'ap'), '001E14': ('Cisco', 'ap'),
    '001E2A': ('Netgear', 'router'), '001E35': ('Nintendo', 'console'), '001E45': ('Sony', 'tv'), '001E49': ('Cisco', 'ap'), '001E4A': ('Cisco', 'ap'), '001E4F': ('Dell', 'pc'),
    '001E52': ('Apple', 'phone'), '001E58': ('D-Link', 'router'), '001E64': ('Intel', 'pc'), '001E65': ('Intel', 'pc'), '001E67': ('Intel', 'pc'), '001E6B': ('Cisco', 'ap'),
    '001E73': ('ZTE', 'router'), '001E75': ('LG', 'tv'), '001E79': ('Cisco', 'ap'), '001E7A': ('Cisco', 'ap'), '001E7D': ('Samsung', 'phone'), '001E8C': ('ASUSTek', 'pc'),
    '001E8F': ('Canon', 'printer'), '001EA9': ('Nintendo', 'console'), '001EBD': ('Cisco', 'ap'), '001EBE': ('Cisco', 'ap'), '001EC2': ('Apple', 'phone'), '001EC9': ('Dell', 'pc'),
    '001ECF': ('Philips', 'tv'), '001EDC': ('Sony', 'tv'), '001EE1': ('Samsung', 'phone'), '001EE2': ('Samsung', 'phone'), '001EE5': ('Cisco', 'ap'), '001EF6': ('Cisco', 'ap'),
    '001EF7': ('Cisco', 'ap'), '001F07': ('ZTE', 'router'), '001F26': ('Cisco', 'ap'), '001F27': ('Cisco', 'ap'), '001F29': ('HP', 'pc'), '001F32': ('Nintendo', 'console'),
    '001F33': ('Netgear', 'router'), '001F3B': ('Intel', 'pc'), '001F3C': ('Intel', 'pc'), '001F5B': ('Apple', 'phone'), '001F6B': ('LG', 'tv'), '001F6C': ('Cisco', 'ap'),
    '001F6D': ('Cisco', 'ap'), '001F92': ('Motorola', 'phone'), '001F9D': ('Cisco', 'ap'), '001F9E': ('Cisco', 'ap'), '001FA7': ('Sony', 'tv'), '001FC5': ('Nintendo', 'console'),
    '001FC6': ('ASUSTek', 'pc'), '001FC9': ('Cisco', 'ap'), '001FCA': ('Cisco', 'ap'), '001FCC': ('Samsung', 'phone'), '001FCD': ('Samsung', 'phone'), '001FE3': ('LG', 'tv'),
    '001FE4': ('Sony', 'tv'), '001FF3': ('Apple', 'phone'), '002075': ('Motorola', 'phone'), '002119': ('Samsung', 'phone'), '00211B': ('Cisco', 'ap'), '00211C': ('Cisco', 'ap'),
    '002127': ('TP-Link', 'router'), '002129': ('Cisco', 'ap'), '002147': ('Nintendo', 'console'), '00214C': ('Samsung', 'phone'), '002155': ('Cisco', 'ap'), '002156': ('Cisco', 'ap'),
    '00215A': ('HP', 'pc'), '00215C': ('Intel', 'pc'), '00215D': ('Intel', 'pc'), '00216A': ('Intel', 'pc'), '00216B': ('Intel', 'pc'), '002170': ('Dell', 'pc'),
    '002185': ('MSI', 'pc'), '002191': ('D-Link', 'router'), '00219B': ('Dell', 'pc'), '00219E': ('Sony', 'tv'), '0021A0': ('Cisco', 'ap'), '0021A1': ('Cisco', 'ap'),
    '0021BD': ('Nintendo', 'console'), '0021BE': ('Cisco', 'ap'), '0021D1': ('Samsung', 'phone'), '0021D2': ('Samsung', 'phone'), '0021D7': ('Cisco', 'ap'), '0021D8': ('Cisco', 'ap'),
    '0021E9': ('Apple', 'phone'), '0021FB': ('LG', 'tv'), '00220C': ('Cisco', 'ap'), '00220D': ('Cisco', 'ap'), '002215': ('ASUSTek', 'pc'), '002219': ('Dell', 'pc'),
    '00223A': ('Cisco', 'ap'), '00223F': ('Netgear', 'router'), '002241': ('Apple', 'phone'), '002248': ('Microsoft', 'pc'), '00224C': ('Nintendo', 'console'), '002255': ('Cisco', 'ap'),
    '002256': ('Cisco', 'ap'), '002264': ('HP', 'pc'), '00226B': ('Cisco', 'ap'), '002290': ('Cisco', 'ap'), '002291': ('Cisco', 'ap'), '002293': ('ZTE', 'router'),
    '002298': ('Sony', 'tv'), '0022A1': ('Huawei', 'router'), '0022A6': ('Sony', 'tv'), '0022A9': ('LG', 'tv'), '0022AA': ('Nintendo', 'console'), '0022B0': ('D-Link', 'router'),
    '0022BD': ('Cisco', 'ap'), '0022BE': ('Cisco', 'ap'), '0022CE': ('Cisco', 'ap'), '0022D7': ('Nintendo', 'console'), '0022DE': ('Oppo', 'phone'), '0022FA': ('Intel', 'pc'),
    '0022FB': ('Intel', 'pc'), '002304': ('Cisco', 'ap'), '002305': ('Cisco', 'ap'), '002312': ('Apple', 'phone'), '002314': ('Intel', 'pc'), '002315': ('Intel', 'pc'),
    '002331': ('Nintendo', 'console'), '002332': ('Apple', 'phone'), '002333': ('Cisco', 'ap'), '002334': ('Cisco', 'ap'), '002339': ('Samsung', 'phone'), '00233A': ('Samsung', 'phone'),
    '002345': ('Sony', 'tv'), '002354': ('ASUSTek', 'pc'), '00235D': ('Cisco', 'ap'), '00235E': ('Cisco', 'ap'), '002369': ('Cisco', 'ap'), '00236C': ('Apple', 'phone'),
    '00237D': ('HP', 'pc'), '002399': ('Samsung', 'phone'), '0023AB': ('Cisco', 'ap'), '0023AC': ('Cisco', 'ap'), '0023AE': ('Dell', 'pc'), '0023BE': ('Cisco', 'ap'),
    '0023C2': ('Samsung', 'phone'), '0023CC': ('Nintendo', 'console'), '0023CD': ('TP-Link', 'router'), '0023D6': ('Samsung', 'phone'), '0023D7': ('Samsung', 'phone'), '0023DF': ('Apple', 'phone'),
    '0023EA': ('Cisco', 'ap'), '0023EB': ('Cisco', 'ap'), '0023F1': ('Sony', 'tv'), '002401': ('D-Link', 'router'), '002413': ('Cisco', 'ap'), '002414': ('Cisco', 'ap'),
    '00241E': ('Nintendo', 'console'), '002421': ('MSI', 'pc'), '002436': ('Apple', 'phone'), '002437': ('Motorola', 'phone'), '002444': ('Nintendo', 'console'), '002447': ('ZTE', 'router'),
    '002450': ('Cisco', 'ap'), '002451': ('Cisco', 'ap'), '002454': ('Samsung', 'phone'), '00246C': ('HP', 'pc'), '002481': ('HP', 'pc'), '002483': ('LG', 'tv'),
    '00248C': ('ASUSTek', 'pc'), '00248D': ('Sony', 'tv'), '002490': ('Samsung', 'phone'), '002491': ('Samsung', 'phone'), '002492': ('Motorola', 'phone'), '002497': ('Cisco', 'ap'),
    '002498': ('Cisco', 'ap'), '0024B2': ('Netgear', 'router'), '0024BE': ('Sony', 'tv'), '0024C3': ('Cisco', 'ap'), '0024C4': ('Cisco', 'ap'), '0024D6': ('Intel', 'pc'),
    '0024D7': ('Intel', 'pc'), '0024E8': ('Dell', 'pc'), '0024E9': ('Samsung', 'phone'), '0024EF': ('Sony', 'tv'), '0024F3': ('Nintendo', 'console'), '0024F7': ('Cisco', 'ap'),
    '0024F9': ('Cisco', 'ap'), '002500': ('Apple', 'phone'), '002512': ('ZTE', 'router'), '00251B': ('Philips', 'tv'), '002522': ('ASRock', 'pc'), '00252E': ('Cisco', 'ap'),
    '002538': ('Samsung', 'phone'), '002545': ('Cisco', 'ap'), '002546': ('Cisco', 'ap'), '00254B': ('Apple', 'phone'), '002564': ('Dell', 'pc'), '002566': ('Samsung', 'phone'),
    '002567': ('Samsung', 'phone'), '002568': ('Huawei', 'router'), '002583': ('Cisco', 'ap'), '002584': ('Cisco', 'ap'), '002586': ('TP-Link', 'router'), '00259C': ('Cisco', 'ap'),
    '00259E': ('Huawei', 'router'), '0025A0': ('Nintendo', 'console'), '0025AE': ('Microsoft', 'pc'), '0025B3': ('HP', 'pc'), '0025B4': ('Cisco', 'ap'), '0025B5': ('Cisco', 'ap'),
    '0025BC': ('Apple', 'phone'), '0025BD': ('Dell', 'pc'), '0025E5': ('LG', 'tv'), '0025E7': ('Sony', 'tv'), '002608': ('Apple', 'phone'), '00260A': ('Cisco', 'ap'),
    '00260B': ('Cisco', 'ap'), '002618': ('ASUSTek', 'pc'), '002637': ('Samsung', 'phone'), '00264A': ('Apple', 'phone'), '002651': ('Cisco', 'ap'), '002652': ('Cisco', 'ap'),
    '002655': ('HP', 'pc'), '002659': ('Nintendo', 'console'), '00265A': ('D-Link', 'router'), '00265D': ('Samsung', 'phone'), '00265F': ('Samsung', 'phone'), '002675': ('ZTE', 'router'),
    '002698': ('Cisco', 'ap'), '002699': ('Cisco', 'ap'), '0026AB': ('Epson', 'printer'), '0026B0': ('Apple', 'phone'), '0026B9': ('Dell', 'pc'), '0026BB': ('Apple', 'phone'),
    '0026C6': ('Intel', 'pc'), '0026C7': ('Intel', 'pc'), '0026CA': ('Cisco', 'ap'), '0026CB': ('Cisco', 'ap'), '0026E2': ('LG', 'tv'), '0026ED': ('ZTE', 'router'),
    '0026F2': ('Netgear', 'router'), '002709': ('Nintendo', 'console'), '00270C': ('Cisco', 'ap'), '00270D': ('Cisco', 'ap'), '00270E': ('Intel', 'pc'), '002710': ('Intel', 'pc'),
    '002719': ('TP-Link', 'router'), '002722': ('Ubiquiti', 'ap'), '002790': ('Cisco', 'ap'), '0027E3': ('Cisco', 'ap'), '0028F8': ('Intel', 'pc'), '0029C2': ('Cisco', 'ap'),
    '002A10': ('Cisco', 'ap'), '002A6A': ('Cisco', 'ap'), '002B70': ('Samsung', 'phone'), '002CC8': ('Cisco', 'ap'), '002EC7': ('Huawei', 'router'), '002F5C': ('Cisco', 'ap'),
    '00300A': ('ZTE', 'router'), '003019': ('Cisco', 'ap'), '003024': ('Cisco', 'ap'), '003040': ('Cisco', 'ap'), '003065': ('Apple', 'phone'), '00306E': ('HP', 'pc'),
    '003071': ('Cisco', 'ap'), '003078': ('Cisco', 'ap'), '00307B': ('Cisco', 'ap'), '003080': ('Cisco', 'ap'), '003085': ('Cisco', 'ap'), '003094': ('Cisco', 'ap'),
    '003096': ('Cisco', 'ap'), '0030A3': ('Cisco', 'ap'), '0030B6': ('Cisco', 'ap'), '0030C1': ('HP', 'pc'), '0030C4': ('Canon', 'printer'), '0030F2': ('Cisco', 'ap'),
    '003192': ('TP-Link', 'router'), '003217': ('Cisco', 'ap'), '00337A': ('Tuya', 'iot'), '0034DA': ('LG', 'tv'), '0034FE': ('Huawei', 'router'), '00351A': ('Cisco', 'ap'),
    '0038DF': ('Cisco', 'ap'), '003A7D': ('Cisco', 'ap'), '003A98': ('Cisco', 'ap'), '003A99': ('Cisco', 'ap'), '003A9A': ('Cisco', 'ap'), '003A9B': ('Cisco', 'ap'),
    '003A9C': ('Cisco', 'ap'), '003C10': ('Cisco', 'ap'), '003DE1': ('Huawei', 'router'), '003DE8': ('LG', 'tv'), '003EC4': ('Huawei', 'router'), '003EE1': ('Apple', 'phone'),
    '00400B': ('Cisco', 'ap'), '004096': ('Cisco', 'ap'), '0041D2': ('Cisco', 'ap'), '004238': ('Intel', 'pc'), '00425A': ('Cisco', 'ap'), '004268': ('Cisco', 'ap'),
    '00451D': ('Cisco', 'ap'), '00464B': ('Huawei', 'router'), '004A77': ('ZTE', 'router'), '004B0D': ('Huawei', 'router'), '004B12': ('Espressif', 'iot'), '004E01': ('Dell', 'pc'),
    '004E35': ('HP', 'pc'), '004F1A': ('Huawei', 'router'), '005009': ('Philips', 'tv'), '00500B': ('Cisco', 'ap'), '00500F': ('Cisco', 'ap'), '005014': ('Cisco', 'ap'),
    '00502A': ('Cisco', 'ap'), '00503E': ('Cisco', 'ap'), '005050': ('Cisco', 'ap'), '005053': ('Cisco', 'ap'), '005054': ('Cisco', 'ap'), '005073': ('Cisco', 'ap'),
    '005080': ('Cisco', 'ap'), '00508B': ('HP', 'pc'), '0050A2': ('Cisco', 'ap'), '0050A7': ('Cisco', 'ap'), '0050BA': ('D-Link', 'router'), '0050BD': ('Cisco', 'ap'),
    '0050D1': ('Cisco', 'ap'), '0050E2': ('Cisco', 'ap'), '0050E4': ('Apple', 'phone'), '0050F0': ('Cisco', 'ap'), '0050F2': ('Microsoft', 'pc'), '00562B': ('Cisco', 'ap'),
    '00566D': ('Huawei', 'router'), '0056CD': ('Apple', 'phone'), '0056F1': ('ZTE', 'router'), '0057C1': ('LG', 'tv'), '0057D2': ('Cisco', 'ap'), '005907': ('Lenovo', 'pc'),
    '00596C': ('Cisco', 'ap'), '0059DC': ('Cisco', 'ap'), '005A13': ('Huawei', 'router'), '005B94': ('Apple', 'phone'), '005D73': ('Cisco', 'ap'), '005F67': ('TP-Link', 'router'),
    '005F86': ('Cisco', 'ap'), '006009': ('Cisco', 'ap'), '00602F': ('Cisco', 'ap'), '00603E': ('Cisco', 'ap'), '006047': ('Cisco', 'ap'), '006048': ('Dell', 'pc'),
    '00605C': ('Cisco', 'ap'), '006070': ('Cisco', 'ap'), '006083': ('Cisco', 'ap'), '0060B0': ('HP', 'pc'), '006151': ('Huawei', 'router'), '006171': ('Apple', 'phone'),
    '006201': ('Motorola', 'phone'), '0062EC': ('Cisco', 'ap'), '006440': ('Cisco', 'ap'), '006619': ('Huawei', 'router'), '00664B': ('Huawei', 'router'), '0066DC': ('Apple', 'phone'),
    '00682B': ('Huawei', 'router'), '006B6F': ('Huawei', 'router'), '006BF1': ('Cisco', 'ap'), '006CBC': ('Cisco', 'ap'), '006D52': ('Apple', 'phone'), '006F64': ('Samsung', 'phone'),
    '007007': ('Espressif', 'iot'), '007147': ('Amazon', 'tv'), '007204': ('Samsung', 'phone'), '007278': ('Cisco', 'ap'), '0072EE': ('Intel', 'pc'), '0073E0': ('Samsung', 'phone'),
    '007686': ('Cisco', 'ap'), '00778D': ('Cisco', 'ap'), '007888': ('Cisco', 'ap'), '007C2D': ('Samsung', 'phone'), '007D3B': ('Samsung', 'phone'), '007D60': ('Apple', 'phone'),
    '007E95': ('Cisco', 'ap'), '00805F': ('HP', 'pc'), '008077': ('Brother', 'printer'), '0080A0': ('HP', 'pc'), '0080C8': ('D-Link', 'router'), '00812A': ('Apple', 'phone'),
    '0081C4': ('Cisco', 'ap'), '008320': ('Huawei', 'router'), '00841E': ('Cisco', 'ap'), '008621': ('Amazon', 'tv'), '008701': ('Samsung', 'phone'), '008731': ('Cisco', 'ap'),
    '008764': ('Cisco', 'ap'), '008865': ('Apple', 'phone'), '008A55': ('Huawei', 'router'), '008A76': ('Apple', 'phone'), '008A96': ('Cisco', 'ap'), '008E73': ('Cisco', 'ap'),
    '008EF2': ('Netgear', 'router'), '00900C': ('Cisco', 'ap'), '009020': ('Philips', 'tv'), '009021': ('Cisco', 'ap'), '00902B': ('Cisco', 'ap'), '00903E': ('Philips', 'tv'),
    '00905F': ('Cisco', 'ap'), '00906D': ('Cisco', 'ap'), '00906F': ('Cisco', 'ap'), '009086': ('Cisco', 'ap'), '009092': ('Cisco', 'ap'), '0090A6': ('Cisco', 'ap'),
    '0090AB': ('Cisco', 'ap'), '0090B1': ('Cisco', 'ap'), '0090BF': ('Cisco', 'ap'), '0090D9': ('Cisco', 'ap'), '0090F2': ('Cisco', 'ap'), '00919E': ('Intel', 'pc'),
    '009235': ('Apple', 'phone'), '009337': ('Intel', 'pc'), '0094EC': ('Huawei', 'router'), '0097F1': ('Apple', 'phone'), '00991D': ('Huawei', 'router'), '009ACD': ('Huawei', 'router'),
    '009AD2': ('Cisco', 'ap'), '009C02': ('HP', 'pc'), '009E1E': ('Cisco', 'ap'), '009EC8': ('Xiaomi', 'phone'), '00A040': ('Apple', 'phone'), '00A0BF': ('Motorola', 'phone'),
    '00A159': ('LG', 'tv'), '00A289': ('Cisco', 'ap'), '00A2EE': ('Cisco', 'ap'), '00A38E': ('Cisco', 'ap'), '00A3D1': ('Cisco', 'ap'), '00A45F': ('Huawei', 'router'),
    '00A554': ('Intel', 'pc'), '00A5BF': ('Cisco', 'ap'), '00A6CA': ('Cisco', 'ap'), '00A742': ('Cisco', 'ap'), '00A91D': ('Huawei', 'router'), '00AA6E': ('Cisco', 'ap'),
    '00AA70': ('LG', 'tv'), '00AD24': ('D-Link', 'router'), '00ADD5': ('Huawei', 'router'), '00AF1F': ('Cisco', 'ap'), '00B04A': ('Cisco', 'ap'), '00B064': ('Cisco', 'ap'),
    '00B08E': ('Cisco', 'ap'), '00B0C2': ('Cisco', 'ap'), '00B0D0': ('Dell', 'pc'), '00B0E1': ('Cisco', 'ap'), '00B1E3': ('Cisco', 'ap'), '00B362': ('Apple', 'phone'),
    '00B5D0': ('Samsung', 'phone'), '00B670': ('Cisco', 'ap'), '00B771': ('Cisco', 'ap'), '00B8B3': ('Cisco', 'ap'), '00B8B6': ('Motorola', 'phone'), '00BB1C': ('Huawei', 'router'),
    '00BB3A': ('Amazon', 'tv'), '00BB60': ('Intel', 'pc'), '00BBC1': ('Canon', 'printer'), '00BC60': ('Cisco', 'ap'), '00BC99': ('Hikvision', 'camera'), '00BE3B': ('Huawei', 'router'),
    '00BE43': ('Dell', 'pc'), '00BE75': ('Cisco', 'ap'), '00BF61': ('Samsung', 'phone'), '00BF77': ('Cisco', 'ap'), '00C04F': ('Dell', 'pc'), '00C164': ('Cisco', 'ap'),
    '00C1B1': ('Cisco', 'ap'), '00C2C6': ('Intel', 'pc'), '00C30A': ('Xiaomi', 'phone'), '00C3F4': ('Samsung', 'phone'), '00C585': ('Apple', 'phone'), '00C610': ('Apple', 'phone'),
    '00C84E': ('HP', 'pc'), '00C88B': ('Cisco', 'ap'), '00CAE0': ('Oppo', 'phone'), '00CAE5': ('Cisco', 'ap'), '00CC05': ('Huawei', 'router'), '00CCFC': ('Cisco', 'ap'),
    '00CDFE': ('Apple', 'phone'), '00D006': ('Cisco', 'ap'), '00D058': ('Cisco', 'ap'), '00D063': ('Cisco', 'ap'), '00D079': ('Cisco', 'ap'), '00D090': ('Cisco', 'ap'),
    '00D097': ('Cisco', 'ap'), '00D0BA': ('Cisco', 'ap'), '00D0BB': ('Cisco', 'ap'), '00D0BC': ('Cisco', 'ap'), '00D0C0': ('Cisco', 'ap'), '00D0D3': ('Cisco', 'ap'),
    '00D0DE': ('Philips', 'tv'), '00D0E4': ('Cisco', 'ap'), '00D0FF': ('Cisco', 'ap'), '00D49E': ('Intel', 'pc'), '00D6FE': ('Cisco', 'ap'), '00D76D': ('Intel', 'pc'),
    '00D78F': ('Cisco', 'ap'), '00D861': ('MSI', 'pc'), '00D8A2': ('Huawei', 'router'), '00D9D1': ('Sony', 'tv'), '00DA55': ('Cisco', 'ap'), '00DB70': ('Apple', 'phone'),
    '00DBDF': ('Intel', 'pc'), '00DEFB': ('Cisco', 'ap'), '00DF1D': ('Cisco', 'ap'), '00E00C': ('Motorola', 'phone'), '00E014': ('Cisco', 'ap'), '00E018': ('ASUSTek', 'pc'),
    '00E01E': ('Cisco', 'ap'), '00E034': ('Cisco', 'ap'), '00E04C': ('Realtek', 'pc'), '00E04F': ('Cisco', 'ap'), '00E064': ('Samsung', 'phone'), '00E08F': ('Cisco', 'ap'),
    '00E091': ('LG', 'tv'), '00E0A3': ('Cisco', 'ap'), '00E0B0': ('Cisco', 'ap'), '00E0F7': ('Cisco', 'ap'), '00E0F9': ('Cisco', 'ap'), '00E0FC': ('Huawei', 'router'),
    '00E0FE': ('Cisco', 'ap'), '00E12F': ('Huawei', 'router'), '00E16D': ('Cisco', 'ap'), '00E18C': ('Intel', 'pc'), '00E3B2': ('Samsung', 'phone'), '00E406': ('Huawei', 'router'),
    '00E421': ('Sony', 'tv'), '00E7E3': ('ZTE', 'router'), '00EABD': ('Cisco', 'ap'), '00EB2D': ('Sony', 'tv'), '00EBD5': ('Cisco', 'ap'), '00EBD8': ('Mercusys', 'router'),
    '00EC0A': ('Xiaomi', 'phone'), '00EEAB': ('Cisco', 'ap'), '00F28B': ('Cisco', 'ap'), '00F361': ('Amazon', 'tv'), '00F39F': ('Apple', 'phone'), '00F46F': ('Samsung', 'phone'),
    '00F4B9': ('Apple', 'phone'), '00F5FD': ('Huawei', 'router'), '00F620': ('Google', 'phone'), '00F663': ('Cisco', 'ap'), '00F76F': ('Apple', 'phone'), '00F7AD': ('Huawei', 'router'),
    '00F81C': ('Huawei', 'router'), '00F82C': ('Cisco', 'ap'), '00F952': ('Huawei', 'router'), '00FA21': ('Samsung', 'phone'), '00FADE': ('Motorola', 'phone'), '00FB4A': ('Espressif', 'iot'),
    '00FC8B': ('Amazon', 'tv'), '00FCBA': ('Cisco', 'ap'), '00FD22': ('Cisco', 'ap'), '00FD45': ('HP', 'pc'), '00FEC8': ('Cisco', 'ap'), '04006E': ('Google', 'phone'),
    '04021F': ('Huawei', 'router'), '040312': ('Hikvision', 'camera'), '0403D6': ('Nintendo', 'console'), '040973': ('HP', 'pc'), '040CCE': ('Apple', 'phone'), '040F66': ('TP-Link', 'router'),
    '04106B': ('Xiaomi', 'phone'), '04137A': ('Apple', 'phone'), '041471': ('Huawei', 'router'), '041552': ('Apple', 'phone'), '04180F': ('Samsung', 'phone'), '041892': ('Huawei', 'router'),
    '0418D6': ('Ubiquiti', 'ap'), '041B6D': ('LG', 'tv'), '041BBA': ('Samsung', 'phone'), '041C6C': ('Intel', 'pc'), '041DC7': ('ZTE', 'router'), '041E64': ('Apple', 'phone'),
    '042084': ('ZTE', 'router'), '042405': ('Oppo', 'phone'), '0425C5': ('Huawei', 'router'), '042665': ('Apple', 'phone'), '042728': ('Microsoft', 'pc'), '042758': ('Huawei', 'router'),
    '04292E': ('Samsung', 'phone'), '042AE2': ('Cisco', 'ap'), '042EC1': ('Apple', 'phone'), '0430FA': ('Cisco', 'ap'), '04331F': ('Huawei', 'router'), '043389': ('Huawei', 'router'),
    '0433C2': ('Intel', 'pc'), '0434CF': ('Apple', 'phone'), '0434F6': ('Motorola', 'phone'), '0441A5': ('Apple', 'phone'), '04421A': ('ASUSTek', 'pc'), '04489A': ('Apple', 'phone'),
    '04495D': ('Huawei', 'router'), '044A6C': ('Huawei', 'router'), '044BB1': ('Huawei', 'router'), '044BED': ('Apple', 'phone'), '044F4C': ('Huawei', 'router'), '0452F3': ('Apple', 'phone'),
    '045453': ('Apple', 'phone'), '0455B8': ('Huawei', 'router'), '0456E5': ('Intel', 'pc'), '045D4B': ('Sony', 'tv'), '045FB9': ('Cisco', 'ap'), '046273': ('Cisco', 'ap'),
    '0463D0': ('Huawei', 'router'), '0464FA': ('Dell', 'pc'), '046761': ('Xiaomi', 'phone'), '046865': ('Apple', 'phone'), '0469F8': ('Apple', 'phone'), '046C59': ('Intel', 'pc'),
    '046C9D': ('Cisco', 'ap'), '046ECB': ('ZTE', 'router'), '046F00': ('LG', 'tv'), '047179': ('HP', 'pc'), '047295': ('Apple', 'phone'), '0472EF': ('Apple', 'phone'),
    '04749E': ('Huawei', 'router'), '047503': ('Huawei', 'router'), '0476B0': ('Cisco', 'ap'), '047970': ('Huawei', 'router'), '047A0B': ('Xiaomi', 'phone'), '047AAE': ('Huawei', 'router'),
    '047C16': ('MSI', 'pc'), '04801A': ('Huawei', 'router'), '048308': ('Espressif', 'iot'), '04885F': ('Huawei', 'router'), '048C16': ('Huawei', 'router'), '048C9A': ('Huawei', 'router'),
    '049226': ('ASUSTek', 'pc'), '049573': ('ZTE', 'router'), '04958E': ('Huawei', 'router'), '0495E6': ('Tenda', 'router'), '0499B9': ('Apple', 'phone'), '0499BB': ('Apple', 'phone'),
    '049D05': ('Apple', 'phone'), '049FCA': ('Huawei', 'router'), '04A151': ('Netgear', 'router'), '04A6C8': ('Intel', 'pc'), '04A741': ('Cisco', 'ap'), '04A81C': ('Huawei', 'router'),
    '04AE47': ('Xiaomi', 'phone'), '04B0E7': ('Huawei', 'router'), '04B167': ('Xiaomi', 'phone'), '04B1A1': ('Samsung', 'phone'), '04B247': ('Espressif', 'iot'), '04B429': ('Samsung', 'phone'),
    '04B5B2': ('Apple', 'phone'), '04B9E3': ('Samsung', 'phone'), '04BA1C': ('Huawei', 'router'), '04BA8D': ('Samsung', 'phone'), '04BAD6': ('D-Link', 'router'), '04BC6D': ('Apple', 'phone'),
    '04BD70': ('Huawei', 'router'), '04BD88': ('HP', 'pc'), '04BD97': ('Cisco', 'ap'), '04BDBF': ('Samsung', 'phone'), '04BE58': ('Huawei', 'router'), '04BF1B': ('Dell', 'pc'),
    '04BFD5': ('Apple', 'phone'), '04C06F': ('Huawei', 'router'), '04C1D8': ('Huawei', 'router'), '04C5A4': ('Cisco', 'ap'), '04C807': ('Xiaomi', 'phone'), '04C845': ('TP-Link', 'router'),
    '04C8B0': ('Google', 'phone'), '04CAED': ('Huawei', 'router'), '04CB01': ('Samsung', 'phone'), '04CCBC': ('Huawei', 'router'), '04CF4B': ('Intel', 'pc'), '04CF8C': ('Xiaomi', 'phone'),
    '04D13A': ('Xiaomi', 'phone'), '04D395': ('Motorola', 'phone'), '04D3B0': ('Intel', 'pc'), '04D3B5': ('Huawei', 'router'), '04D3CF': ('Apple', 'phone'), '04D4C4': ('ASUSTek', 'pc'),
    '04D6AA': ('Samsung', 'phone'), '04D9F5': ('ASUSTek', 'pc'), '04DAD2': ('Cisco', 'ap'), '04DB56': ('Apple', 'phone'), '04DBD9': ('Oppo', 'phone'), '04E387': ('Cisco', 'ap'),
    '04E4B6': ('Samsung', 'phone'), '04E536': ('Apple', 'phone'), '04E598': ('Xiaomi', 'phone'), '04E795': ('Huawei', 'router'), '04E8B9': ('Intel', 'pc'), '04EA56': ('Intel', 'pc'),
    '04EB40': ('Cisco', 'ap'), '04ECD8': ('Intel', 'pc'), '04ED33': ('Intel', 'pc'), '04EECD': ('Hikvision', 'camera'), '04EF61': ('Dell', 'pc'), '04F03E': ('Huawei', 'router'),
    '04F0EE': ('Intel', 'pc'), '04F13E': ('Apple', 'phone'), '04F169': ('Huawei', 'router'), '04F352': ('Huawei', 'router'), '04F778': ('Sony', 'tv'), '04F7E4': ('Apple', 'phone'),
    '04F938': ('Huawei', 'router'), '04F9F8': ('TP-Link', 'router'), '04FE31': ('Samsung', 'phone'), '04FE7F': ('Cisco', 'ap'), '04FE8D': ('Huawei', 'router'), '04FF08': ('Huawei', 'router'),
    '080007': ('Apple', 'phone'), '080009': ('HP', 'pc'), '08001B': ('Dell', 'pc'), '080046': ('Sony', 'tv'), '08006F': ('Philips', 'tv'), '080205': ('Huawei', 'router'),
    '08023C': ('Samsung', 'phone'), '08028E': ('Netgear', 'router'), '080581': ('Roku', 'tv'), '0808C2': ('Samsung', 'phone'), '080FE5': ('Cisco', 'ap'), '081093': ('Samsung', 'phone'),
    '081196': ('Intel', 'pc'), '0812A5': ('Amazon', 'tv'), '08152F': ('Samsung', 'phone'), '0816E3': ('Huawei', 'router'), '081735': ('Cisco', 'ap'), '081814': ('HP', 'pc'),
    '08181A': ('ZTE', 'router'), '0819A6': ('Huawei', 'router'), '081AFD': ('Huawei', 'router'), '081C6E': ('Xiaomi', 'phone'), '081F71': ('TP-Link', 'router'), '081FF3': ('Cisco', 'ap'),
    '0821EF': ('Samsung', 'phone'), '0823C6': ('Huawei', 'router'), '08240B': ('Apple', 'phone'), '082525': ('Xiaomi', 'phone'), '082573': ('Apple', 'phone'), '08276B': ('Huawei', 'router'),
    '082CB6': ('Apple', 'phone'), '082E36': ('Huawei', 'router'), '082E5F': ('HP', 'pc'), '082FE9': ('Huawei', 'router'), '08318B': ('Huawei', 'router'), '0831A4': ('Huawei', 'router'),
    '08357D': ('Microsoft', 'pc'), '0836C9': ('Netgear', 'router'), '08373D': ('Samsung', 'phone'), '0838E6': ('Motorola', 'phone'), '083A8D': ('Espressif', 'iot'), '083AF2': ('Espressif', 'iot'),
    '083BC1': ('Hikvision', 'camera'), '083D88': ('Samsung', 'phone'), '083F21': ('Motorola', 'phone'), '083FBC': ('ZTE', 'router'), '0840F3': ('Tenda', 'router'), '084473': ('ZTE', 'router'),
    '0845D1': ('Cisco', 'ap'), '084ACF': ('Oppo', 'phone'), '084F0A': ('Huawei', 'router'), '084FA9': ('Cisco', 'ap'), '084FF9': ('Cisco', 'ap'), '085104': ('Huawei', 'router'),
    '0853B1': ('Ezviz', 'camera'), '085411': ('Hikvision', 'camera'), '085700': ('TP-Link', 'router'), '0857FB': ('Amazon', 'tv'), '085A11': ('D-Link', 'router'), '085BD6': ('Intel', 'pc'),
    '085C1B': ('Huawei', 'router'), '085D53': ('Apple', 'phone'), '08606E': ('ASUSTek', 'pc'), '086083': ('ZTE', 'router'), '086202': ('Apple', 'phone'), '086266': ('ASUSTek', 'pc'),
    '086361': ('Huawei', 'router'), '08638A': ('Cisco', 'ap'), '086518': ('Apple', 'phone'), '086698': ('Apple', 'phone'), '086A0B': ('Cisco', 'ap'), '086AC5': ('Intel', 'pc'),
    '086AE5': ('Amazon', 'tv'), '086D41': ('Apple', 'phone'), '086E9C': ('Huawei', 'router'), '087045': ('Apple', 'phone'), '087073': ('Huawei', 'router'), '08711C': ('Cisco', 'ap'),
    '087190': ('Intel', 'pc'), '087402': ('Apple', 'phone'), '087808': ('Samsung', 'phone'), '08798C': ('Huawei', 'router'), '087A4C': ('Huawei', 'router'), '087B0F': ('Amazon', 'tv'),
    '087B87': ('Cisco', 'ap'), '087C39': ('Amazon', 'tv'), '087C43': ('Huawei', 'router'), '088039': ('Cisco', 'ap'), '08849D': ('Amazon', 'tv'), '0887C7': ('Apple', 'phone'),
    '088AF1': ('Mercusys', 'router'), '088BC8': ('Google', 'phone'), '088C2C': ('Samsung', 'phone'), '088E90': ('Intel', 'pc'), '088EDC': ('Apple', 'phone'), '089115': ('Amazon', 'tv'),
    '0891A3': ('Amazon', 'tv'), '089204': ('Dell', 'pc'), '089272': ('Espressif', 'iot'), '089356': ('Huawei', 'router'), '0894EC': ('Huawei', 'router'), '089542': ('Apple', 'phone'),
    '0896AD': ('Cisco', 'ap'), '089707': ('Cisco', 'ap'), '089734': ('HP', 'pc'), '089AC7': ('ZTE', 'router'), '089DF4': ('Intel', 'pc'), '089E08': ('Google', 'phone'),
    '089E84': ('Huawei', 'router'), '08A189': ('Hikvision', 'camera'), '08A5DF': ('Samsung', 'phone'), '08A6BC': ('Amazon', 'tv'), '08A6F7': ('Espressif', 'iot'), '08A7E9': ('Cisco', 'ap'),
    '08A842': ('Huawei', 'router'), '08AA55': ('Motorola', 'phone'), '08AA89': ('ZTE', 'router'), '08AD0A': ('Espressif', 'iot'), '08AED6': ('Samsung', 'phone'), '08B339': ('Xiaomi', 'phone'),
    '08B3D6': ('Huawei', 'router'), '08B4B1': ('Google', 'phone'), '08B4D2': ('Intel', 'pc'), '08B61F': ('Espressif', 'iot'), '08BD43': ('Netgear', 'router'), '08BFA0': ('Samsung', 'phone'),
    '08BFB8': ('ASUSTek', 'pc'), '08C021': ('Huawei', 'router'), '08C06C': ('Huawei', 'router'), '08C224': ('Amazon', 'tv'), '08C3B3': ('TCL', 'tv'), '08C5E1': ('Samsung', 'phone'),
    '08C729': ('Apple', 'phone'), '08C7B5': ('Apple', 'phone'), '08CC27': ('Motorola', 'phone'), '08CC68': ('Cisco', 'ap'), '08CC81': ('Hikvision', 'camera'), '08CCA7': ('Cisco', 'ap'),
    '08D09F': ('Cisco', 'ap'), '08D1F9': ('Espressif', 'iot'), '08D23E': ('Intel', 'pc'), '08D40C': ('Intel', 'pc'), '08D42B': ('Samsung', 'phone'), '08D46A': ('LG', 'tv'),
    '08D945': ('Huawei', 'router'), '08DD03': ('Oppo', 'phone'), '08DD82': ('Huawei', 'router'), '08E63B': ('ZTE', 'router'), '08E64B': ('Apple', 'phone'), '08E689': ('Apple', 'phone'),
    '08E7E5': ('Huawei', 'router'), '08E84F': ('Huawei', 'router'), '08EB21': ('Intel', 'pc'), '08EBF6': ('Huawei', 'router'), '08ECA9': ('Samsung', 'phone'), '08ECF5': ('Cisco', 'ap'),
    '08EDED': ('Dahua', 'camera'), '08EE8B': ('Samsung', 'phone'), '08F1B3': ('Cisco', 'ap'), '08F1EA': ('HP', 'pc'), '08F3FB': ('Cisco', 'ap'), '08F458': ('Huawei', 'router'),
    '08F4AB': ('Apple', 'phone'), '08F4F0': ('Cisco', 'ap'), '08F606': ('ZTE', 'router'), '08F679': ('Huawei', 'router'), '08F69C': ('Apple', 'phone'), '08F78C': ('Nintendo', 'console'),
    '08F8BC': ('Apple', 'phone'), '08F9E0': ('Espressif', 'iot'), '08FA28': ('Huawei', 'router'), '08FC88': ('Samsung', 'phone'), '08FD0E': ('Samsung', 'phone'), '08FD58': ('Huawei', 'router'),
    '08FF44': ('Apple', 'phone'), '0C014B': ('ZTE', 'router'), '0C01A5': ('ZTE', 'router'), '0C02BD': ('Samsung', 'phone'), '0C07DF': ('Xiaomi', 'phone'), '0C07F3': ('Huawei', 'router'),
    '0C0E76': ('D-Link', 'router'), '0C0ECB': ('Huawei', 'router'), '0C1167': ('Cisco', 'ap'), '0C1262': ('ZTE', 'router'), '0C12AD': ('HP', 'pc'), '0C1420': ('Samsung', 'phone'),
    '0C1539': ('Apple', 'phone'), '0C1563': ('Apple', 'phone'), '0C1773': ('Huawei', 'router'), '0C184E': ('Huawei', 'router'), '0C19F8': ('Apple', 'phone'), '0C1B7B': ('Microsoft', 'pc'),
    '0C1C31': ('Mercusys', 'router'), '0C1DAF': ('Xiaomi', 'phone'), '0C238D': ('Huawei', 'router'), '0C2643': ('Cisco', 'ap'), '0C2724': ('Cisco', 'ap'), '0C29EF': ('Dell', 'pc'),
    '0C2C54': ('Huawei', 'router'), '0C2D71': ('Apple', 'phone'), '0C2E57': ('Huawei', 'router'), '0C2FB0': ('Samsung', 'phone'), '0C2FD1': ('Huawei', 'router'), '0C3021': ('Apple', 'phone'),
    '0C31DC': ('Huawei', 'router'), '0C323A': ('Samsung', 'phone'), '0C3526': ('Microsoft', 'pc'), '0C3747': ('ZTE', 'router'), '0C37DC': ('Huawei', 'router'), '0C3B50': ('Apple', 'phone'),
    '0C3E9F': ('Apple', 'phone'), '0C413E': ('Microsoft', 'pc'), '0C41E9': ('Huawei', 'router'), '0C43F9': ('Amazon', 'tv'), '0C44C0': ('ZTE', 'router'), '0C45BA': ('Huawei', 'router'),
    '0C47C9': ('Amazon', 'tv'), '0C4885': ('LG', 'tv'), '0C4B54': ('TP-Link', 'router'), '0C4DE9': ('Apple', 'phone'), '0C4EA0': ('Espressif', 'iot'), '0C4F9B': ('Huawei', 'router'),
    '0C5101': ('Apple', 'phone'), '0C517E': ('Apple', 'phone'), '0C53B7': ('Apple', 'phone'), '0C5415': ('Intel', 'pc'), '0C6743': ('Huawei', 'router'), '0C6803': ('Cisco', 'ap'),
    '0C6AC4': ('Apple', 'phone'), '0C6F8B': ('Apple', 'phone'), '0C7043': ('Sony', 'tv'), '0C704A': ('Huawei', 'router'), '0C715D': ('Samsung', 'phone'), '0C7165': ('Motorola', 'phone'),
    '0C722C': ('TP-Link', 'router'), '0C72D9': ('ZTE', 'router'), '0C72FB': ('Cisco', 'ap'), '0C74C2': ('Apple', 'phone'), '0C75BD': ('Cisco', 'ap'), '0C75D2': ('Hikvision', 'camera'),
    '0C771A': ('Apple', 'phone'), '0C7A15': ('Intel', 'pc'), '0C7BC8': ('Cisco', 'ap'), '0C7DB0': ('Motorola', 'phone'), '0C8063': ('TP-Link', 'router'), '0C8268': ('TP-Link', 'router'),
    '0C8306': ('Huawei', 'router'), '0C839A': ('Huawei', 'router'), '0C8408': ('Huawei', 'router'), '0C8509': ('Tenda', 'router'), '0C8525': ('Cisco', 'ap'), '0C85E1': ('Apple', 'phone'),
    '0C8910': ('Samsung', 'phone'), '0C8B95': ('Espressif', 'iot'), '0C8BA2': ('Huawei', 'router'), '0C8BFD': ('Intel', 'pc'), '0C8DCA': ('Samsung', 'phone'), '0C8DDB': ('Cisco', 'ap'),
    '0C8FFF': ('Huawei', 'router'), '0C9043': ('Realme', 'phone'), '0C9192': ('Intel', 'pc'), '0C938F': ('Oppo', 'phone'), '0C93FD': ('Amazon', 'tv'), '0C96BF': ('Huawei', 'router'),
    '0C975F': ('HP', 'pc'), '0C9838': ('Xiaomi', 'phone'), '0C9A3C': ('Intel', 'pc'), '0C9AAC': ('Cisco', 'ap'), '0C9D92': ('ASUSTek', 'pc'), '0CA3B2': ('Apple', 'phone'),
    '0CA64C': ('Ezviz', 'camera'), '0CA8A7': ('Samsung', 'phone'), '0CAE39': ('Intel', 'pc'), '0CAF31': ('Cisco', 'ap'), '0CB319': ('Samsung', 'phone'), '0CB527': ('Huawei', 'router'),
    '0CB5B3': ('Huawei', 'router'), '0CB6D2': ('D-Link', 'router'), '0CB787': ('Huawei', 'router'), '0CB78E': ('Huawei', 'router'), '0CB7EC': ('Huawei', 'router'), '0CB815': ('Espressif', 'iot'),
    '0CBC9F': ('Apple', 'phone'), '0CBD75': ('Oppo', 'phone'), '0CBEF1': ('Huawei', 'router'), '0CC413': ('Google', 'phone'), '0CC56C': ('Apple', 'phone'), '0CC6CC': ('Huawei', 'router'),
    '0CC6FD': ('Xiaomi', 'phone'), '0CC98A': ('Intel', 'pc'), '0CCB85': ('Motorola', 'phone'), '0CCC5D': ('Apple', 'phone'), '0CCE6B': ('Apple', 'phone'), '0CD0F8': ('Cisco', 'ap'),
    '0CD292': ('Intel', 'pc'), '0CD5D3': ('Cisco', 'ap'), '0CD6BD': ('Huawei', 'router'), '0CD746': ('Apple', 'phone'), '0CD996': ('Cisco', 'ap'), '0CDBEA': ('Apple', 'phone'),
    '0CDC7E': ('Espressif', 'iot'), '0CDC91': ('Amazon', 'tv'), '0CDD24': ('Intel', 'pc'), '0CDFA4': ('Samsung', 'phone'), '0CE0DC': ('Samsung', 'phone'), '0CE441': ('Apple', 'phone'),
    '0CE4A0': ('Huawei', 'router'), '0CE5A1': ('Apple', 'phone'), '0CE5B5': ('Huawei', 'router'), '0CE623': ('Huawei', 'router'), '0CE67C': ('Realme', 'phone'), '0CE725': ('Microsoft', 'pc'),
    '0CEA14': ('Ubiquiti', 'ap'), '0CEC8D': ('Motorola', 'phone'), '0CEDC8': ('Xiaomi', 'phone'), '0CEE99': ('Amazon', 'tv'), '0CEF15': ('TP-Link', 'router'), '0CF346': ('Xiaomi', 'phone'),
    '0CF5A4': ('Cisco', 'ap'), '0CFBCF': ('Apple', 'phone'), '0CFC18': ('Huawei', 'router'), '0CFE45': ('Sony', 'tv'), '100020': ('Apple', 'phone'), '10003B': ('Espressif', 'iot'),
    '100177': ('Huawei', 'router'), '10018C': ('Xiaomi', 'phone'), '1002B5': ('Intel', 'pc'), '1005CA': ('Cisco', 'ap'), '10061C': ('Espressif', 'iot'), '1006ED': ('Cisco', 'ap'),
    '1007B6': ('Samsung', 'phone'), '1009F9': ('Amazon', 'tv'), '100BA9': ('Intel', 'pc'), '100C6B': ('Netgear', 'router'), '100D7F': ('Netgear', 'router'), '100D8C': ('Huawei', 'router'),
    '101081': ('ZTE', 'router'), '1012D0': ('ZTE', 'router'), '1012FB': ('Hikvision', 'camera'), '1016B1': ('Oppo', 'phone'), '101B54': ('Huawei', 'router'), '101C0C': ('Apple', 'phone'),
    '101D6E': ('HP', 'pc'), '101DC0': ('Samsung', 'phone'), '101F74': ('HP', 'pc'), '1020BA': ('Espressif', 'iot'), '102407': ('Huawei', 'router'), '102513': ('LG', 'tv'),
    '1027F5': ('TP-Link', 'router'), '102959': ('Apple', 'phone'), '1029AB': ('Samsung', 'phone'), '102AB3': ('Xiaomi', 'phone'), '102B1C': ('Motorola', 'phone'), '102B41': ('Samsung', 'phone'),
    '102E00': ('Intel', 'pc'), '102F6B': ('Microsoft', 'pc'), '102FCA': ('Apple', 'phone'), '103025': ('Apple', 'phone'), '103047': ('Samsung', 'phone'), '10321D': ('Huawei', 'router'),
    '10327E': ('Huawei', 'router'), '103917': ('Samsung', 'phone'), '103B54': ('Huawei', 'router'), '103B59': ('Samsung', 'phone'), '103C59': ('ZTE', 'router'), '103D1C': ('Intel', 'pc'),
    '103F44': ('Xiaomi', 'phone'), '1040F3': ('Apple', 'phone'), '10417F': ('Apple', 'phone'), '104210': ('Apple', 'phone'), '104400': ('Huawei', 'router'), '104780': ('Huawei', 'router'),
    '10490E': ('Huawei', 'router'), '104A7D': ('Intel', 'pc'), '104F58': ('HP', 'pc'), '104FA8': ('Sony', 'tv'), '105107': ('Intel', 'pc'), '105172': ('Huawei', 'router'),
    '1051DB': ('Espressif', 'iot'), '10521C': ('Espressif', 'iot'), '1052BD': ('Huawei', 'router'), '105725': ('Cisco', 'ap'), '105932': ('Roku', 'tv'), '105A17': ('Tuya', 'iot'),
    '105A95': ('TP-Link', 'router'), '105DDC': ('Huawei', 'router'), '105F49': ('Cisco', 'ap'), '105FAD': ('Intel', 'pc'), '10604B': ('HP', 'pc'), '1062E5': ('HP', 'pc'),
    '1062EB': ('D-Link', 'router'), '106530': ('Dell', 'pc'), '1067A3': ('Huawei', 'router'), '10683F': ('LG', 'tv'), '107100': ('Huawei', 'router'), '1071FA': ('Oppo', 'phone'),
    '10746F': ('Motorola', 'phone'), '1077B1': ('Samsung', 'phone'), '107A2A': ('Microsoft', 'pc'), '107B44': ('ASUSTek', 'pc'), '107C61': ('ASUSTek', 'pc'), '107D1A': ('Dell', 'pc'),
    '107DC8': ('Apple', 'phone'), '1082D7': ('Realme', 'phone'), '1086F4': ('Huawei', 'router'), '1088D3': ('Huawei', 'router'), '1089FB': ('Samsung', 'phone'), '108CCF': ('Cisco', 'ap'),
    '108EE0': ('Samsung', 'phone'), '108FFE': ('Huawei', 'router'), '1091A8': ('Espressif', 'iot'), '1091D1': ('Intel', 'pc'), '109266': ('Samsung', 'phone'), '1093E9': ('Apple', 'phone'),
    '1094BB': ('Apple', 'phone'), '1094EF': ('Huawei', 'router'), '109693': ('Amazon', 'tv'), '1096C6': ('Cisco', 'ap'), '1097BD': ('Espressif', 'iot'), '109819': ('Dell', 'pc'),
    '109836': ('Dell', 'pc'), '109ABA': ('Intel', 'pc'), '109ADD': ('Apple', 'phone'), '109D7A': ('Huawei', 'router'), '109E6B': ('Apple', 'phone'), '109F41': ('Apple', 'phone'),
    '10A1DA': ('Apple', 'phone'), '10A2D3': ('Apple', 'phone'), '10A30F': ('Huawei', 'router'), '10A4C9': ('Apple', 'phone'), '10A4DA': ('Huawei', 'router'), '10A51D': ('Intel', 'pc'),
    '10A829': ('Cisco', 'ap'), '10A85B': ('Espressif', 'iot'), '10A879': ('Intel', 'pc'), '10ABC9': ('Samsung', 'phone'), '10AC64': ('Huawei', 'router'), '10AE60': ('Amazon', 'tv'),
    '10B1F8': ('Huawei', 'router'), '10B3C6': ('Cisco', 'ap'), '10B3D5': ('Cisco', 'ap'), '10B3D6': ('Cisco', 'ap'), '10B41D': ('Espressif', 'iot'), '10B588': ('Apple', 'phone'),
    '10B9C4': ('Apple', 'phone'), '10BC36': ('Huawei', 'router'), '10BD18': ('Cisco', 'ap'), '10BD3A': ('Apple', 'phone'), '10BDA3': ('Espressif', 'iot'), '10BEF5': ('D-Link', 'router'),
    '10BF48': ('ASUSTek', 'pc'), '10BF67': ('Amazon', 'tv'), '10C172': ('Huawei', 'router'), '10C197': ('Xiaomi', 'phone'), '10C37B': ('ASUSTek', 'pc'), '10C3AB': ('Huawei', 'router'),
    '10C595': ('Lenovo', 'pc'), '10C61F': ('Huawei', 'router'), '10C735': ('Microsoft', 'pc'), '10CD54': ('Huawei', 'router'), '10CE02': ('Amazon', 'tv'), '10CEE9': ('Apple', 'phone'),
    '10CF0F': ('Apple', 'phone'), '10D0AB': ('ZTE', 'router'), '10D38A': ('Samsung', 'phone'), '10D542': ('Samsung', 'phone'), '10D561': ('Tuya', 'iot'), '10D9A2': ('Google', 'phone'),
    '10DA43': ('Netgear', 'router'), '10DA49': ('Huawei', 'router'), '10DA63': ('Apple', 'phone'), '10DDB1': ('Apple', 'phone'), '10E2C9': ('Apple', 'phone'), '10E376': ('Cisco', 'ap'),
    '10E4C2': ('Samsung', 'phone'), '10E676': ('Cisco', 'ap'), '10E7C6': ('HP', 'pc'), '10E953': ('Huawei', 'router'), '10EA59': ('Cisco', 'ap'), '10EC81': ('Samsung', 'phone'),
    '10F005': ('Intel', 'pc'), '10F1F2': ('LG', 'tv'), '10F311': ('Cisco', 'ap'), '10F605': ('Realme', 'phone'), '10F60A': ('Intel', 'pc'), '10F920': ('Cisco', 'ap'),
    '10F96F': ('LG', 'tv'), '10FC33': ('Huawei', 'router'), '10FEED': ('TP-Link', 'router'), '14007D': ('ZTE', 'router'), '140152': ('Samsung', 'phone'), '1402EC': ('HP', 'pc'),
    '140338': ('Huawei', 'router'), '140498': ('Apple', 'phone'), '140589': ('Motorola', 'phone'), '140808': ('Espressif', 'iot'), '1409B4': ('ZTE', 'router'), '1409DC': ('Huawei', 'router'),
    '140AC5': ('Amazon', 'tv'), '140B9E': ('Samsung', 'phone'), '14109F': ('Apple', 'phone'), '1413FB': ('Huawei', 'router'), '14147D': ('Apple', 'phone'), '14169D': ('Cisco', 'ap'),
    '141877': ('Dell', 'pc'), '1418C3': ('Intel', 'pc'), '141923': ('Cisco', 'ap'), '141A97': ('Apple', 'phone'), '141AA3': ('Motorola', 'phone'), '141BA0': ('Apple', 'phone'),
    '141F78': ('Samsung', 'phone'), '142004': ('ZTE', 'router'), '14205E': ('Apple', 'phone'), '14223B': ('Google', 'phone'), '14230A': ('Huawei', 'router'), '142876': ('Apple', 'phone'),
    '142B2F': ('Espressif', 'iot'), '142D4D': ('Apple', 'phone'), '143004': ('Huawei', 'router'), '1430C6': ('Motorola', 'phone'), '1432D1': ('Samsung', 'phone'), '14335C': ('Espressif', 'iot'),
    '1435B7': ('Apple', 'phone'), '1436C6': ('Lenovo', 'pc'), '1438FA': ('Motorola', 'phone'), '143B51': ('Huawei', 'router'), '143CC3': ('Huawei', 'router'), '143EBF': ('ZTE', 'router'),
    '143EC2': ('Intel', 'pc'), '143FA6': ('Sony', 'tv'), '144658': ('Huawei', 'router'), '14472D': ('Oppo', 'phone'), '144920': ('Huawei', 'router'), '1449C5': ('Huawei', 'router'),
    '1449D4': ('Xiaomi', 'phone'), '1449E0': ('Samsung', 'phone'), '144F8A': ('Intel', 'pc'), '145120': ('Huawei', 'router'), '145594': ('Huawei', 'router'), '14563A': ('Huawei', 'router'),
    '14568E': ('Samsung', 'phone'), '14579F': ('Huawei', 'router'), '1458D0': ('HP', 'pc'), '1459C0': ('Netgear', 'router'), '145A05': ('Apple', 'phone'), '145CDA': ('Oppo', 'phone'),
    '145E69': ('Oppo', 'phone'), '145EBC': ('Huawei', 'router'), '145F94': ('Huawei', 'router'), '146080': ('ZTE', 'router'), '1460CB': ('Apple', 'phone'), '146393': ('Espressif', 'iot'),
    '14656A': ('Huawei', 'router'), '146B9A': ('ZTE', 'router'), '14755B': ('Intel', 'pc'), '147590': ('TP-Link', 'router'), '147649': ('HP', 'pc'), '147740': ('Huawei', 'router'),
    '147AE4': ('Apple', 'phone'), '147DDA': ('Apple', 'phone'), '147E19': ('HP', 'pc'), '147FCE': ('Apple', 'phone'), '148473': ('Cisco', 'ap'), '148509': ('Apple', 'phone'),
    '14857F': ('Intel', 'pc'), '148692': ('TP-Link', 'router'), '14876A': ('Apple', 'phone'), '1488E6': ('Apple', 'phone'), '1489CB': ('Huawei', 'router'), '1489FD': ('Samsung', 'phone'),
    '148C4A': ('Huawei', 'router'), '148F79': ('Apple', 'phone'), '148FC6': ('Apple', 'phone'), '14907A': ('Xiaomi', 'phone'), '149138': ('Amazon', 'tv'), '14946C': ('Apple', 'phone'),
    '1495CE': ('Apple', 'phone'), '1496E5': ('Samsung', 'phone'), '149877': ('Apple', 'phone'), '14993E': ('Xiaomi', 'phone'), '1499E2': ('Apple', 'phone'), '149A10': ('Microsoft', 'pc'),
    '149AA3': ('Huawei', 'router'), '149BF3': ('Oppo', 'phone'), '149D09': ('Huawei', 'router'), '149D99': ('Apple', 'phone'), '149ECF': ('Dell', 'pc'), '149F3C': ('Samsung', 'phone'),
    '149F43': ('Cisco', 'ap'), '149FE8': ('Lenovo', 'pc'), '14A0F8': ('Huawei', 'router'), '14A2A0': ('Cisco', 'ap'), '14A32F': ('Huawei', 'router'), '14A364': ('Samsung', 'phone'),
    '14A3B4': ('Huawei', 'router'), '14A51A': ('Huawei', 'router'), '14A6B9': ('Samsung', 'phone'), '14A78B': ('Dahua', 'camera'), '14AB02': ('Huawei', 'router'), '14ABC5': ('Intel', 'pc'),
    '14ABEC': ('HP', 'pc'), '14B31F': ('Dell', 'pc'), '14B484': ('Samsung', 'phone'), '14B653': ('Apple', 'phone'), '14B903': ('Huawei', 'router'), '14B968': ('Huawei', 'router'),
    '14BB6E': ('Samsung', 'phone'), '14BC68': ('Cisco', 'ap'), '14BD61': ('Apple', 'phone'), '14C14E': ('Google', 'phone'), '14C19F': ('Espressif', 'iot'), '14C213': ('Apple', 'phone'),
    '14C697': ('Oppo', 'phone'), '14C88B': ('Apple', 'phone'), '14C913': ('LG', 'tv'), '14CA56': ('ZTE', 'router'), '14CB65': ('Microsoft', 'pc'), '14CC20': ('TP-Link', 'router'),
    '14CF92': ('TP-Link', 'router'), '14D00D': ('Apple', 'phone'), '14D11F': ('Huawei', 'router'), '14D169': ('Huawei', 'router'), '14D19E': ('Apple', 'phone'), '14D1D4': ('Huawei', 'router'),
    '14D55C': ('Apple', 'phone'), '14D64D': ('D-Link', 'router'), '14D864': ('TP-Link', 'router'), '14D881': ('Xiaomi', 'phone'), '14DAB9': ('Huawei', 'router'), '14DAE9': ('ASUSTek', 'pc'),
    '14DDA9': ('ASUSTek', 'pc'), '14DE39': ('Huawei', 'router'), '14E01D': ('Samsung', 'phone'), '14E22A': ('Cisco', 'ap'), '14E6E4': ('TP-Link', 'router'), '14EB08': ('Huawei', 'router'),
    '14EBB6': ('TP-Link', 'router'), '14F287': ('Apple', 'phone'), '14F42A': ('Samsung', 'phone'), '14F65A': ('Xiaomi', 'phone'), '14F6D8': ('Intel', 'pc'), '14FB70': ('Huawei', 'router'),
    '14FEB5': ('Dell', 'pc'), '18002D': ('Sony', 'tv'), '1801F1': ('Xiaomi', 'phone'), '18022D': ('Huawei', 'router'), '180373': ('Dell', 'pc'), '180B1B': ('Amazon', 'tv'),
    '180BD0': ('Huawei', 'router'), '180CAC': ('Canon', 'printer'), '180D2C': ('Intelbras', 'router'), '180F76': ('D-Link', 'router'), '18132D': ('ZTE', 'router'), '1816C9': ('Samsung', 'phone'),
    '1819D6': ('Samsung', 'phone'), '181DEA': ('Intel', 'pc'), '181EB0': ('Samsung', 'phone'), '182012': ('ZTE', 'router'), '182032': ('Apple', 'phone'), '182195': ('Samsung', 'phone'),
    '18227E': ('Samsung', 'phone'), '182649': ('Intel', 'pc'), '182654': ('Samsung', 'phone'), '182666': ('Samsung', 'phone'), '182A57': ('Huawei', 'router'), '182A7B': ('Nintendo', 'console'),
    '1831BF': ('ASUSTek', 'pc'), '1832DE': ('Apple', 'phone'), '183386': ('Huawei', 'router'), '18339D': ('Cisco', 'ap'), '183451': ('Apple', 'phone'), '183A2D': ('Samsung', 'phone'),
    '183CB7': ('Huawei', 'router'), '183D5E': ('Huawei', 'router'), '183DA2': ('Intel', 'pc'), '183EEF': ('Apple', 'phone'), '183F47': ('Samsung', 'phone'), '183F70': ('Apple', 'phone'),
    '1844E6': ('ZTE', 'router'), '184617': ('Samsung', 'phone'), '1848BE': ('Amazon', 'tv'), '184A53': ('Apple', 'phone'), '184E16': ('Samsung', 'phone'), '184ECB': ('Samsung', 'phone'),
    '1854CF': ('Samsung', 'phone'), '18550F': ('Cisco', 'ap'), '1855E3': ('Apple', 'phone'), '185644': ('Huawei', 'router'), '185680': ('Intel', 'pc'), '1856C3': ('Apple', 'phone'),
    '185933': ('Cisco', 'ap'), '185936': ('Xiaomi', 'phone'), '1859F5': ('Cisco', 'ap'), '185A58': ('Dell', 'pc'), '185BB3': ('Samsung', 'phone'), '185E0B': ('ZTE', 'router'),
    '185E0F': ('Intel', 'pc'), '185F27': ('Motorola', 'phone'), '186024': ('HP', 'pc'), '186472': ('HP', 'pc'), '186590': ('Apple', 'phone'), '1866DA': ('Dell', 'pc'),
    '1867B0': ('Samsung', 'phone'), '18686A': ('ZTE', 'router'), '1868CB': ('Hikvision', 'camera'), '186945': ('TP-Link', 'router'), '1869D4': ('Samsung', 'phone'), '1869D8': ('Tuya', 'iot'),
    '186FA7': ('Tenda', 'router'), '18703B': ('Huawei', 'router'), '18742E': ('Amazon', 'tv'), '1879FD': ('ZTE', 'router'), '187A3B': ('HP', 'pc'), '187EB9': ('Apple', 'phone'),
    '188025': ('Hikvision', 'camera'), '188090': ('Cisco', 'ap'), '18810E': ('Apple', 'phone'), '188331': ('Samsung', 'phone'), '188740': ('Xiaomi', 'phone'), '18895B': ('Samsung', 'phone'),
    '188B0E': ('Espressif', 'iot'), '188B45': ('Cisco', 'ap'), '188B9D': ('Cisco', 'ap'), '189341': ('Intel', 'pc'), '189C5D': ('Cisco', 'ap'), '189E2C': ('Huawei', 'router'),
    '189EFC': ('Apple', 'phone'), '18A084': ('Apple', 'phone'), '18A6F7': ('TP-Link', 'router'), '18A905': ('HP', 'pc'), '18A99B': ('Dell', 'pc'), '18AA0F': ('Huawei', 'router'),
    '18AB1D': ('Samsung', 'phone'), '18ACC2': ('TCL', 'tv'), '18AF61': ('Apple', 'phone'), '18AF8F': ('Apple', 'phone'), '18B0A4': ('ZTE', 'router'), '18B657': ('Huawei', 'router'),
    '18B83D': ('Samsung', 'phone'), '18B842': ('Apple', 'phone'), '18BB1C': ('Huawei', 'router'), '18BB41': ('Huawei', 'router'), '18BFB3': ('Samsung', 'phone'), '18C007': ('Huawei', 'router'),
    '18C58A': ('Huawei', 'router'), '18CAA7': ('ZTE', 'router'), '18CC18': ('Intel', 'pc'), '18CE94': ('Samsung', 'phone'), '18CF24': ('Huawei', 'router'), '18D0C5': ('Oppo', 'phone'),
    '18D276': ('Huawei', 'router'), '18D3CF': ('HP', 'pc'), '18D6C7': ('TP-Link', 'router'), '18D6DD': ('Huawei', 'router'), '18D717': ('Oppo', 'phone'), '18D98F': ('Huawei', 'router'),
    '18DB88': ('HP', 'pc'), '18DBF2': ('Dell', 'pc'), '18DE50': ('Tuya', 'iot'), '18DED7': ('Huawei', 'router'), '18E2C2': ('Samsung', 'phone'), '18E4F3': ('Cisco', 'ap'),
    '18E671': ('Apple', 'phone'), '18E728': ('Cisco', 'ap'), '18E7B0': ('Apple', 'phone'), '18E7F4': ('Apple', 'phone'), '18E829': ('Ubiquiti', 'ap'), '18E91D': ('Huawei', 'router'),
    '18EE69': ('Apple', 'phone'), '18EF63': ('Cisco', 'ap'), '18F0E4': ('Xiaomi', 'phone'), '18F1D8': ('Apple', 'phone'), '18F22C': ('TP-Link', 'router'), '18F643': ('Apple', 'phone'),
    '18F935': ('Cisco', 'ap'), '18FAB7': ('Apple', 'phone'), '18FB7B': ('Dell', 'pc'), '18FE34': ('Espressif', 'iot'), '18FF0F': ('Intel', 'pc'), '1C0219': ('Oppo', 'phone'),
    '1C0B8B': ('Ubiquiti', 'ap'), '1C0D7D': ('Apple', 'phone'), '1C0EAF': ('Huawei', 'router'), '1C0EC2': ('Apple', 'phone'), '1C12B0': ('Amazon', 'tv'), '1C1386': ('Huawei', 'router'),
    '1C13FA': ('Huawei', 'router'), '1C151F': ('Huawei', 'router'), '1C17D3': ('Cisco', 'ap'), '1C1AC0': ('Apple', 'phone'), '1C1ADF': ('Microsoft', 'pc'), '1C1BB5': ('Intel', 'pc'),
    '1C1D67': ('Huawei', 'router'), '1C1D86': ('Cisco', 'ap'), '1C1DD3': ('Apple', 'phone'), '1C1FF1': ('Huawei', 'router'), '1C20DB': ('Huawei', 'router'), '1C2226': ('Cisco', 'ap'),
    '1C232C': ('Samsung', 'phone'), '1C2575': ('Xiaomi', 'phone'), '1C2704': ('ZTE', 'router'), '1C28AF': ('HP', 'pc'), '1C2904': ('Espressif', 'iot'), '1C2AB0': ('Xiaomi', 'phone'),
    '1C3003': ('HP', 'pc'), '1C32AC': ('Huawei', 'router'), '1C3576': ('Samsung', 'phone'), '1C36BB': ('Apple', 'phone'), '1C3ADE': ('Samsung', 'phone'), '1C3BF3': ('TP-Link', 'router'),
    '1C3C78': ('Apple', 'phone'), '1C3CD4': ('Huawei', 'router'), '1C3D2F': ('Huawei', 'router'), '1C4024': ('Dell', 'pc'), '1C427D': ('Oppo', 'phone'), '1C42C2': ('Huawei', 'router'),
    '1C4363': ('Huawei', 'router'), '1C4419': ('TP-Link', 'router'), '1C4586': ('Nintendo', 'console'), '1C472F': ('Huawei', 'router'), '1C48CE': ('Oppo', 'phone'), '1C4D66': ('Amazon', 'tv'),
    '1C4D70': ('Intel', 'pc'), '1C53F9': ('Google', 'phone'), '1C56FE': ('Motorola', 'phone'), '1C57DC': ('Apple', 'phone'), '1C599B': ('Huawei', 'router'), '1C5A3E': ('Samsung', 'phone'),
    '1C5A6B': ('Philips', 'tv'), '1C5CF2': ('Apple', 'phone'), '1C5F2B': ('D-Link', 'router'), '1C61B4': ('TP-Link', 'router'), '1C61BF': ('Apple', 'phone'), '1C627E': ('Huawei', 'router'),
    '1C62B8': ('Samsung', 'phone'), '1C6465': ('Espressif', 'iot'), '1C64F0': ('Motorola', 'phone'), '1C66AA': ('Samsung', 'phone'), '1C674A': ('ZTE', 'router'), '1C6758': ('Huawei', 'router'),
    '1C6920': ('Espressif', 'iot'), '1C6A1B': ('Ubiquiti', 'ap'), '1C6A76': ('Apple', 'phone'), '1C6A7A': ('Cisco', 'ap'), '1C7055': ('Huawei', 'router'), '1C7125': ('Apple', 'phone'),
    '1C721D': ('Dell', 'pc'), '1C73E2': ('Huawei', 'router'), '1C76F2': ('Samsung', 'phone'), '1C7754': ('Apple', 'phone'), '1C77F6': ('Oppo', 'phone'), '1C7B21': ('Sony', 'tv'),
    '1C7EE5': ('D-Link', 'router'), '1C7F2C': ('Huawei', 'router'), '1C84A6': ('Cisco', 'ap'), '1C8682': ('Apple', 'phone'), '1C869A': ('Samsung', 'phone'), '1C872C': ('ASUSTek', 'pc'),
    '1C8B84': ('Espressif', 'iot'), '1C8BEF': ('Xiaomi', 'phone'), '1C8E2A': ('Apple', 'phone'), '1C8E5C': ('Huawei', 'router'), '1C8F0C': ('Microsoft', 'pc'), '1C8F57': ('Espressif', 'iot'),
    '1C90FF': ('Tuya', 'iot'), '1C9148': ('Apple', 'phone'), '1C9180': ('Apple', 'phone'), '1C93C4': ('Amazon', 'tv'), '1C98EC': ('HP', 'pc'), '1C9957': ('Intel', 'pc'),
    '1C99DB': ('Huawei', 'router'), '1C9DC2': ('Espressif', 'iot'), '1C9E46': ('Apple', 'phone'), '1CA681': ('Huawei', 'router'), '1CAA07': ('Cisco', 'ap'), '1CABA7': ('Apple', 'phone'),
    '1CAECB': ('Huawei', 'router'), '1CAF05': ('Samsung', 'phone'), '1CAF4A': ('Samsung', 'phone'), '1CAFF7': ('D-Link', 'router'), '1CB3C9': ('Apple', 'phone'), '1CB46C': ('Huawei', 'router'),
    '1CB72C': ('ASUSTek', 'pc'), '1CB796': ('Huawei', 'router'), '1CBDB9': ('D-Link', 'router'), '1CC10C': ('Intel', 'pc'), '1CC1DE': ('HP', 'pc'), '1CC3AB': ('Espressif', 'iot'),
    '1CC3EB': ('Oppo', 'phone'), '1CCCD6': ('Xiaomi', 'phone'), '1CD107': ('Realme', 'phone'), '1CD1E0': ('Cisco', 'ap'), '1CDBD4': ('Espressif', 'iot'), '1CDDEA': ('Oppo', 'phone'),
    '1CDEA7': ('Cisco', 'ap'), '1CDF0F': ('Cisco', 'ap'), '1CE209': ('Apple', 'phone'), '1CE4CB': ('Espressif', 'iot'), '1CE504': ('Huawei', 'router'), '1CE57F': ('Samsung', 'phone'),
    '1CE587': ('Cisco', 'ap'), '1CE61D': ('Samsung', 'phone'), '1CE62B': ('Apple', 'phone'), '1CE639': ('Huawei', 'router'), '1CE6AD': ('Huawei', 'router'), '1CE6C7': ('Cisco', 'ap'),
    '1CE85D': ('Cisco', 'ap'), '1CEAAC': ('Xiaomi', 'phone'), '1CF29A': ('Google', 'phone'), '1CF3A3': ('TP-Link', 'router'), '1CF42B': ('Huawei', 'router'), '1CF64C': ('Apple', 'phone'),
    '1CF8D0': ('Samsung', 'phone'), '1CF9D5': ('Apple', 'phone'), '1CFA68': ('TP-Link', 'router'), '1CFC17': ('Cisco', 'ap'), '1CFC2A': ('Huawei', 'router'), '1CFE2B': ('Amazon', 'tv'),
    '1CFFAD': ('Huawei', 'router'), '20040F': ('Dell', 'pc'), '200484': ('Apple', 'phone'), '200889': ('ZTE', 'router'), '2008ED': ('Huawei', 'router'), '200BC5': ('Cisco', 'ap'),
    '200BC7': ('Huawei', 'router'), '200BCF': ('Nintendo', 'console'), '200CC8': ('Netgear', 'router'), '200E2B': ('Apple', 'phone'), '20108A': ('ZTE', 'router'), '2010B1': ('Amazon', 'tv'),
    '2013E0': ('Samsung', 'phone'), '2014C4': ('Huawei', 'router'), '201582': ('Apple', 'phone'), '2015DE': ('Samsung', 'phone'), '201642': ('Microsoft', 'pc'), '2016B9': ('Intel', 'pc'),
    '201742': ('LG', 'tv'), '201A94': ('Apple', 'phone'), '201C3A': ('Nintendo', 'console'), '201E1D': ('Huawei', 'router'), '201E88': ('Intel', 'pc'), '201F3B': ('Google', 'phone'),
    '202051': ('ZTE', 'router'), '2021A5': ('LG', 'tv'), '202351': ('TP-Link', 'router'), '202565': ('Espressif', 'iot'), '2025CC': ('Xiaomi', 'phone'), '202680': ('Samsung', 'phone'),
    '20283E': ('Huawei', 'router'), '202BC1': ('Huawei', 'router'), '202C05': ('Dahua', 'camera'), '202D07': ('Samsung', 'phone'), '202DF6': ('Apple', 'phone'), '20326C': ('Samsung', 'phone'),
    '2032C6': ('Apple', 'phone'), '203389': ('Google', 'phone'), '203462': ('Xiaomi', 'phone'), '2034FB': ('Xiaomi', 'phone'), '203626': ('TP-Link', 'router'), '2036D0': ('Motorola', 'phone'),
    '203706': ('Cisco', 'ap'), '2037A5': ('Apple', 'phone'), '203A07': ('Cisco', 'ap'), '203A43': ('Intel', 'pc'), '203AEB': ('ZTE', 'router'), '203B34': ('Xiaomi', 'phone'),
    '203B67': ('Samsung', 'phone'), '203CAE': ('Apple', 'phone'), '203DB2': ('Huawei', 'router'), '2043A8': ('Espressif', 'iot'), '20463A': ('Apple', 'phone'), '204747': ('Dell', 'pc'),
    '2047DA': ('Xiaomi', 'phone'), '204C03': ('HP', 'pc'), '204C9E': ('Cisco', 'ap'), '204E7F': ('Netgear', 'router'), '20500D': ('Espressif', 'iot'), '20521D': ('Apple', 'phone'),
    '205383': ('Huawei', 'router'), '205476': ('Sony', 'tv'), '2054FA': ('Huawei', 'router'), '205531': ('Samsung', 'phone'), '205A1D': ('ZTE', 'router'), '205E64': ('Huawei', 'router'),
    '205EF7': ('Samsung', 'phone'), '206274': ('Microsoft', 'pc'), '206432': ('Samsung', 'phone'), '2064CB': ('Oppo', 'phone'), '20658E': ('Huawei', 'router'), '20677C': ('HP', 'pc'),
    '206980': ('Apple', 'phone'), '206BE7': ('TP-Link', 'router'), '206BF4': ('Huawei', 'router'), '206D9A': ('Oppo', 'phone'), '206E9C': ('Samsung', 'phone'), '206EF1': ('Espressif', 'iot'),
    '2072A9': ('Xiaomi', 'phone'), '20768F': ('Apple', 'phone'), '207693': ('Lenovo', 'pc'), '2078CD': ('Apple', 'phone'), '2078F0': ('Apple', 'phone'), '207918': ('Intel', 'pc'),
    '207D74': ('Apple', 'phone'), '20826A': ('Oppo', 'phone'), '2082C0': ('Xiaomi', 'phone'), '20845F': ('Apple', 'phone'), '2087EC': ('Huawei', 'router'), '208810': ('Dell', 'pc'),
    '208986': ('ZTE', 'router'), '208C0A': ('Apple', 'phone'), '208C86': ('Huawei', 'router'), '2091DF': ('Apple', 'phone'), '209952': ('Xiaomi', 'phone'), '209BA9': ('Espressif', 'iot'),
    '209BCD': ('Apple', 'phone'), '209BDD': ('Huawei', 'router'), '209CB4': ('HP', 'pc'), '20A171': ('Amazon', 'tv'), '20A200': ('Huawei', 'router'), '20A2E4': ('Apple', 'phone'),
    '20A5CB': ('Apple', 'phone'), '20A60C': ('Xiaomi', 'phone'), '20A680': ('Huawei', 'router'), '20A6CD': ('HP', 'pc'), '20A766': ('Huawei', 'router'), '20A8BF': ('Huawei', 'router'),
    '20A99B': ('Microsoft', 'pc'), '20AA4B': ('Cisco', 'ap'), '20AB37': ('Apple', 'phone'), '20AB48': ('Huawei', 'router'), '20AB53': ('Motorola', 'phone'), '20AEB6': ('Huawei', 'router'),
    '20B868': ('Motorola', 'phone'), '20BBBC': ('Ezviz', 'camera'), '20BBC0': ('Cisco', 'ap'), '20BD1D': ('Intel', 'pc'), '20BEB8': ('Amazon', 'tv'), '20C19B': ('Intel', 'pc'),
    '20C2B0': ('Huawei', 'router'), '20C9D0': ('Apple', 'phone'), '20CC27': ('Cisco', 'ap'), '20CC73': ('Samsung', 'phone'), '20CD6E': ('Realme', 'phone'), '20CF30': ('ASUSTek', 'pc'),
    '20CFAE': ('Cisco', 'ap'), '20D390': ('Samsung', 'phone'), '20D476': ('Amazon', 'tv'), '20D5BF': ('Samsung', 'phone'), '20D5C2': ('Espressif', 'iot'), '20DA22': ('Huawei', 'router'),
    '20DBAB': ('Samsung', 'phone'), '20DBEA': ('Cisco', 'ap'), '20DCE6': ('TP-Link', 'router'), '20DCFD': ('Huawei', 'router'), '20DF73': ('Huawei', 'router'), '20DFB9': ('Google', 'phone'),
    '20E15D': ('TP-Link', 'router'), '20E2A8': ('Apple', 'phone'), '20E525': ('Huawei', 'router'), '20E52A': ('Netgear', 'router'), '20E5A4': ('Espressif', 'iot'), '20E7C8': ('Espressif', 'iot'),
    '20E874': ('Apple', 'phone'), '20E882': ('ZTE', 'router'), '20EE28': ('Apple', 'phone'), '20EFBD': ('Roku', 'tv'), '20F094': ('Google', 'phone'), '20F120': ('Cisco', 'ap'),
    '20F17C': ('Huawei', 'router'), '20F1B2': ('Tuya', 'iot'), '20F307': ('ZTE', 'router'), '20F3A3': ('Huawei', 'router'), '20F478': ('Xiaomi', 'phone'), '20F4D4': ('Apple', 'phone'),
    '20FA85': ('Apple', 'phone'), '20FE00': ('Amazon', 'tv'), '20FF0C': ('Huawei', 'router'), '2400BA': ('Huawei', 'router'), '24016F': ('Huawei', 'router'), '2401C7': ('Cisco', 'ap'),
    '240588': ('Google', 'phone'), '2406AA': ('Oppo', 'phone'), '240935': ('Samsung', 'phone'), '240995': ('Huawei', 'router'), '240A3F': ('Samsung', 'phone'), '240AC4': ('Espressif', 'iot'),
    '240F9B': ('Hikvision', 'camera'), '241145': ('Xiaomi', 'phone'), '241153': ('Samsung', 'phone'), '241551': ('Huawei', 'router'), '24161B': ('Cisco', 'ap'), '24166D': ('Huawei', 'router'),
    '24169D': ('Cisco', 'ap'), '24181D': ('Samsung', 'phone'), '241AE6': ('Huawei', 'router'), '241B7A': ('Apple', 'phone'), '241EEB': ('Apple', 'phone'), '241FA0': ('Huawei', 'router'),
    '241FBE': ('Xiaomi', 'phone'), '2421AB': ('Sony', 'tv'), '24240E': ('Apple', 'phone'), '2424B7': ('Samsung', 'phone'), '2426D6': ('Huawei', 'router'), '2427E5': ('Huawei', 'router'),
    '2428FD': ('Hikvision', 'camera'), '242934': ('Google', 'phone'), '2429B0': ('Huawei', 'router'), '242A04': ('Cisco', 'ap'), '242AEA': ('Apple', 'phone'), '242E02': ('Huawei', 'router'),
    '242FD0': ('TP-Link', 'router'), '2430F8': ('Huawei', 'router'), '243154': ('Huawei', 'router'), '2432AE': ('Hikvision', 'camera'), '2436DA': ('Cisco', 'ap'), '24374C': ('Cisco', 'ap'),
    '243FAA': ('Huawei', 'router'), '24418C': ('Intel', 'pc'), '244427': ('Huawei', 'router'), '24456B': ('Huawei', 'router'), '2446C8': ('Motorola', 'phone'), '2446E4': ('Huawei', 'router'),
    '244845': ('Hikvision', 'camera'), '244885': ('Huawei', 'router'), '244B03': ('Samsung', 'phone'), '244B81': ('Samsung', 'phone'), '244BF1': ('Huawei', 'router'), '244BFE': ('ASUSTek', 'pc'),
    '244C07': ('Huawei', 'router'), '244CAB': ('Espressif', 'iot'), '244CE3': ('Amazon', 'tv'), '24526A': ('Dahua', 'camera'), '2453ED': ('Dell', 'pc'), '24559A': ('Apple', 'phone'),
    '24586E': ('ZTE', 'router'), '24587C': ('Espressif', 'iot'), '245A4C': ('Ubiquiti', 'ap'), '245A5F': ('TP-Link', 'router'), '245AB5': ('Samsung', 'phone'), '245BA7': ('Apple', 'phone'),
    '245CC5': ('Huawei', 'router'), '245E48': ('Apple', 'phone'), '245F9F': ('Huawei', 'router'), '246078': ('Huawei', 'router'), '2460B3': ('Samsung', 'phone'), '2462AB': ('Espressif', 'iot'),
    '2462C6': ('Huawei', 'router'), '2462CE': ('HP', 'pc'), '246477': ('Xiaomi', 'phone'), '24649F': ('Huawei', 'router'), '246800': ('Samsung', 'phone'), '2468B0': ('Samsung', 'phone'),
    '246968': ('TP-Link', 'router'), '2469A5': ('Huawei', 'router'), '246C60': ('Huawei', 'router'), '246C84': ('Cisco', 'ap'), '246D10': ('Apple', 'phone'), '246E96': ('Dell', 'pc'),
    '246F28': ('Espressif', 'iot'), '246F8C': ('Huawei', 'router'), '247121': ('Cisco', 'ap'), '247152': ('Dell', 'pc'), '24753A': ('Oppo', 'phone'), '2475B3': ('Oppo', 'phone'),
    '2475FC': ('ZTE', 'router'), '247645': ('Huawei', 'router'), '24767D': ('Cisco', 'ap'), '247703': ('Intel', 'pc'), '247755': ('Huawei', 'router'), '2479F3': ('Oppo', 'phone'),
    '247E12': ('Cisco', 'ap'), '247E51': ('ZTE', 'router'), '247F3C': ('Huawei', 'router'), '24813B': ('Cisco', 'ap'), '2481C7': ('Huawei', 'router'), '2491BB': ('Huawei', 'router'),
    '24920E': ('Samsung', 'phone'), '24952F': ('Google', 'phone'), '249745': ('Huawei', 'router'), '249EAB': ('Huawei', 'router'), '24A074': ('Apple', 'phone'), '24A160': ('Espressif', 'iot'),
    '24A2E1': ('Apple', 'phone'), '24A43C': ('Ubiquiti', 'ap'), '24A452': ('Samsung', 'phone'), '24A487': ('Huawei', 'router'), '24A52C': ('Huawei', 'router'), '24A65E': ('ZTE', 'router'),
    '24A799': ('Huawei', 'router'), '24AB81': ('Apple', 'phone'), '24B105': ('Hikvision', 'camera'), '24B2DE': ('Espressif', 'iot'), '24B339': ('Apple', 'phone'), '24B5B9': ('Motorola', 'phone'),
    '24B657': ('Cisco', 'ap'), '24B6FD': ('Dell', 'pc'), '24BA23': ('Cisco', 'ap'), '24BCF8': ('Huawei', 'router'), '24BE05': ('HP', 'pc'), '24C013': ('ZTE', 'router'),
    '24C42F': ('Philips', 'tv'), '24C44A': ('ZTE', 'router'), '24C613': ('Samsung', 'phone'), '24C696': ('Samsung', 'phone'), '24CE33': ('Amazon', 'tv'), '24CF24': ('Xiaomi', 'phone'),
    '24D0DF': ('Apple', 'phone'), '24D337': ('Xiaomi', 'phone'), '24D3F2': ('ZTE', 'router'), '24D53B': ('Motorola', 'phone'), '24D5E4': ('Cisco', 'ap'), '24D79C': ('Cisco', 'ap'),
    '24D7EB': ('Espressif', 'iot'), '24DA33': ('Huawei', 'router'), '24DA9B': ('Motorola', 'phone'), '24DBAC': ('Huawei', 'router'), '24DBED': ('Samsung', 'phone'), '24DCC3': ('Espressif', 'iot'),
    '24DEC6': ('HP', 'pc'), '24DEEB': ('Huawei', 'router'), '24DF6A': ('Huawei', 'router'), '24E29D': ('Huawei', 'router'), '24E314': ('Apple', 'phone'), '24E50F': ('Google', 'phone'),
    '24E5AA': ('Philips', 'tv'), '24E9B3': ('Cisco', 'ap'), '24E9CA': ('Huawei', 'router'), '24EA9B': ('Huawei', 'router'), '24EB16': ('Intel', 'pc'), '24EBED': ('Huawei', 'router'),
    '24EC4A': ('Espressif', 'iot'), '24EE9A': ('Intel', 'pc'), '24F094': ('Apple', 'phone'), '24F0D3': ('Samsung', 'phone'), '24F27F': ('HP', 'pc'), '24F40A': ('Samsung', 'phone'),
    '24F5AA': ('Samsung', 'phone'), '24F603': ('Huawei', 'router'), '24F677': ('Apple', 'phone'), '24FB65': ('Huawei', 'router'), '24FCE5': ('Samsung', 'phone'), '24FD0D': ('Intelbras', 'router'),
    '2800AF': ('Dell', 'pc'), '28011C': ('ZTE', 'router'), '28022E': ('Apple', 'phone'), '280244': ('Apple', 'phone'), '2802D8': ('Samsung', 'phone'), '2805A5': ('Espressif', 'iot'),
    '280708': ('Samsung', 'phone'), '280B5C': ('Apple', 'phone'), '280C50': ('Intel', 'pc'), '280DFC': ('Sony', 'tv'), '28107B': ('D-Link', 'router'), '2811A8': ('Intel', 'pc'),
    '2811EC': ('Huawei', 'router'), '2812D0': ('Motorola', 'phone'), '28167F': ('Xiaomi', 'phone'), '2816A8': ('Microsoft', 'pc'), '2816AD': ('Intel', 'pc'), '281709': ('Huawei', 'router'),
    '281878': ('Microsoft', 'pc'), '281DFB': ('Huawei', 'router'), '28221E': ('Huawei', 'router'), '2824C9': ('Amazon', 'tv'), '2827BF': ('Samsung', 'phone'), '282B96': ('Huawei', 'router'),
    '282CB2': ('TP-Link', 'router'), '282CC4': ('Huawei', 'router'), '282D7F': ('Apple', 'phone'), '283152': ('Huawei', 'router'), '2831F8': ('Huawei', 'router'), '283334': ('Huawei', 'router'),
    '2834A2': ('Cisco', 'ap'), '2834FF': ('Apple', 'phone'), '28353A': ('Huawei', 'router'), '2836F0': ('Huawei', 'router'), '28372F': ('Espressif', 'iot'), '283737': ('Apple', 'phone'),
    '28395E': ('Samsung', 'phone'), '283B82': ('D-Link', 'router'), '283CE4': ('Huawei', 'router'), '283DC2': ('Samsung', 'phone'), '283F69': ('Sony', 'tv'), '2840DD': ('Sony', 'tv'),
    '2841C6': ('Huawei', 'router'), '2841EC': ('Huawei', 'router'), '2845AC': ('Huawei', 'router'), '2848E7': ('Huawei', 'router'), '2849E9': ('Apple', 'phone'), '284B54': ('Apple', 'phone'),
    '284D7D': ('ZTE', 'router'), '284E44': ('Huawei', 'router'), '285261': ('Cisco', 'ap'), '28534E': ('Huawei', 'router'), '285471': ('Huawei', 'router'), '28562F': ('Espressif', 'iot'),
    '28575D': ('Apple', 'phone'), '2857BE': ('Hikvision', 'camera'), '285923': ('Xiaomi', 'phone'), '285AEB': ('Apple', 'phone'), '285FDB': ('Huawei', 'router'), '2864B0': ('Huawei', 'router'),
    '2868D2': ('Huawei', 'router'), '286AB8': ('Apple', 'phone'), '286ABA': ('Apple', 'phone'), '286B35': ('Intel', 'pc'), '286B5C': ('Cisco', 'ap'), '286C07': ('Xiaomi', 'phone'),
    '286ED4': ('Huawei', 'router'), '286F7F': ('Cisco', 'ap'), '28704E': ('Ubiquiti', 'ap'), '2872C6': ('Samsung', 'phone'), '2873F6': ('Amazon', 'tv'), '287777': ('ZTE', 'router'),
    '2877F1': ('Apple', 'phone'), '287AB4': ('Huawei', 'router'), '287B09': ('ZTE', 'router'), '287FCF': ('Intel', 'pc'), '288023': ('HP', 'pc'), '288088': ('Netgear', 'router'),
    '28808A': ('Huawei', 'router'), '288335': ('Samsung', 'phone'), '2883C9': ('Apple', 'phone'), '288485': ('Espressif', 'iot'), '2887BA': ('TP-Link', 'router'), '288CB8': ('ZTE', 'router'),
    '288EEC': ('Apple', 'phone'), '288FF6': ('Apple', 'phone'), '289104': ('TP-Link', 'router'), '289200': ('Intel', 'pc'), '28924A': ('HP', 'pc'), '2893FE': ('Cisco', 'ap'),
    '289401': ('Netgear', 'router'), '28940F': ('Cisco', 'ap'), '289529': ('Intel', 'pc'), '2896B0': ('Huawei', 'router'), '28987B': ('Samsung', 'phone'), '289E97': ('Huawei', 'router'),
    '289F04': ('Samsung', 'phone'), '28A02B': ('Apple', 'phone'), '28A06B': ('Intel', 'pc'), '28A44A': ('Intel', 'pc'), '28A6DB': ('Huawei', 'router'), '28A9AE': ('Huawei', 'router'),
    '28AC9E': ('Cisco', 'ap'), '28AF21': ('ZTE', 'router'), '28AF42': ('Samsung', 'phone'), '28AFFD': ('Cisco', 'ap'), '28B2BD': ('Intel', 'pc'), '28B448': ('Huawei', 'router'),
    '28B591': ('Cisco', 'ap'), '28BAB5': ('Samsung', 'phone'), '28BD89': ('Google', 'phone'), '28C039': ('Huawei', 'router'), '28C1A0': ('Apple', 'phone'), '28C21F': ('Samsung', 'phone'),
    '28C538': ('Apple', 'phone'), '28C5D2': ('Intel', 'pc'), '28C63F': ('Intel', 'pc'), '28C68E': ('Netgear', 'router'), '28C709': ('Apple', 'phone'), '28C7CE': ('Cisco', 'ap'),
    '28C825': ('Dell', 'pc'), '28C87C': ('ZTE', 'router'), '28CC01': ('Samsung', 'phone'), '28CDC1': ('Raspberry Pi', 'iot'), '28CF51': ('Nintendo', 'console'), '28CFDA': ('Apple', 'phone'),
    '28CFE9': ('Apple', 'phone'), '28D0EA': ('Intel', 'pc'), '28D127': ('Xiaomi', 'phone'), '28D3EA': ('Huawei', 'router'), '28D5B1': ('Apple', 'phone'), '28D6EC': ('Huawei', 'router'),
    '28DB02': ('ZTE', 'router'), '28DCC3': ('Huawei', 'router'), '28DE1C': ('Samsung', 'phone'), '28DE65': ('HP', 'pc'), '28DEA8': ('ZTE', 'router'), '28DEE5': ('Huawei', 'router'),
    '28DFEB': ('Intel', 'pc'), '28E02C': ('Apple', 'phone'), '28E14C': ('Apple', 'phone'), '28E31F': ('Xiaomi', 'phone'), '28E34E': ('Huawei', 'router'), '28E5B0': ('Huawei', 'router'),
    '28E6A9': ('Samsung', 'phone'), '28E7CF': ('Apple', 'phone'), '28EA0B': ('Microsoft', 'pc'), '28EA2D': ('Apple', 'phone'), '28EC95': ('Apple', 'phone'), '28ED6A': ('Apple', 'phone'),
    '28EE52': ('TP-Link', 'router'), '28EF01': ('Amazon', 'tv'), '28F033': ('Apple', 'phone'), '28F076': ('Apple', 'phone'), '28F10E': ('Dell', 'pc'), '28FBAE': ('Huawei', 'router'),
    '28FF3C': ('Apple', 'phone'), '28FF3E': ('ZTE', 'router'), '2C01B5': ('Cisco', 'ap'), '2C0786': ('Huawei', 'router'), '2C08B4': ('Huawei', 'router'), '2C0B97': ('Xiaomi', 'phone'),
    '2C0BAB': ('Huawei', 'router'), '2C0BE9': ('Cisco', 'ap'), '2C0D27': ('Huawei', 'router'), '2C0DA7': ('Intel', 'pc'), '2C0DCF': ('Xiaomi', 'phone'), '2C0E3D': ('Samsung', 'phone'),
    '2C10C1': ('Nintendo', 'console'), '2C15BF': ('Samsung', 'phone'), '2C15D9': ('Huawei', 'router'), '2C1719': ('Motorola', 'phone'), '2C1809': ('Apple', 'phone'), '2C195C': ('Xiaomi', 'phone'),
    '2C1A01': ('Huawei', 'router'), '2C1A05': ('Cisco', 'ap'), '2C1CF7': ('Apple', 'phone'), '2C1DBB': ('Tuya', 'iot'), '2C1F23': ('Apple', 'phone'), '2C200B': ('Apple', 'phone'),
    '2C2080': ('Huawei', 'router'), '2C233A': ('HP', 'pc'), '2C26C5': ('ZTE', 'router'), '2C2768': ('Huawei', 'router'), '2C27D7': ('HP', 'pc'), '2C2997': ('Microsoft', 'pc'),
    '2C3033': ('Netgear', 'router'), '2C3124': ('Cisco', 'ap'), '2C326A': ('Apple', 'phone'), '2C3311': ('Cisco', 'ap'), '2C3358': ('Intel', 'pc'), '2C3361': ('Apple', 'phone'),
    '2C36F2': ('Huawei', 'router'), '2C36F8': ('Cisco', 'ap'), '2C3A91': ('Huawei', 'router'), '2C3AB1': ('Huawei', 'router'), '2C3AE8': ('Espressif', 'iot'), '2C3ECF': ('Cisco', 'ap'),
    '2C3F0B': ('Cisco', 'ap'), '2C3F38': ('Cisco', 'ap'), '2C4053': ('Samsung', 'phone'), '2C4138': ('HP', 'pc'), '2C4401': ('Samsung', 'phone'), '2C44FD': ('HP', 'pc'),
    '2C4D54': ('ASUSTek', 'pc'), '2C4F52': ('Cisco', 'ap'), '2C52AF': ('Huawei', 'router'), '2C539D': ('Amazon', 'tv'), '2C542D': ('Cisco', 'ap'), '2C5491': ('Microsoft', 'pc'),
    '2C54CF': ('LG', 'tv'), '2C55D3': ('Huawei', 'router'), '2C56DC': ('ASUSTek', 'pc'), '2C5741': ('Cisco', 'ap'), '2C57CE': ('Apple', 'phone'), '2C58E8': ('Huawei', 'router'),
    '2C598A': ('LG', 'tv'), '2C59E5': ('HP', 'pc'), '2C5A0F': ('Cisco', 'ap'), '2C5BB8': ('Oppo', 'phone'), '2C5D34': ('Oppo', 'phone'), '2C61F6': ('Apple', 'phone'),
    '2C63A1': ('Huawei', 'router'), '2C658D': ('Cisco', 'ap'), '2C693E': ('Huawei', 'router'), '2C6DC1': ('Intel', 'pc'), '2C6E85': ('Intel', 'pc'), '2C704F': ('ZTE', 'router'),
    '2C71FF': ('Amazon', 'tv'), '2C73A0': ('Cisco', 'ap'), '2C7600': ('Apple', 'phone'), '2C768A': ('HP', 'pc'), '2C780E': ('Huawei', 'router'), '2C79BE': ('TP-Link', 'router'),
    '2C7BA0': ('Intel', 'pc'), '2C7CF2': ('Apple', 'phone'), '2C81BF': ('Apple', 'phone'), '2C8217': ('Apple', 'phone'), '2C86D2': ('Cisco', 'ap'), '2C8DB1': ('Intel', 'pc'),
    '2C9452': ('Huawei', 'router'), '2C9520': ('Apple', 'phone'), '2C957F': ('ZTE', 'router'), '2C97B1': ('Huawei', 'router'), '2C97ED': ('Sony', 'tv'), '2C9975': ('Samsung', 'phone'),
    '2C9D1E': ('Huawei', 'router'), '2C9E00': ('Sony', 'tv'), '2C9EFC': ('Canon', 'printer'), '2CA042': ('Huawei', 'router'), '2CA2E5': ('Cisco', 'ap'), '2CA59C': ('Hikvision', 'camera'),
    '2CA797': ('Huawei', 'router'), '2CA79E': ('Huawei', 'router'), '2CA7EF': ('OnePlus', 'phone'), '2CA9F0': ('Oppo', 'phone'), '2CAB00': ('Huawei', 'router'), '2CABA4': ('Cisco', 'ap'),
    '2CABEB': ('Cisco', 'ap'), '2CAE2B': ('Samsung', 'phone'), '2CB05D': ('Netgear', 'router'), '2CB43A': ('Apple', 'phone'), '2CB471': ('Tuya', 'iot'), '2CB68F': ('Huawei', 'router'),
    '2CB6C2': ('ZTE', 'router'), '2CB7A1': ('Huawei', 'router'), '2CBABA': ('Samsung', 'phone'), '2CBC87': ('Apple', 'phone'), '2CBCBB': ('Espressif', 'iot'), '2CBE08': ('Apple', 'phone'),
    '2CC253': ('Apple', 'phone'), '2CC546': ('Huawei', 'router'), '2CC8F5': ('Huawei', 'router'), '2CCA16': ('Apple', 'phone'), '2CCC44': ('Sony', 'tv'), '2CCF58': ('Huawei', 'router'),
    '2CCF67': ('Raspberry Pi', 'iot'), '2CD02D': ('Cisco', 'ap'), '2CD066': ('Xiaomi', 'phone'), '2CDA46': ('Samsung', 'phone'), '2CDB07': ('Intel', 'pc'), '2CDF68': ('Apple', 'phone'),
    '2CE032': ('TCL', 'tv'), '2CE2D9': ('Huawei', 'router'), '2CE38E': ('Cisco', 'ap'), '2CE5BD': ('Ubiquiti', 'ap'), '2CEA7F': ('Dell', 'pc'), '2CEAFC': ('Intel', 'pc'),
    '2CEB66': ('Huawei', 'router'), '2CECA6': ('Huawei', 'router'), '2CED89': ('Huawei', 'router'), '2CEDB0': ('Huawei', 'router'), '2CF05D': ('MSI', 'pc'), '2CF06A': ('Huawei', 'router'),
    '2CF0A2': ('Apple', 'phone'), '2CF0EE': ('Apple', 'phone'), '2CF1BB': ('ZTE', 'router'), '2CF295': ('Huawei', 'router'), '2CF432': ('Espressif', 'iot'), '2CF814': ('Cisco', 'ap'),
    '2CF89B': ('Cisco', 'ap'), '2CFC8B': ('Oppo', 'phone'), '2CFDA1': ('ASUSTek', 'pc'), '2CFDAB': ('Motorola', 'phone'), '2CFE4F': ('Xiaomi', 'phone'), '3001AF': ('Cisco', 'ap'),
    '300505': ('Intel', 'pc'), '30055C': ('Brother', 'printer'), '3005C8': ('Huawei', 'router'), '30074D': ('Samsung', 'phone'), '3007EB': ('Xiaomi', 'phone'), '300916': ('Apple', 'phone'),
    '3009C0': ('Motorola', 'phone'), '300C23': ('ZTE', 'router'), '300D43': ('Microsoft', 'pc'), '300E43': ('Apple', 'phone'), '300EB8': ('LG', 'tv'), '3010E4': ('Apple', 'phone'),
    '30169D': ('Mercusys', 'router'), '3017C8': ('Sony', 'tv'), '301966': ('Samsung', 'phone'), '301984': ('Huawei', 'router'), '301ABA': ('Oppo', 'phone'), '301C22': ('HP', 'pc'),
    '301F48': ('ZTE', 'router'), '302432': ('Intel', 'pc'), '30294B': ('Huawei', 'router'), '3030F9': ('Espressif', 'iot'), '3035AD': ('Apple', 'phone'), '3035C5': ('Huawei', 'router'),
    '3037A6': ('Cisco', 'ap'), '3037B3': ('Huawei', 'router'), '303926': ('Sony', 'tv'), '303A64': ('Intel', 'pc'), '303B49': ('Cisco', 'ap'), '303B7C': ('Apple', 'phone'),
    '303EA7': ('Intel', 'pc'), '303FBB': ('HP', 'pc'), '304074': ('ZTE', 'router'), '304240': ('ZTE', 'router'), '304596': ('Huawei', 'router'), '30469A': ('Netgear', 'router'),
    '30487D': ('Tuya', 'iot'), '30499E': ('Huawei', 'router'), '304B07': ('Motorola', 'phone'), '304D1F': ('Amazon', 'tv'), '304E1B': ('Huawei', 'router'), '304F00': ('Oppo', 'phone'),
    '3050CE': ('Xiaomi', 'phone'), '305714': ('Apple', 'phone'), '3058EB': ('ZTE', 'router'), '3059B7': ('Microsoft', 'pc'), '305A3A': ('ASUSTek', 'pc'), '3061A2': ('Huawei', 'router'),
    '306222': ('Samsung', 'phone'), '30636B': ('Apple', 'phone'), '3066D0': ('Huawei', 'router'), '306893': ('TP-Link', 'router'), '306A4F': ('Roku', 'tv'), '306A85': ('Samsung', 'phone'),
    '306DF9': ('Oppo', 'phone'), '307467': ('Samsung', 'phone'), '307496': ('Huawei', 'router'), '307512': ('Sony', 'tv'), '30766F': ('LG', 'tv'), '3076F5': ('Espressif', 'iot'),
    '307A05': ('Huawei', 'router'), '307AD2': ('Apple', 'phone'), '307C4A': ('Huawei', 'router'), '307F10': ('Oppo', 'phone'), '308216': ('Apple', 'phone'), '308398': ('Espressif', 'iot'),
    '3083D2': ('Motorola', 'phone'), '308454': ('Oppo', 'phone'), '3085A9': ('ASUSTek', 'pc'), '308730': ('Huawei', 'router'), '30894A': ('Intel', 'pc'), '3089A6': ('Huawei', 'router'),
    '3089EC': ('Nintendo', 'console'), '308AF7': ('Huawei', 'router'), '308BB2': ('Cisco', 'ap'), '308D99': ('HP', 'pc'), '308DD4': ('Huawei', 'router'), '308ECF': ('Huawei', 'router'),
    '309048': ('Apple', 'phone'), '3090AB': ('Apple', 'phone'), '309610': ('Huawei', 'router'), '30963B': ('Huawei', 'router'), '3096FB': ('Samsung', 'phone'), '309935': ('ZTE', 'router'),
    '309C23': ('MSI', 'pc'), '309E62': ('Huawei', 'router'), '30A033': ('Apple', 'phone'), '30A1FA': ('Huawei', 'router'), '30A2C2': ('Huawei', 'router'), '30A30F': ('Huawei', 'router'),
    '30A7F5': ('Apple', 'phone'), '30A8DB': ('Sony', 'tv'), '30A998': ('Huawei', 'router'), '30AAE4': ('Huawei', 'router'), '30AB6A': ('Samsung', 'phone'), '30AEA4': ('Espressif', 'iot'),
    '30B49E': ('TP-Link', 'router'), '30B4B8': ('LG', 'tv'), '30B5C2': ('TP-Link', 'router'), '30B930': ('ZTE', 'router'), '30BB7D': ('OnePlus', 'phone'), '30C0AE': ('Apple', 'phone'),
    '30C50F': ('Huawei', 'router'), '30C599': ('ASUSTek', 'pc'), '30C6AB': ('ZTE', 'router'), '30C6F7': ('Espressif', 'iot'), '30C7AE': ('Samsung', 'phone'), '30C922': ('Espressif', 'iot'),
    '30C9CC': ('Samsung', 'phone'), '30CBF8': ('Samsung', 'phone'), '30CC21': ('ZTE', 'router'), '30CDA7': ('Samsung', 'phone'), '30D042': ('Dell', 'pc'), '30D17E': ('Huawei', 'router'),
    '30D386': ('ZTE', 'router'), '30D4E2': ('Huawei', 'router'), '30D53E': ('Apple', 'phone'), '30D587': ('Samsung', 'phone'), '30D6C9': ('Samsung', 'phone'), '30D7A1': ('Apple', 'phone'),
    '30D875': ('Apple', 'phone'), '30D9D9': ('Apple', 'phone'), '30DCE7': ('ZTE', 'router'), '30DDAA': ('Dahua', 'camera'), '30DE4B': ('TP-Link', 'router'), '30DE52': ('Samsung', 'phone'),
    '30E044': ('Google', 'phone'), '30E04F': ('Apple', 'phone'), '30E171': ('HP', 'pc'), '30E1F1': ('Intelbras', 'router'), '30E226': ('Apple', 'phone'), '30E37A': ('Intel', 'pc'),
    '30E396': ('Huawei', 'router'), '30E3A4': ('Intel', 'pc'), '30E4D8': ('Huawei', 'router'), '30E4DB': ('Cisco', 'ap'), '30E7BC': ('Oppo', 'phone'), '30E8B9': ('Espressif', 'iot'),
    '30E98E': ('Huawei', 'router'), '30EB15': ('Huawei', 'router'), '30EDA0': ('Espressif', 'iot'), '30F31D': ('ZTE', 'router'), '30F335': ('Huawei', 'router'), '30F65D': ('HP', 'pc'),
    '30F6EF': ('Intel', 'pc'), '30F70D': ('Cisco', 'ap'), '30F7C5': ('Apple', 'phone'), '30F9ED': ('Sony', 'tv'), '30FBB8': ('Huawei', 'router'), '30FC68': ('TP-Link', 'router'),
    '30FCEB': ('LG', 'tv'), '30FD38': ('Google', 'phone'), '30FD65': ('Huawei', 'router'), '30FE6C': ('Apple', 'phone'), '30FEFA': ('Cisco', 'ap'), '30FFFD': ('Huawei', 'router'),
    '3400A3': ('Huawei', 'router'), '340286': ('Intel', 'pc'), '34029C': ('D-Link', 'router'), '340804': ('D-Link', 'router'), '3408BC': ('Apple', 'phone'), '340962': ('Hikvision', 'camera'),
    '340A33': ('D-Link', 'router'), '340A98': ('Huawei', 'router'), '340E22': ('Apple', 'phone'), '3410BE': ('Apple', 'phone'), '3410D0': ('Huawei', 'router'), '341298': ('Apple', 'phone'),
    '3412F9': ('Huawei', 'router'), '3413E8': ('Intel', 'pc'), '34145F': ('Samsung', 'phone'), '34159E': ('Apple', 'phone'), '3417EB': ('Dell', 'pc'), '341B2D': ('Cisco', 'ap'),
    '341CF0': ('Xiaomi', 'phone'), '341E64': ('Huawei', 'router'), '341E6B': ('Huawei', 'router'), '3423BA': ('Samsung', 'phone'), '34243E': ('ZTE', 'router'), '3425BE': ('Amazon', 'tv'),
    '342601': ('Huawei', 'router'), '342840': ('Apple', 'phone'), '342912': ('Huawei', 'router'), '342B6E': ('Apple', 'phone'), '342D0D': ('Samsung', 'phone'), '342D0F': ('ZTE', 'router'),
    '342EB6': ('Huawei', 'router'), '342EB7': ('Intel', 'pc'), '342FBD': ('Nintendo', 'console'), '343111': ('Samsung', 'phone'), '34318F': ('Apple', 'phone'), '343638': ('Huawei', 'router'),
    '34363B': ('Apple', 'phone'), '343654': ('ZTE', 'router'), '343759': ('ZTE', 'router'), '343916': ('Google', 'phone'), '343932': ('Xiaomi', 'phone'), '343A20': ('HP', 'pc'),
    '343DA9': ('Huawei', 'router'), '34415D': ('Intel', 'pc'), '344262': ('Apple', 'phone'), '3446EC': ('Huawei', 'router'), '34479A': ('Oppo', 'phone'), '3448ED': ('Dell', 'pc'),
    '344A1B': ('ZTE', 'router'), '344B50': ('ZTE', 'router'), '344DEA': ('ZTE', 'router'), '344DF7': ('LG', 'tv'), '344EE2': ('Huawei', 'router'), '345180': ('TCL', 'tv'),
    '345184': ('Huawei', 'router'), '3451C9': ('Apple', 'phone'), '3454EF': ('Cisco', 'ap'), '3456FE': ('Cisco', 'ap'), '345840': ('Huawei', 'router'), '34588A': ('Cisco', 'ap'),
    '345A60': ('MSI', 'pc'), '345ABA': ('TCL', 'tv'), '345DA8': ('Cisco', 'ap'), '345E08': ('Roku', 'tv'), '345F45': ('Espressif', 'iot'), '3460F9': ('TP-Link', 'router'),
    '346288': ('Cisco', 'ap'), '3464A9': ('HP', 'pc'), '346679': ('Huawei', 'router'), '346691': ('Apple', 'phone'), '346987': ('ZTE', 'router'), '346AC2': ('Huawei', 'router'),
    '346BD3': ('Huawei', 'router'), '346E68': ('Huawei', 'router'), '346F90': ('Cisco', 'ap'), '347069': ('Cisco', 'ap'), '347146': ('Huawei', 'router'), '34732D': ('Cisco', 'ap'),
    '34735A': ('Dell', 'pc'), '347839': ('ZTE', 'router'), '347916': ('Huawei', 'router'), '3479DF': ('Dell', 'pc'), '347A06': ('Intelbras', 'router'), '347C25': ('Apple', 'phone'),
    '347DF6': ('Intel', 'pc'), '347E00': ('Huawei', 'router'), '3480B3': ('Xiaomi', 'phone'), '348296': ('Apple', 'phone'), '3482C5': ('Samsung', 'phone'), '3483D5': ('Huawei', 'router'),
    '348518': ('Espressif', 'iot'), '34865D': ('Espressif', 'iot'), '348818': ('Cisco', 'ap'), '348A12': ('HP', 'pc'), '348A3B': ('Huawei', 'router'), '348A7B': ('Samsung', 'phone'),
    '348C5E': ('Apple', 'phone'), '349454': ('Espressif', 'iot'), '349671': ('Huawei', 'router'), '349672': ('TP-Link', 'router'), '349677': ('ZTE', 'router'), '3497F6': ('ASUSTek', 'pc'),
    '34987A': ('Espressif', 'iot'), '3498B5': ('Netgear', 'router'), '349F7B': ('Canon', 'printer'), '34A137': ('Huawei', 'router'), '34A2A2': ('Huawei', 'router'), '34A395': ('Apple', 'phone'),
    '34A84E': ('Cisco', 'ap'), '34A8A0': ('Huawei', 'router'), '34A8EB': ('Apple', 'phone'), '34AA8B': ('Samsung', 'phone'), '34AB37': ('Apple', 'phone'), '34AB95': ('Espressif', 'iot'),
    '34AC2F': ('ZTE', 'router'), '34AF2C': ('Nintendo', 'console'), '34AFB3': ('Amazon', 'tv'), '34B126': ('TP-Link', 'router'), '34B1EB': ('Apple', 'phone'), '34B20A': ('Huawei', 'router'),
    '34B354': ('Huawei', 'router'), '34B472': ('Espressif', 'iot'), '34B7DA': ('Espressif', 'iot'), '34B883': ('Cisco', 'ap'), '34B98D': ('Xiaomi', 'phone'), '34BB26': ('Motorola', 'phone'),
    '34BCC3': ('TP-Link', 'router'), '34BDC8': ('Cisco', 'ap'), '34BDFA': ('Cisco', 'ap'), '34BE00': ('Samsung', 'phone'), '34C059': ('Apple', 'phone'), '34C232': ('Samsung', 'phone'),
    '34C386': ('Apple', 'phone'), '34C3AC': ('Samsung', 'phone'), '34C3FD': ('Cisco', 'ap'), '34C515': ('HP', 'pc'), '34C6DD': ('Ezviz', 'camera'), '34C7E9': ('Google', 'phone'),
    '34C934': ('Espressif', 'iot'), '34C93D': ('Intel', 'pc'), '34CDB0': ('Espressif', 'iot'), '34CDBE': ('Huawei', 'router'), '34CE00': ('Xiaomi', 'phone'), '34CFF6': ('Intel', 'pc'),
    '34D270': ('Amazon', 'tv'), '34D693': ('Huawei', 'router'), '34DAA1': ('Apple', 'phone'), '34DAB7': ('ZTE', 'router'), '34DBFD': ('Cisco', 'ap'), '34DDCC': ('Google', 'phone'),
    '34DE1A': ('Intel', 'pc'), '34DE34': ('ZTE', 'router'), '34E0CF': ('ZTE', 'router'), '34E12D': ('Intel', 'pc'), '34E2FD': ('Apple', 'phone'), '34E3FB': ('Samsung', 'phone'),
    '34E6AD': ('Intel', 'pc'), '34E6D7': ('Dell', 'pc'), '34E894': ('TP-Link', 'router'), '34E8CB': ('Apple', 'phone'), '34ED1B': ('Cisco', 'ap'), '34EE16': ('Apple', 'phone'),
    '34EFD7': ('Huawei', 'router'), '34F015': ('Xiaomi', 'phone'), '34F043': ('Samsung', 'phone'), '34F084': ('Samsung', 'phone'), '34F39A': ('Intel', 'pc'), '34F5D7': ('Huawei', 'router'),
    '34F64B': ('Intel', 'pc'), '34F68D': ('Apple', 'phone'), '34F716': ('TP-Link', 'router'), '34F8DD': ('Apple', 'phone'), '34F8E7': ('Cisco', 'ap'), '34FA1C': ('Xiaomi', 'phone'),
    '34FCB9': ('HP', 'pc'), '34FCEF': ('LG', 'tv'), '34FD6A': ('Apple', 'phone'), '34FD70': ('Intel', 'pc'), '34FE77': ('Apple', 'phone'), '34FFF3': ('Huawei', 'router'),
    '380025': ('Intel', 'pc'), '380195': ('Samsung', 'phone'), '380484': ('Apple', 'phone'), '3809FB': ('Apple', 'phone'), '380A94': ('Samsung', 'phone'), '380B40': ('Samsung', 'phone'),
    '380E4D': ('Cisco', 'ap'), '380F4A': ('Apple', 'phone'), '380FAD': ('Huawei', 'router'), '3810F0': ('HP', 'pc'), '381428': ('Dell', 'pc'), '38165A': ('ZTE', 'router'),
    '3816D1': ('Samsung', 'phone'), '3817C3': ('HP', 'pc'), '38182B': ('Espressif', 'iot'), '38184C': ('Sony', 'tv'), '381868': ('Intel', 'pc'), '381A52': ('Epson', 'printer'),
    '381C1A': ('Cisco', 'ap'), '381F8D': ('Tuya', 'iot'), '382028': ('Huawei', 'router'), '382056': ('Cisco', 'ap'), '3821C7': ('HP', 'pc'), '3822F4': ('Huawei', 'router'),
    '38256B': ('Microsoft', 'pc'), '382656': ('TCL', 'tv'), '382835': ('ZTE', 'router'), '38295A': ('Oppo', 'phone'), '382C4A': ('ASUSTek', 'pc'), '382CE5': ('Tuya', 'iot'),
    '382DD1': ('Samsung', 'phone'), '382DE8': ('Samsung', 'phone'), '3830F9': ('LG', 'tv'), '3833C5': ('Microsoft', 'pc'), '38378B': ('Huawei', 'router'), '38396C': ('Huawei', 'router'),
    '383E51': ('Espressif', 'iot'), '383FE8': ('Huawei', 'router'), '3844BE': ('Espressif', 'iot'), '384608': ('ZTE', 'router'), '3847BC': ('Huawei', 'router'), '38484C': ('Apple', 'phone'),
    '384A80': ('Samsung', 'phone'), '384C4F': ('Huawei', 'router'), '384DD2': ('Huawei', 'router'), '385247': ('Huawei', 'router'), '38539C': ('Apple', 'phone'), '38549B': ('ZTE', 'router'),
    '38563D': ('Microsoft', 'pc'), '385F66': ('Cisco', 'ap'), '386233': ('Apple', 'phone'), '3863BB': ('HP', 'pc'), '3865B2': ('Apple', 'phone'), '3866F0': ('Apple', 'phone'),
    '386893': ('Intel', 'pc'), '3868A4': ('Samsung', 'phone'), '386A77': ('Samsung', 'phone'), '386E88': ('ZTE', 'router'), '386EB2': ('Huawei', 'router'), '386F6B': ('Oppo', 'phone'),
    '386FF4': ('Amazon', 'tv'), '387035': ('Nintendo', 'console'), '3870F2': ('Huawei', 'router'), '3871DE': ('Apple', 'phone'), '38736E': ('Huawei', 'router'), '387862': ('Sony', 'tv'),
    '387A0E': ('Intel', 'pc'), '387F8B': ('Apple', 'phone'), '3880DF': ('Motorola', 'phone'), '388345': ('TP-Link', 'router'), '388479': ('Cisco', 'ap'), '3886F7': ('Google', 'phone'),
    '3887D5': ('Intel', 'pc'), '38881E': ('Huawei', 'router'), '3888A4': ('Apple', 'phone'), '38892C': ('Apple', 'phone'), '388A06': ('Samsung', 'phone'), '388ABE': ('Oppo', 'phone'),
    '388B59': ('Google', 'phone'), '388C50': ('LG', 'tv'), '388CEF': ('Samsung', 'phone'), '388F30': ('Samsung', 'phone'), '389052': ('Huawei', 'router'), '3890A5': ('Cisco', 'ap'),
    '3890AF': ('ZTE', 'router'), '389148': ('ZTE', 'router'), '3891B7': ('Cisco', 'ap'), '389496': ('Samsung', 'phone'), '3894ED': ('Netgear', 'router'), '3898E9': ('Huawei', 'router'),
    '389AF6': ('Samsung', 'phone'), '389CB2': ('Apple', 'phone'), '389D92': ('Epson', 'printer'), '389E4C': ('HP', 'pc'), '389E80': ('ZTE', 'router'), '38A44B': ('Huawei', 'router'),
    '38A4ED': ('Xiaomi', 'phone'), '38A5C9': ('Tuya', 'iot'), '38AA09': ('Cisco', 'ap'), '38AA20': ('ZTE', 'router'), '38AA3C': ('Samsung', 'phone'), '38AF29': ('Dahua', 'camera'),
    '38B3F7': ('Huawei', 'router'), '38B54D': ('Apple', 'phone'), '38BAF8': ('Intel', 'pc'), '38BC01': ('Huawei', 'router'), '38BD7A': ('HP', 'pc'), '38C1ED': ('Xiaomi', 'phone'),
    '38C43A': ('Apple', 'phone'), '38C6BD': ('Xiaomi', 'phone'), '38C6CE': ('Nintendo', 'console'), '38C85C': ('Cisco', 'ap'), '38C986': ('Apple', 'phone'), '38C9B1': ('ZTE', 'router'),
    '38CADA': ('Apple', 'phone'), '38D09C': ('Huawei', 'router'), '38D40B': ('Samsung', 'phone'), '38D547': ('ASUSTek', 'pc'), '38D82F': ('ZTE', 'router'), '38DEAD': ('Intel', 'pc'),
    '38E13D': ('Apple', 'phone'), '38E1AA': ('ZTE', 'router'), '38E2DD': ('ZTE', 'router'), '38E39F': ('Motorola', 'phone'), '38E563': ('Oppo', 'phone'), '38E60A': ('Xiaomi', 'phone'),
    '38EAA7': ('HP', 'pc'), '38EB47': ('Huawei', 'router'), '38EC07': ('Motorola', 'phone'), '38EC0D': ('Apple', 'phone'), '38ECE4': ('Samsung', 'phone'), '38ED18': ('Cisco', 'ap'),
    '38EEC4': ('Google', 'phone'), '38F195': ('Huawei', 'router'), '38F23E': ('Microsoft', 'pc'), '38F25D': ('Ezviz', 'camera'), '38F6CF': ('ZTE', 'router'), '38F73D': ('Amazon', 'tv'),
    '38F7F1': ('Huawei', 'router'), '38F889': ('Huawei', 'router'), '38F9D3': ('Apple', 'phone'), '38FB14': ('Huawei', 'router'), '38FC34': ('Huawei', 'router'), '38FC98': ('Intel', 'pc'),
    '38FDF8': ('Cisco', 'ap'), '38FF59': ('Dell', 'pc'), '3C01EF': ('Sony', 'tv'), '3C0518': ('Samsung', 'phone'), '3C058E': ('Huawei', 'router'), '3C0630': ('Apple', 'phone'),
    '3C06A7': ('TP-Link', 'router'), '3C0754': ('Apple', 'phone'), '3C0771': ('Sony', 'tv'), '3C07D7': ('Apple', 'phone'), '3C08F6': ('Cisco', 'ap'), '3C0A7A': ('Samsung', 'phone'),
    '3C0B59': ('Tuya', 'iot'), '3C0D0D': ('Espressif', 'iot'), '3C0E23': ('Cisco', 'ap'), '3C0F02': ('Espressif', 'iot'), '3C135A': ('Xiaomi', 'phone'), '3C13BB': ('Huawei', 'router'),
    '3C13CC': ('Cisco', 'ap'), '3C15C2': ('Apple', 'phone'), '3C15FB': ('Huawei', 'router'), '3C195E': ('Samsung', 'phone'), '3C1BF8': ('Hikvision', 'camera'), '3C1E04': ('D-Link', 'router'),
    '3C1EB5': ('Apple', 'phone'), '3C20F6': ('Samsung', 'phone'), '3C219C': ('Intel', 'pc'), '3C22FB': ('Apple', 'phone'), '3C240A': ('Huawei', 'router'), '3C25F8': ('Dell', 'pc'),
    '3C26E4': ('Cisco', 'ap'), '3C286D': ('Google', 'phone'), '3C2983': ('Samsung', 'phone'), '3C2AF4': ('Brother', 'printer'), '3C2C30': ('Dell', 'pc'), '3C2CA6': ('Xiaomi', 'phone'),
    '3C2CCD': ('Apple', 'phone'), '3C2EF9': ('Apple', 'phone'), '3C2EFF': ('Apple', 'phone'), '3C306F': ('Huawei', 'router'), '3C3174': ('Google', 'phone'), '3C318A': ('Samsung', 'phone'),
    '3C32B9': ('Oppo', 'phone'), '3C3332': ('D-Link', 'router'), '3C3464': ('Apple', 'phone'), '3C366A': ('Huawei', 'router'), '3C370C': ('Cisco', 'ap'), '3C3786': ('Netgear', 'router'),
    '3C381F': ('Huawei', 'router'), '3C3824': ('Xiaomi', 'phone'), '3C38F4': ('Sony', 'tv'), '3C39C8': ('Apple', 'phone'), '3C3B77': ('Apple', 'phone'), '3C410E': ('Cisco', 'ap'),
    '3C46D8': ('TP-Link', 'router'), '3C4711': ('Huawei', 'router'), '3C4A92': ('HP', 'pc'), '3C4AC9': ('Huawei', 'router'), '3C4DBE': ('Apple', 'phone'), '3C5002': ('Apple', 'phone'),
    '3C510E': ('Cisco', 'ap'), '3C5282': ('HP', 'pc'), '3C52A1': ('TP-Link', 'router'), '3C5447': ('Huawei', 'router'), '3C5731': ('Cisco', 'ap'), '3C576C': ('Samsung', 'phone'),
    '3C58C2': ('Intel', 'pc'), '3C591E': ('TCL', 'tv'), '3C59C0': ('Huawei', 'router'), '3C5A37': ('Samsung', 'phone'), '3C5AB4': ('Google', 'phone'), '3C5CC4': ('Amazon', 'tv'),
    '3C5EC3': ('Cisco', 'ap'), '3C6105': ('Espressif', 'iot'), '3C6200': ('Samsung', 'phone'), '3C64CF': ('TP-Link', 'router'), '3C65D1': ('Huawei', 'router'), '3C678C': ('Huawei', 'router'),
    '3C6A48': ('TP-Link', 'router'), '3C6AA7': ('Intel', 'pc'), '3C6AD2': ('TP-Link', 'router'), '3C6D89': ('Apple', 'phone'), '3C6F9B': ('ZTE', 'router'), '3C71BF': ('Espressif', 'iot'),
    '3C75DE': ('Oppo', 'phone'), '3C7625': ('ZTE', 'router'), '3C7787': ('Huawei', 'router'), '3C7843': ('Huawei', 'router'), '3C7895': ('TP-Link', 'router'), '3C7C3F': ('ASUSTek', 'pc'),
    '3C7D0A': ('Apple', 'phone'), '3C7F6E': ('Xiaomi', 'phone'), '3C8375': ('Microsoft', 'pc'), '3C8427': ('Espressif', 'iot'), '3C846A': ('TP-Link', 'router'), '3C869A': ('Huawei', 'router'),
    '3C8A1F': ('Espressif', 'iot'), '3C8B7F': ('Cisco', 'ap'), '3C8BFE': ('Samsung', 'phone'), '3C8D20': ('Google', 'phone'), '3C90E0': ('Huawei', 'router'), '3C93F4': ('Huawei', 'router'),
    '3C9BC6': ('Huawei', 'router'), '3C9C0F': ('Intel', 'pc'), '3C9D56': ('Huawei', 'router'), '3CA070': ('Amazon', 'tv'), '3CA10D': ('Samsung', 'phone'), '3CA161': ('Huawei', 'router'),
    '3CA37E': ('Huawei', 'router'), '3CA6F6': ('Apple', 'phone'), '3CA7AE': ('ZTE', 'router'), '3CA82A': ('HP', 'pc'), '3CA916': ('Huawei', 'router'), '3CA9AB': ('Nintendo', 'console'),
    '3CA9F4': ('Intel', 'pc'), '3CAB8E': ('Apple', 'phone'), '3CAFB7': ('Xiaomi', 'phone'), '3CB233': ('Huawei', 'router'), '3CB922': ('Huawei', 'router'), '3CBBFD': ('Samsung', 'phone'),
    '3CBCD0': ('ZTE', 'router'), '3CBD3E': ('Xiaomi', 'phone'), '3CBDD8': ('LG', 'tv'), '3CBF60': ('Apple', 'phone'), '3CBFD7': ('Apple', 'phone'), '3CC03E': ('Huawei', 'router'),
    '3CC5C7': ('Huawei', 'router'), '3CCD36': ('Apple', 'phone'), '3CCD40': ('Apple', 'phone'), '3CCD57': ('Xiaomi', 'phone'), '3CCD5D': ('Huawei', 'router'), '3CCD93': ('LG', 'tv'),
    '3CCE73': ('Cisco', 'ap'), '3CD0F8': ('Apple', 'phone'), '3CD92B': ('HP', 'pc'), '3CDA2A': ('ZTE', 'router'), '3CDC75': ('Espressif', 'iot'), '3CDCBC': ('Samsung', 'phone'),
    '3CDD57': ('Apple', 'phone'), '3CDF1E': ('Cisco', 'ap'), '3CDFBD': ('Huawei', 'router'), '3CE072': ('Apple', 'phone'), '3CE255': ('Espressif', 'iot'), '3CE36B': ('Dahua', 'camera'),
    '3CE441': ('Amazon', 'tv'), '3CE824': ('Huawei', 'router'), '3CE86E': ('HP', 'pc'), '3CE90E': ('Espressif', 'iot'), '3CE9F7': ('Intel', 'pc'), '3CEF11': ('Huawei', 'router'),
    '3CEF59': ('Xiaomi', 'phone'), '3CEF8C': ('Dahua', 'camera'), '3CF011': ('Intel', 'pc'), '3CF591': ('Oppo', 'phone'), '3CF652': ('ZTE', 'router'), '3CF692': ('Huawei', 'router'),
    '3CF7A4': ('Samsung', 'phone'), '3CF808': ('Huawei', 'router'), '3CF862': ('Intel', 'pc'), '3CF9F0': ('ZTE', 'router'), '3CFA06': ('Microsoft', 'pc'), '3CFA43': ('Huawei', 'router'),
    '3CFA80': ('Huawei', 'router'), '3CFB02': ('Apple', 'phone'), '3CFDFE': ('Intel', 'pc'), '3CFEAC': ('Cisco', 'ap'), '3CFFD8': ('Huawei', 'router'), '40017A': ('Cisco', 'ap'),
    '400634': ('Huawei', 'router'), '4006D5': ('Cisco', 'ap'), '400877': ('Xiaomi', 'phone'), '40090C': ('Huawei', 'router'), '400999': ('Cisco', 'ap'), '400E85': ('Samsung', 'phone'),
    '400EB9': ('Huawei', 'router'), '400EF3': ('ZTE', 'router'), '4011C3': ('Samsung', 'phone'), '401233': ('Dahua', 'camera'), '401277': ('Microsoft', 'pc'), '401482': ('Cisco', 'ap'),
    '4014AD': ('Huawei', 'router'), '40163B': ('Samsung', 'phone'), '40167E': ('ASUSTek', 'pc'), '40169F': ('TP-Link', 'router'), '401C83': ('Intel', 'pc'), '401CD4': ('Huawei', 'router'),
    '4022D8': ('Espressif', 'iot'), '4024D2': ('Huawei', 'router'), '4025C2': ('Intel', 'pc'), '402619': ('Apple', 'phone'), '402641': ('Huawei', 'router'), '4027A8': ('Cisco', 'ap'),
    '402BA1': ('Sony', 'tv'), '402BD6': ('Espressif', 'iot'), '402F53': ('Apple', 'phone'), '403004': ('Apple', 'phone'), '40313C': ('Xiaomi', 'phone'), '40331A': ('Apple', 'phone'),
    '4035E6': ('Samsung', 'phone'), '403B7B': ('Huawei', 'router'), '403CFC': ('Apple', 'phone'), '403F8C': ('TP-Link', 'router'), '4040A7': ('Sony', 'tv'), '40410D': ('Huawei', 'router'),
    '404244': ('Cisco', 'ap'), '4044CE': ('Huawei', 'router'), '4044F7': ('Nintendo', 'console'), '4044FD': ('Realme', 'phone'), '4045C4': ('Huawei', 'router'), '404CCA': ('Espressif', 'iot'),
    '404D7F': ('Apple', 'phone'), '404D8E': ('Huawei', 'router'), '404E9E': ('Apple', 'phone'), '404F42': ('Huawei', 'router'), '40538C': ('LG', 'tv'), '405493': ('ZTE', 'router'),
    '405539': ('Cisco', 'ap'), '405CFD': ('Dell', 'pc'), '405D82': ('Netgear', 'router'), '405EF6': ('Samsung', 'phone'), '406186': ('MSI', 'pc'), '406768': ('Huawei', 'router'),
    '406792': ('Cisco', 'ap'), '406C8F': ('Apple', 'phone'), '406F27': ('Huawei', 'router'), '4070F5': ('Apple', 'phone'), '4074E0': ('Intel', 'pc'), '4076A9': ('Huawei', 'router'),
    '40786A': ('Motorola', 'phone'), '407911': ('Apple', 'phone'), '407AA4': ('Dahua', 'camera'), '407D0F': ('Huawei', 'router'), '40831D': ('Apple', 'phone'), '4086CB': ('D-Link', 'router'),
    '408805': ('Motorola', 'phone'), '4089C2': ('Apple', 'phone'), '4089C6': ('Amazon', 'tv'), '408BF6': ('TCL', 'tv'), '408C1F': ('Oppo', 'phone'), '408E2C': ('Microsoft', 'pc'),
    '408EDF': ('Huawei', 'router'), '409151': ('Espressif', 'iot'), '40921A': ('Apple', 'phone'), '409595': ('TP-Link', 'router'), '4098AD': ('Apple', 'phone'), '409BCD': ('D-Link', 'router'),
    '409C28': ('Apple', 'phone'), '40A108': ('Motorola', 'phone'), '40A2DB': ('Amazon', 'tv'), '40A3CC': ('Intel', 'pc'), '40A44A': ('Google', 'phone'), '40A654': ('Huawei', 'router'),
    '40A6B7': ('Intel', 'pc'), '40A6D9': ('Apple', 'phone'), '40A6E8': ('Cisco', 'ap'), '40A8F0': ('HP', 'pc'), '40A9CF': ('Amazon', 'tv'), '40ACBF': ('Hikvision', 'camera'),
    '40AE30': ('TP-Link', 'router'), '40B034': ('HP', 'pc'), '40B076': ('ASUSTek', 'pc'), '40B0FA': ('LG', 'tv'), '40B15C': ('Huawei', 'router'), '40B395': ('Apple', 'phone'),
    '40B3FA': ('Apple', 'phone'), '40B4CD': ('Amazon', 'tv'), '40B570': ('Hikvision', 'camera'), '40B5C1': ('Cisco', 'ap'), '40B607': ('Oppo', 'phone'), '40B6E7': ('Huawei', 'router'),
    '40B70E': ('Huawei', 'router'), '40B837': ('Sony', 'tv'), '40B93C': ('HP', 'pc'), '40BA09': ('Dell', 'pc'), '40BC60': ('Apple', 'phone'), '40C03A': ('TP-Link', 'router'),
    '40C3BC': ('Huawei', 'router'), '40C711': ('Apple', 'phone'), '40C73C': ('Intel', 'pc'), '40CBA8': ('Huawei', 'router'), '40CBC0': ('Apple', 'phone'), '40CE24': ('Cisco', 'ap'),
    '40D133': ('Intel', 'pc'), '40D160': ('Apple', 'phone'), '40D28A': ('Nintendo', 'console'), '40D32D': ('Apple', 'phone'), '40D3AE': ('Samsung', 'phone'), '40DA5C': ('Apple', 'phone'),
    '40DCA5': ('Huawei', 'router'), '40DE24': ('Samsung', 'phone'), '40E3D6': ('HP', 'pc'), '40E64B': ('Apple', 'phone'), '40E99B': ('Samsung', 'phone'), '40EB21': ('Huawei', 'router'),
    '40EC99': ('Intel', 'pc'), '40ECBD': ('Intel', 'pc'), '40ED00': ('TP-Link', 'router'), '40EDCF': ('Apple', 'phone'), '40EE6D': ('Huawei', 'router'), '40EEDD': ('Huawei', 'router'),
    '40F078': ('Cisco', 'ap'), '40F407': ('Nintendo', 'console'), '40F49F': ('Cisco', 'ap'), '40F4EC': ('Cisco', 'ap'), '40F520': ('Espressif', 'iot'), '40F6BC': ('Amazon', 'tv'),
    '40F8DF': ('Canon', 'printer'), '40F946': ('Apple', 'phone'), '40FAFE': ('Motorola', 'phone'), '440010': ('Apple', 'phone'), '440049': ('Amazon', 'tv'), '44004D': ('Huawei', 'router'),
    '44032C': ('Intel', 'pc'), '4403A7': ('Cisco', 'ap'), '440444': ('Oppo', 'phone'), '4405B8': ('Huawei', 'router'), '44070B': ('Google', 'phone'), '4409C6': ('Huawei', 'router'),
    '4409DA': ('Apple', 'phone'), '440C4B': ('Huawei', 'router'), '441030': ('Google', 'phone'), '441244': ('HP', 'pc'), '4413D0': ('ZTE', 'router'), '441622': ('Microsoft', 'pc'),
    '4416FA': ('Samsung', 'phone'), '441793': ('Espressif', 'iot'), '4418FD': ('Apple', 'phone'), '4419B6': ('Hikvision', 'camera'), '441A5C': ('Cisco', 'ap'), '441B88': ('Apple', 'phone'),
    '441BF6': ('Espressif', 'iot'), '441C7F': ('Motorola', 'phone'), '441D64': ('Espressif', 'iot'), '441EA1': ('HP', 'pc'), '441EB0': ('Apple', 'phone'), '44227C': ('Huawei', 'router'),
    '44237C': ('Xiaomi', 'phone'), '4425F4': ('Apple', 'phone'), '44272E': ('Huawei', 'router'), '442A60': ('Apple', 'phone'), '442B03': ('Cisco', 'ap'), '44303F': ('Huawei', 'router'),
    '443192': ('HP', 'pc'), '44321D': ('Huawei', 'router'), '443262': ('ZTE', 'router'), '443583': ('Apple', 'phone'), '4438E8': ('Intel', 'pc'), '443B32': ('Intelbras', 'router'),
    '443D54': ('Amazon', 'tv'), '4440AB': ('ASUSTek', 'pc'), '4441F0': ('ZTE', 'router'), '444201': ('Amazon', 'tv'), '444687': ('Realme', 'phone'), '4447CC': ('Hikvision', 'camera'),
    '4448C1': ('HP', 'pc'), '444988': ('Intel', 'pc'), '444A37': ('Xiaomi', 'phone'), '444ADB': ('Apple', 'phone'), '444C0C': ('Apple', 'phone'), '444E1A': ('Samsung', 'phone'),
    '44552B': ('Samsung', 'phone'), '4455B1': ('Huawei', 'router'), '4455C4': ('Huawei', 'router'), '44579F': ('Xiaomi', 'phone'), '445829': ('Cisco', 'ap'), '4458E4': ('Motorola', 'phone'),
    '445943': ('ZTE', 'router'), '4459E3': ('Huawei', 'router'), '445BED': ('HP', 'pc'), '445CE9': ('Samsung', 'phone'), '4463B6': ('Apple', 'phone'), '44643C': ('Cisco', 'ap'),
    '44650D': ('Amazon', 'tv'), '446690': ('TP-Link', 'router'), '4466FC': ('Oppo', 'phone'), '446747': ('Huawei', 'router'), '446A2E': ('Huawei', 'router'), '446D6C': ('Samsung', 'phone'),
    '446D7F': ('Amazon', 'tv'), '446EE5': ('Huawei', 'router'), '447147': ('Xiaomi', 'phone'), '44746C': ('Sony', 'tv'), '447654': ('Huawei', 'router'), '447831': ('Huawei', 'router'),
    '44783E': ('Samsung', 'phone'), '447B30': ('Espressif', 'iot'), '447B45': ('Amazon', 'tv'), '4480EB': ('Motorola', 'phone'), '4482E5': ('Huawei', 'router'), '448500': ('Intel', 'pc'),
    '448816': ('Cisco', 'ap'), '448A5B': ('MSI', 'pc'), '448C00': ('Realme', 'phone'), '448DD5': ('Cisco', 'ap'), '448F17': ('Samsung', 'phone'), '4490BB': ('Apple', 'phone'),
    '4494FC': ('Netgear', 'router'), '449A52': ('ZTE', 'router'), '449BC1': ('Huawei', 'router'), '449D76': ('Apple', 'phone'), '449E8B': ('Apple', 'phone'), '449F46': ('Huawei', 'router'),
    '44A038': ('Huawei', 'router'), '44A10E': ('Apple', 'phone'), '44A191': ('Huawei', 'router'), '44A3BB': ('Intel', 'pc'), '44A3C7': ('ZTE', 'router'), '44A56E': ('Netgear', 'router'),
    '44A642': ('Hikvision', 'camera'), '44A7F4': ('Apple', 'phone'), '44A842': ('Dell', 'pc'), '44A8FC': ('Apple', 'phone'), '44ADD9': ('Cisco', 'ap'), '44AE25': ('Cisco', 'ap'),
    '44AE44': ('Huawei', 'router'), '44AEAB': ('Oppo', 'phone'), '44AF28': ('Intel', 'pc'), '44B176': ('Espressif', 'iot'), '44B32D': ('TP-Link', 'router'), '44B3C5': ('Huawei', 'router'),
    '44B4B2': ('Amazon', 'tv'), '44B6BE': ('Cisco', 'ap'), '44BB3B': ('Google', 'phone'), '44BD8D': ('Espressif', 'iot'), '44BDC8': ('Xiaomi', 'phone'), '44BE0B': ('Huawei', 'router'),
    '44C20C': ('Cisco', 'ap'), '44C346': ('Huawei', 'router'), '44C3B6': ('Huawei', 'router'), '44C532': ('Huawei', 'router'), '44C63C': ('Samsung', 'phone'), '44C65D': ('Apple', 'phone'),
    '44C7FC': ('Huawei', 'router'), '44CBAD': ('Xiaomi', 'phone'), '44D244': ('Epson', 'printer'), '44D3CA': ('Cisco', 'ap'), '44D4E0': ('Sony', 'tv'), '44D5CC': ('Amazon', 'tv'),
    '44D791': ('Huawei', 'router'), '44D884': ('Apple', 'phone'), '44D9E7': ('Ubiquiti', 'ap'), '44DA30': ('Apple', 'phone'), '44DBBE': ('Huawei', 'router'), '44DF65': ('Xiaomi', 'phone'),
    '44E08E': ('Cisco', 'ap'), '44E213': ('Xiaomi', 'phone'), '44E4D9': ('Cisco', 'ap'), '44E517': ('Intel', 'pc'), '44E59B': ('Huawei', 'router'), '44E66E': ('Apple', 'phone'),
    '44E853': ('Apple', 'phone'), '44E968': ('Huawei', 'router'), '44EA30': ('Samsung', 'phone'), '44F09E': ('Apple', 'phone'), '44F21B': ('Apple', 'phone'), '44F436': ('ZTE', 'router'),
    '44F459': ('Samsung', 'phone'), '44F770': ('Xiaomi', 'phone'), '44FB42': ('Apple', 'phone'), '44FB5A': ('ZTE', 'router'), '44FEEF': ('Oppo', 'phone'), '44FFBA': ('ZTE', 'router'),
    '480020': ('HP', 'pc'), '480031': ('Huawei', 'router'), '4800B3': ('Cisco', 'ap'), '4801C5': ('OnePlus', 'phone'), '480234': ('Huawei', 'router'), '480286': ('Realme', 'phone'),
    '4805E2': ('Huawei', 'router'), '480A28': ('Apple', 'phone'), '480EEC': ('TP-Link', 'router'), '480FCF': ('HP', 'pc'), '481258': ('Huawei', 'router'), '48128F': ('Huawei', 'router'),
    '481318': ('ZTE', 'router'), '48137E': ('Samsung', 'phone'), '481BA4': ('Cisco', 'ap'), '481D70': ('Cisco', 'ap'), '482254': ('TP-Link', 'router'), '4825F3': ('Huawei', 'router'),
    '48262C': ('Apple', 'phone'), '4827C5': ('Huawei', 'router'), '4827E2': ('Espressif', 'iot'), '4827EA': ('Samsung', 'phone'), '48282F': ('ZTE', 'router'), '4829D6': ('Oppo', 'phone'),
    '482B75': ('Apple', 'phone'), '482CA0': ('Xiaomi', 'phone'), '482CD0': ('Huawei', 'router'), '482CEA': ('Motorola', 'phone'), '482E72': ('Cisco', 'ap'), '482F6B': ('HP', 'pc'),
    '482FD7': ('Huawei', 'router'), '483177': ('Nintendo', 'console'), '4831B7': ('Espressif', 'iot'), '4831DB': ('Huawei', 'router'), '48352B': ('Apple', 'phone'), '483543': ('Oppo', 'phone'),
    '483584': ('Huawei', 'router'), '4835AB': ('Apple', 'phone'), '483871': ('Huawei', 'router'), '483B38': ('Apple', 'phone'), '483C0C': ('Huawei', 'router'), '483F72': ('Samsung', 'phone'),
    '483FDA': ('Espressif', 'iot'), '483FE9': ('Huawei', 'router'), '4840D5': ('Intel', 'pc'), '48435A': ('Huawei', 'router'), '48437C': ('Apple', 'phone'), '4843DD': ('Amazon', 'tv'),
    '484487': ('Cisco', 'ap'), '4844F7': ('Samsung', 'phone'), '484520': ('Intel', 'pc'), '4846FB': ('Huawei', 'router'), '48474B': ('Huawei', 'router'), '484982': ('Huawei', 'router'),
    '484996': ('Huawei', 'router'), '4849C7': ('Samsung', 'phone'), '484AE9': ('HP', 'pc'), '484BAA': ('Apple', 'phone'), '484C29': ('Huawei', 'router'), '484C86': ('Huawei', 'router'),
    '484D7E': ('Dell', 'pc'), '485073': ('Microsoft', 'pc'), '485169': ('Samsung', 'phone'), '4851B7': ('Intel', 'pc'), '4851C5': ('Intel', 'pc'), '4851CF': ('Intelbras', 'router'),
    '485519': ('Espressif', 'iot'), '485702': ('Huawei', 'router'), '485929': ('LG', 'tv'), '4859A4': ('ZTE', 'router'), '485B39': ('ASUSTek', 'pc'), '485F08': ('TP-Link', 'router'),
    '485F2D': ('Amazon', 'tv'), '485FDF': ('ZTE', 'router'), '48605F': ('LG', 'tv'), '4860BC': ('Apple', 'phone'), '4861EE': ('Samsung', 'phone'), '486276': ('Huawei', 'router'),
    '486345': ('Huawei', 'router'), '48684A': ('Intel', 'pc'), '48706F': ('Huawei', 'router'), '4870D4': ('Cisco', 'ap'), '487410': ('Cisco', 'ap'), '487412': ('OnePlus', 'phone'),
    '48746E': ('Apple', 'phone'), '4877BD': ('Oppo', 'phone'), '48785B': ('Hikvision', 'camera'), '48785E': ('Amazon', 'tv'), '48794D': ('Samsung', 'phone'), '487B2F': ('Microsoft', 'pc'),
    '487B6B': ('Huawei', 'router'), '487D2E': ('TP-Link', 'router'), '488002': ('Cisco', 'ap'), '4882DF': ('Huawei', 'router'), '4883B4': ('Oppo', 'phone'), '4886E8': ('Microsoft', 'pc'),
    '488759': ('Xiaomi', 'phone'), '4887B8': ('TCL', 'tv'), '4888CA': ('Motorola', 'phone'), '4889E7': ('Intel', 'pc'), '488B0A': ('Cisco', 'ap'), '488C63': ('Huawei', 'router'),
    '488EEF': ('Huawei', 'router'), '48902F': ('LG', 'tv'), '4890F0': ('Dell', 'pc'), '4891D5': ('Cisco', 'ap'), '489507': ('Oppo', 'phone'), '4896D9': ('ZTE', 'router'),
    '489A58': ('Samsung', 'phone'), '489BE0': ('Realme', 'phone'), '489D31': ('Espressif', 'iot'), '489DD1': ('Samsung', 'phone'), '489ECB': ('HP', 'pc'), '48A170': ('Cisco', 'ap'),
    '48A195': ('Apple', 'phone'), '48A472': ('Intel', 'pc'), '48A516': ('Huawei', 'router'), '48A5E7': ('Nintendo', 'console'), '48A74E': ('ZTE', 'router'), '48A91C': ('Apple', 'phone'),
    '48AD08': ('Huawei', 'router'), '48AD9A': ('Intel', 'pc'), '48AFF3': ('Espressif', 'iot'), '48B25D': ('Huawei', 'router'), '48B423': ('Amazon', 'tv'), '48B4C3': ('HP', 'pc'),
    '48B8A3': ('Apple', 'phone'), '48BA4E': ('HP', 'pc'), '48BCE1': ('Samsung', 'phone'), '48BD4A': ('Huawei', 'router'), '48BF6B': ('Apple', 'phone'), '48C35A': ('Lenovo', 'pc'),
    '48C381': ('TP-Link', 'router'), '48C461': ('Oppo', 'phone'), '48C796': ('Samsung', 'phone'), '48CA43': ('Espressif', 'iot'), '48CA68': ('Apple', 'phone'), '48CDD3': ('Huawei', 'router'),
    '48CFA9': ('Huawei', 'router'), '48D539': ('Huawei', 'router'), '48D682': ('ZTE', 'router'), '48D6D5': ('Google', 'phone'), '48D705': ('Apple', 'phone'), '48DB50': ('Huawei', 'router'),
    '48DC2D': ('Huawei', 'router'), '48DF37': ('HP', 'pc'), '48E150': ('Intel', 'pc'), '48E15C': ('Apple', 'phone'), '48E1CA': ('Apple', 'phone'), '48E729': ('Espressif', 'iot'),
    '48E9F1': ('Apple', 'phone'), '48EE0C': ('D-Link', 'router'), '48EF1C': ('Samsung', 'phone'), '48EF61': ('Huawei', 'router'), '48F17F': ('Intel', 'pc'), '48F1EB': ('Nintendo', 'console'),
    '48F6EE': ('Espressif', 'iot'), '48F7BC': ('Huawei', 'router'), '48F8B3': ('Cisco', 'ap'), '48F8DB': ('Huawei', 'router'), '48FC07': ('Huawei', 'router'), '48FD8E': ('Huawei', 'router'),
    '48FDA3': ('Xiaomi', 'phone'), '4C0082': ('Cisco', 'ap'), '4C01F7': ('Cisco', 'ap'), '4C0220': ('Xiaomi', 'phone'), '4C034F': ('Intel', 'pc'), '4C091B': ('Apple', 'phone'),
    '4C09B4': ('ZTE', 'router'), '4C0BBE': ('Microsoft', 'pc'), '4C0F3E': ('Intel', 'pc'), '4C10D5': ('TP-Link', 'router'), '4C11AE': ('Espressif', 'iot'), '4C11BF': ('Dahua', 'camera'),
    '4C14A3': ('TCL', 'tv'), '4C16F1': ('ZTE', 'router'), '4C1744': ('Amazon', 'tv'), '4C189A': ('Oppo', 'phone'), '4C1A3D': ('Oppo', 'phone'), '4C1D96': ('Intel', 'pc'),
    '4C1F86': ('Hikvision', 'camera'), '4C1FCC': ('Huawei', 'router'), '4C20B8': ('Apple', 'phone'), '4C21D0': ('Sony', 'tv'), '4C22C9': ('ZTE', 'router'), '4C2B3B': ('Huawei', 'router'),
    '4C2E5E': ('Samsung', 'phone'), '4C2EB4': ('Apple', 'phone'), '4C2FD7': ('Huawei', 'router'), '4C306A': ('Nintendo', 'console'), '4C3275': ('Apple', 'phone'), '4C3488': ('Intel', 'pc'),
    '4C3946': ('Samsung', 'phone'), '4C3BDF': ('Microsoft', 'pc'), '4C3C16': ('Samsung', 'phone'), '4C3CE2': ('Huawei', 'router'), '4C421E': ('Cisco', 'ap'), '4C445B': ('Intel', 'pc'),
    '4C48D4': ('Huawei', 'router'), '4C4929': ('TCL', 'tv'), '4C494F': ('ZTE', 'router'), '4C496C': ('Intel', 'pc'), '4C49E3': ('Xiaomi', 'phone'), '4C4CD8': ('ZTE', 'router'),
    '4C4E35': ('Cisco', 'ap'), '4C4FEE': ('OnePlus', 'phone'), '4C5077': ('Huawei', 'router'), '4C50F1': ('Oppo', 'phone'), '4C53FD': ('Amazon', 'tv'), '4C5499': ('Huawei', 'router'),
    '4C55B2': ('Xiaomi', 'phone'), '4C569D': ('Apple', 'phone'), '4C5739': ('Samsung', 'phone'), '4C57CA': ('Apple', 'phone'), '4C5D3C': ('Cisco', 'ap'), '4C5D6A': ('Apple', 'phone'),
    '4C5F70': ('Intel', 'pc'), '4C60AD': ('Amazon', 'tv'), '4C60DE': ('Netgear', 'router'), '4C617E': ('Huawei', 'router'), '4C62DF': ('Hikvision', 'camera'), '4C631B': ('Huawei', 'router'),
    '4C6371': ('Xiaomi', 'phone'), '4C63AD': ('Huawei', 'router'), '4C64C9': ('Huawei', 'router'), '4C6641': ('Samsung', 'phone'), '4C66A6': ('Samsung', 'phone'), '4C6BE8': ('Apple', 'phone'),
    '4C6F9C': ('Oppo', 'phone'), '4C710C': ('Cisco', 'ap'), '4C710D': ('Cisco', 'ap'), '4C74BF': ('Apple', 'phone'), '4C7525': ('Espressif', 'iot'), '4C7625': ('Dell', 'pc'),
    '4C776D': ('Cisco', 'ap'), '4C77CB': ('Intel', 'pc'), '4C796E': ('Intel', 'pc'), '4C7975': ('Apple', 'phone'), '4C79BA': ('Intel', 'pc'), '4C7A88': ('Cisco', 'ap'),
    '4C7C5F': ('Apple', 'phone'), '4C7CD9': ('Apple', 'phone'), '4C8093': ('Intel', 'pc'), '4C80FB': ('Google', 'phone'), '4C820C': ('Apple', 'phone'), '4C83DE': ('Cisco', 'ap'),
    '4C8421': ('Espressif', 'iot'), '4C889E': ('Huawei', 'router'), '4C8BEF': ('Huawei', 'router'), '4C8D53': ('Huawei', 'router'), '4C8D79': ('Apple', 'phone'), '4C8E19': ('Xiaomi', 'phone'),
    '4C92D2': ('Oppo', 'phone'), '4C97CC': ('Apple', 'phone'), '4C99E8': ('Dahua', 'camera'), '4C9FF1': ('Apple', 'phone'), '4CA56D': ('Samsung', 'phone'), '4CA64D': ('Cisco', 'ap'),
    '4CA919': ('Tuya', 'iot'), '4CA954': ('Intel', 'pc'), '4CAB4F': ('Apple', 'phone'), '4CABFC': ('ZTE', 'router'), '4CAC0A': ('ZTE', 'router'), '4CAD35': ('Apple', 'phone'),
    '4CAE13': ('Huawei', 'router'), '4CAEA3': ('HP', 'pc'), '4CAF8E': ('Huawei', 'router'), '4CB04A': ('Intel', 'pc'), '4CB087': ('Huawei', 'router'), '4CB16C': ('Huawei', 'router'),
    '4CB199': ('Apple', 'phone'), '4CB910': ('Apple', 'phone'), '4CBC48': ('Cisco', 'ap'), '4CBCA5': ('Samsung', 'phone'), '4CBD8F': ('Hikvision', 'camera'), '4CC382': ('Espressif', 'iot'),
    '4CC5D9': ('Dell', 'pc'), '4CC64C': ('Xiaomi', 'phone'), '4CC8A1': ('Cisco', 'ap'), '4CC95E': ('Samsung', 'phone'), '4CCA95': ('Huawei', 'router'), '4CCBEA': ('Huawei', 'router'),
    '4CCBF5': ('ZTE', 'router'), '4CCC34': ('Motorola', 'phone'), '4CCC6A': ('MSI', 'pc'), '4CCDB6': ('Apple', 'phone'), '4CD012': ('Apple', 'phone'), '4CD0CB': ('Huawei', 'router'),
    '4CD0DD': ('Huawei', 'router'), '4CD0F9': ('Cisco', 'ap'), '4CD1A1': ('Huawei', 'router'), '4CD546': ('HP', 'pc'), '4CD587': ('HP', 'pc'), '4CD629': ('Huawei', 'router'),
    '4CD717': ('Dell', 'pc'), '4CD98F': ('Dell', 'pc'), '4CDD31': ('Samsung', 'phone'), '4CDE48': ('Huawei', 'router'), '4CE0DB': ('Xiaomi', 'phone'), '4CE175': ('Cisco', 'ap'),
    '4CE176': ('Cisco', 'ap'), '4CE20F': ('Xiaomi', 'phone'), '4CE4B6': ('Motorola', 'phone'), '4CE650': ('Apple', 'phone'), '4CE65E': ('Huawei', 'router'), '4CE6C0': ('Apple', 'phone'),
    '4CEAAE': ('Oppo', 'phone'), '4CEB42': ('Intel', 'pc'), '4CEBB0': ('Samsung', 'phone'), '4CEBD6': ('Espressif', 'iot'), '4CEC0F': ('Cisco', 'ap'), '4CECEE': ('Samsung', 'phone'),
    '4CEDFB': ('ASUSTek', 'pc'), '4CEFC0': ('Amazon', 'tv'), '4CF202': ('Xiaomi', 'phone'), '4CF475': ('Huawei', 'router'), '4CF55B': ('Huawei', 'router'), '4CF5DC': ('Hikvision', 'camera'),
    '4CF95D': ('Huawei', 'router'), '4CFB45': ('Huawei', 'router'), '5000E0': ('Cisco', 'ap'), '50016B': ('Huawei', 'router'), '5001BB': ('Samsung', 'phone'), '5001D9': ('Huawei', 'router'),
    '500291': ('Espressif', 'iot'), '5003CF': ('Canon', 'printer'), '5004B8': ('Huawei', 'router'), '50056E': ('Oppo', 'phone'), '500604': ('Cisco', 'ap'), '5006AB': ('Cisco', 'ap'),
    '5006F5': ('Roku', 'tv'), '5007C3': ('Amazon', 'tv'), '500B23': ('Huawei', 'router'), '500B26': ('Huawei', 'router'), '500F80': ('Cisco', 'ap'), '500FF5': ('Tenda', 'router'),
    '50125C': ('Sony', 'tv'), '50131D': ('Motorola', 'phone'), '5014C1': ('Huawei', 'router'), '5016F4': ('Motorola', 'phone'), '5017FF': ('Cisco', 'ap'), '501AC5': ('Microsoft', 'pc'),
    '501CB0': ('Cisco', 'ap'), '501CBF': ('Cisco', 'ap'), '501D93': ('Huawei', 'router'), '501FC6': ('Apple', 'phone'), '5021EC': ('Huawei', 'router'), '50236D': ('Nintendo', 'console'),
    '5023A2': ('Apple', 'phone'), '5025FE': ('Huawei', 'router'), '50284A': ('Intel', 'pc'), '502873': ('Huawei', 'router'), '5029F5': ('Oppo', 'phone'), '502B73': ('Tenda', 'router'),
    '502DA2': ('Intel', 'pc'), '502F9B': ('Intel', 'pc'), '502FA8': ('Cisco', 'ap'), '502FBB': ('Motorola', 'phone'), '503237': ('Apple', 'phone'), '503275': ('Samsung', 'phone'),
    '503955': ('Cisco', 'ap'), '503B70': ('Apple', 'phone'), '503CC4': ('Lenovo', 'pc'), '503CEA': ('Oppo', 'phone'), '503DA1': ('Samsung', 'phone'), '503DC6': ('Xiaomi', 'phone'),
    '503DD1': ('TP-Link', 'router'), '503DE5': ('Cisco', 'ap'), '503EAA': ('TP-Link', 'router'), '503F50': ('Huawei', 'router'), '504172': ('Huawei', 'router'), '504289': ('ZTE', 'router'),
    '504472': ('Motorola', 'phone'), '50464A': ('Huawei', 'router'), '50465D': ('ASUSTek', 'pc'), '504921': ('Cisco', 'ap'), '5049B0': ('Samsung', 'phone'), '504A6E': ('Netgear', 'router'),
    '504B9E': ('Huawei', 'router'), '504F3B': ('Xiaomi', 'phone'), '5050A4': ('Samsung', 'phone'), '505527': ('LG', 'tv'), '5056BF': ('Samsung', 'phone'), '50578A': ('Apple', 'phone'),
    '50579C': ('Epson', 'printer'), '5057A8': ('Cisco', 'ap'), '50586F': ('Huawei', 'router'), '505C88': ('Cisco', 'ap'), '505D7A': ('ZTE', 'router'), '505DAC': ('Huawei', 'router'),
    '505E24': ('ZTE', 'router'), '5061BF': ('Cisco', 'ap'), '506382': ('Huawei', 'router'), '506391': ('Huawei', 'router'), '50642B': ('Xiaomi', 'phone'), '5065F3': ('HP', 'pc'),
    '5066E5': ('Huawei', 'router'), '5067AE': ('Cisco', 'ap'), '50680A': ('Huawei', 'router'), '5068AC': ('Huawei', 'router'), '506A03': ('Netgear', 'router'), '506F77': ('Huawei', 'router'),
    '507164': ('Cisco', 'ap'), '5076AF': ('Intel', 'pc'), '507705': ('Samsung', 'phone'), '50787D': ('Espressif', 'iot'), '5078B0': ('Huawei', 'router'), '5078B3': ('ZTE', 'router'),
    '507A55': ('Apple', 'phone'), '507AC5': ('Apple', 'phone'), '507C6F': ('Intel', 'pc'), '508114': ('Apple', 'phone'), '5082D5': ('Apple', 'phone'), '508492': ('Intel', 'pc'),
    '508569': ('Samsung', 'phone'), '50874D': ('Oppo', 'phone'), '508789': ('Cisco', 'ap'), '508811': ('Xiaomi', 'phone'), '5089D1': ('Huawei', 'router'), '508A06': ('Tuya', 'iot'),
    '508A7F': ('Huawei', 'router'), '508BB9': ('Tuya', 'iot'), '508CC9': ('ZTE', 'router'), '508D62': ('Huawei', 'router'), '508D9E': ('Huawei', 'router'), '508E49': ('Xiaomi', 'phone'),
    '508F4C': ('Xiaomi', 'phone'), '5091E3': ('TP-Link', 'router'), '50926A': ('Xiaomi', 'phone'), '5092B9': ('Samsung', 'phone'), '5093CE': ('Huawei', 'router'), '509546': ('Huawei', 'router'),
    '509839': ('Xiaomi', 'phone'), '50995A': ('Amazon', 'tv'), '509A4C': ('Dell', 'pc'), '509A88': ('Huawei', 'router'), '509EA7': ('Samsung', 'phone'), '509F27': ('Huawei', 'router'),
    '50A009': ('Xiaomi', 'phone'), '50A1F3': ('Huawei', 'router'), '50A4C8': ('Samsung', 'phone'), '50A67F': ('Apple', 'phone'), '50A6D8': ('Apple', 'phone'), '50A72B': ('Huawei', 'router'),
    '50ACB9': ('Huawei', 'router'), '50AF4D': ('ZTE', 'router'), '50B03B': ('Sony', 'tv'), '50B127': ('Apple', 'phone'), '50B363': ('Amazon', 'tv'), '50B7C3': ('Samsung', 'phone'),
    '50BA84': ('Cisco', 'ap'), '50BC96': ('Apple', 'phone'), '50BD5F': ('TP-Link', 'router'), '50C7BF': ('TP-Link', 'router'), '50C8E5': ('Samsung', 'phone'), '50CCF8': ('Samsung', 'phone'),
    '50D2F5': ('Xiaomi', 'phone'), '50D45C': ('Amazon', 'tv'), '50D4F7': ('TP-Link', 'router'), '50DA9E': ('Tenda', 'router'), '50DAD6': ('Xiaomi', 'phone'), '50DCE7': ('Amazon', 'tv'),
    '50DDAB': ('Samsung', 'phone'), '50DE06': ('Apple', 'phone'), '50E085': ('Intel', 'pc'), '50E24E': ('ZTE', 'router'), '50E4E0': ('HP', 'pc'), '50E538': ('Hikvision', 'camera'),
    '50EAD6': ('Apple', 'phone'), '50EB71': ('Intel', 'pc'), '50EBF6': ('ASUSTek', 'pc'), '50EC50': ('Xiaomi', 'phone'), '50ED3C': ('Apple', 'phone'), '50EEF8': ('Xiaomi', 'phone'),
    '50F0D3': ('Samsung', 'phone'), '50F265': ('Apple', 'phone'), '50F351': ('Apple', 'phone'), '50F4EB': ('Apple', 'phone'), '50F520': ('Samsung', 'phone'), '50F5DA': ('Amazon', 'tv'),
    '50F722': ('Cisco', 'ap'), '50F7ED': ('Huawei', 'router'), '50F958': ('Huawei', 'router'), '50FA84': ('TP-Link', 'router'), '50FC9F': ('Samsung', 'phone'), '50FE39': ('Xiaomi', 'phone'),
    '540295': ('Huawei', 'router'), '5404A6': ('ASUSTek', 'pc'), '540764': ('Huawei', 'router'), '54077D': ('Netgear', 'router'), '540910': ('Apple', 'phone'), '540955': ('ZTE', 'router'),
    '540DF9': ('Huawei', 'router'), '540E30': ('Huawei', 'router'), '540E58': ('Oppo', 'phone'), '54102E': ('Huawei', 'router'), '54104F': ('Samsung', 'phone'), '5412CB': ('Huawei', 'router'),
    '541310': ('Huawei', 'router'), '5414F3': ('Intel', 'pc'), '5416A5': ('Espressif', 'iot'), '541F8D': ('ZTE', 'router'), '541FCD': ('Oppo', 'phone'), '54211D': ('Huawei', 'router'),
    '54219D': ('Samsung', 'phone'), '542259': ('Huawei', 'router'), '5422F8': ('ZTE', 'router'), '542369': ('Huawei', 'router'), '5425EA': ('Huawei', 'router'), '542618': ('Huawei', 'router'),
    '54263D': ('Sony', 'tv'), '542696': ('Apple', 'phone'), '542758': ('Motorola', 'phone'), '542906': ('Apple', 'phone'), '542A43': ('Apple', 'phone'), '542B1C': ('Amazon', 'tv'),
    '542B76': ('ZTE', 'router'), '542B88': ('Espressif', 'iot'), '542B8D': ('Apple', 'phone'), '542F2B': ('Huawei', 'router'), '543204': ('Espressif', 'iot'), '5432C7': ('Apple', 'phone'),
    '5433CB': ('Apple', 'phone'), '5434EF': ('Huawei', 'router'), '543631': ('Intel', 'pc'), '5439DF': ('Huawei', 'router'), '543AD6': ('Samsung', 'phone'), '5440AD': ('Samsung', 'phone'),
    '544249': ('Sony', 'tv'), '544387': ('Huawei', 'router'), '5443B2': ('Espressif', 'iot'), '54443B': ('Huawei', 'router'), '5444A3': ('Samsung', 'phone'), '544617': ('ZTE', 'router'),
    '544810': ('Dell', 'pc'), '5448E6': ('Xiaomi', 'phone'), '544A00': ('Cisco', 'ap'), '544C8A': ('Microsoft', 'pc'), '544E90': ('Apple', 'phone'), '544EF0': ('Roku', 'tv'),
    '54511B': ('Huawei', 'router'), '5451DE': ('Cisco', 'ap'), '545284': ('Huawei', 'router'), '5453ED': ('Sony', 'tv'), '5455D5': ('Huawei', 'router'), '545618': ('Huawei', 'router'),
    '545925': ('Huawei', 'router'), '545AA6': ('Espressif', 'iot'), '546009': ('Google', 'phone'), '54606D': ('Huawei', 'router'), '5462E2': ('Apple', 'phone'), '5464BC': ('Oppo', 'phone'),
    '546706': ('Oppo', 'phone'), '546749': ('Google', 'phone'), '546990': ('Huawei', 'router'), '546CAC': ('Intelbras', 'router'), '546CEB': ('Intel', 'pc'), '5471DD': ('Huawei', 'router'),
    '54724F': ('Apple', 'phone'), '54735A': ('Huawei', 'router'), '547595': ('TP-Link', 'router'), '5475D0': ('Cisco', 'ap'), '54778A': ('HP', 'pc'), '54781A': ('Cisco', 'ap'),
    '5478F0': ('ZTE', 'router'), '547C69': ('Cisco', 'ap'), '547FEE': ('Cisco', 'ap'), '548028': ('HP', 'pc'), '5484DC': ('ZTE', 'router'), '5486BC': ('Cisco', 'ap'),
    '54880E': ('Samsung', 'phone'), '5488D5': ('ZTE', 'router'), '5488DE': ('Cisco', 'ap'), '548998': ('Huawei', 'router'), '548ABA': ('Cisco', 'ap'), '548C81': ('Hikvision', 'camera'),
    '548D5A': ('Intel', 'pc'), '549209': ('Huawei', 'router'), '5492BE': ('Samsung', 'phone'), '549963': ('Apple', 'phone'), '549A8F': ('Realme', 'phone'), '549B12': ('Samsung', 'phone'),
    '549DEA': ('Espressif', 'iot'), '549F13': ('Apple', 'phone'), '549F35': ('Dell', 'pc'), '549FC6': ('Cisco', 'ap'), '54A050': ('ASUSTek', 'pc'), '54A274': ('Cisco', 'ap'),
    '54A51B': ('Huawei', 'router'), '54A637': ('Huawei', 'router'), '54A6DB': ('Huawei', 'router'), '54A703': ('TP-Link', 'router'), '54AE27': ('Apple', 'phone'), '54AF97': ('TP-Link', 'router'),
    '54B121': ('Huawei', 'router'), '54B802': ('Samsung', 'phone'), '54B80A': ('D-Link', 'router'), '54B8DB': ('Apple', 'phone'), '54BAD6': ('Huawei', 'router'), '54BAD9': ('Intelbras', 'router'),
    '54BD79': ('Samsung', 'phone'), '54BE53': ('ZTE', 'router'), '54BF64': ('Dell', 'pc'), '54C415': ('Hikvision', 'camera'), '54C480': ('Huawei', 'router'), '54C71E': ('Xiaomi', 'phone'),
    '54C80F': ('TP-Link', 'router'), '54CE82': ('ZTE', 'router'), '54CF8D': ('Huawei', 'router'), '54D17D': ('Samsung', 'phone'), '54D299': ('TP-Link', 'router'), '54D46F': ('Cisco', 'ap'),
    '54D60D': ('Ezviz', 'camera'), '54D7E3': ('HP', 'pc'), '54D9C6': ('Huawei', 'router'), '54DD21': ('Huawei', 'router'), '54DD4F': ('Samsung', 'phone'), '54DED3': ('ZTE', 'router'),
    '54E15B': ('Huawei', 'router'), '54E43A': ('Apple', 'phone'), '54E4ED': ('Intel', 'pc'), '54E61B': ('Apple', 'phone'), '54E6FC': ('TP-Link', 'router'), '54E6FD': ('Sony', 'tv'),
    '54EAA8': ('Apple', 'phone'), '54EB06': ('TP-Link', 'router'), '54EBE9': ('Apple', 'phone'), '54EF43': ('Huawei', 'router'), '54F0B1': ('HP', 'pc'), '54F201': ('Samsung', 'phone'),
    '54F294': ('Huawei', 'router'), '54F607': ('Huawei', 'router'), '54F6E2': ('Huawei', 'router'), '54FA3E': ('Samsung', 'phone'), '54FB66': ('ASRock', 'pc'), '54FCF0': ('Samsung', 'phone'),
    '5803FB': ('Hikvision', 'camera'), '58044F': ('TP-Link', 'router'), '5805D9': ('Epson', 'printer'), '580987': ('Amazon', 'tv'), '580A20': ('Cisco', 'ap'), '580AD4': ('Apple', 'phone'),
    '580FA5': ('Apple', 'phone'), '58108C': ('Intelbras', 'router'), '581122': ('ASUSTek', 'pc'), '58170C': ('Sony', 'tv'), '581862': ('Sony', 'tv'), '581CF8': ('Intel', 'pc'),
    '581F28': ('Huawei', 'router'), '581F8E': ('Huawei', 'router'), '581FAA': ('Apple', 'phone'), '582059': ('Xiaomi', 'phone'), '582071': ('Samsung', 'phone'), '5820B1': ('HP', 'pc'),
    '582429': ('Google', 'phone'), '582575': ('Huawei', 'router'), '582A93': ('Apple', 'phone'), '582ABD': ('Espressif', 'iot'), '582AF7': ('Huawei', 'router'), '582BD3': ('Espressif', 'iot'),
    '582F40': ('Nintendo', 'console'), '58355D': ('Huawei', 'router'), '5835D9': ('Cisco', 'ap'), '583653': ('Apple', 'phone'), '5838DC': ('Tenda', 'router'), '583F54': ('LG', 'tv'),
    '58404E': ('Apple', 'phone'), '584120': ('TP-Link', 'router'), '5843AB': ('Oppo', 'phone'), '584498': ('Xiaomi', 'phone'), '584822': ('Sony', 'tv'), '584BBC': ('ZTE', 'router'),
    '5850ED': ('Hikvision', 'camera'), '5851A3': ('Apple', 'phone'), '585595': ('Apple', 'phone'), '5855CA': ('Apple', 'phone'), '58569F': ('Cisco', 'ap'), '5856AA': ('Apple', 'phone'),
    '5856C2': ('Huawei', 'router'), '585FF6': ('ZTE', 'router'), '58605F': ('Huawei', 'router'), '5864C4': ('Apple', 'phone'), '58666D': ('Apple', 'phone'), '586B14': ('Apple', 'phone'),
    '586C25': ('Intel', 'pc'), '586D0C': ('HP', 'pc'), '586D67': ('Intel', 'pc'), '586D8F': ('Cisco', 'ap'), '5872C9': ('ZTE', 'router'), '5873D1': ('Huawei', 'router'),
    '5873D8': ('Apple', 'phone'), '587961': ('Microsoft', 'pc'), '5879E0': ('Samsung', 'phone'), '587A6A': ('Oppo', 'phone'), '587F57': ('Apple', 'phone'), '587F66': ('Huawei', 'router'),
    '5882A8': ('Microsoft', 'pc'), '588336': ('Huawei', 'router'), '5885A2': ('Realme', 'phone'), '5885E9': ('Realme', 'phone'), '58879F': ('Huawei', 'router'), '588A5A': ('Dell', 'pc'),
    '588B1C': ('Cisco', 'ap'), '588C81': ('Espressif', 'iot'), '588D09': ('Cisco', 'ap'), '588FCF': ('Ezviz', 'camera'), '5891CF': ('Intel', 'pc'), '589204': ('ZTE', 'router'),
    '589351': ('Huawei', 'router'), '5893E8': ('Apple', 'phone'), '58946B': ('Intel', 'pc'), '5894AE': ('Huawei', 'router'), '58957E': ('Huawei', 'router'), '58960A': ('LG', 'tv'),
    '58961D': ('Intel', 'pc'), '58971E': ('Cisco', 'ap'), '5897BD': ('Cisco', 'ap'), '589A3E': ('Amazon', 'tv'), '58A023': ('Intel', 'pc'), '58A2B5': ('LG', 'tv'),
    '58A639': ('Samsung', 'phone'), '58A839': ('Intel', 'pc'), '58A8E8': ('Amazon', 'tv'), '58ABFB': ('Huawei', 'router'), '58AC78': ('Cisco', 'ap'), '58AD12': ('Apple', 'phone'),
    '58AE2B': ('Huawei', 'router'), '58AEA8': ('Huawei', 'router'), '58B035': ('Apple', 'phone'), '58B03E': ('Nintendo', 'console'), '58B10F': ('Samsung', 'phone'), '58B145': ('Espressif', 'iot'),
    '58B18F': ('Huawei', 'router'), '58B623': ('Xiaomi', 'phone'), '58B965': ('Apple', 'phone'), '58BAD4': ('Huawei', 'router'), '58BC27': ('Cisco', 'ap'), '58BDA3': ('Nintendo', 'console'),
    '58BE72': ('Huawei', 'router'), '58BF25': ('Espressif', 'iot'), '58BFEA': ('Cisco', 'ap'), '58C38B': ('Samsung', 'phone'), '58C5CB': ('Samsung', 'phone'), '58C6F0': ('Oppo', 'phone'),
    '58CB52': ('Google', 'phone'), '58CE2A': ('Intel', 'pc'), '58CF79': ('Espressif', 'iot'), '58D061': ('Huawei', 'router'), '58D312': ('ZTE', 'router'), '58D349': ('Apple', 'phone'),
    '58D56E': ('D-Link', 'router'), '58D61F': ('Ubiquiti', 'ap'), '58D697': ('Oppo', 'phone'), '58D759': ('Huawei', 'router'), '58D812': ('TP-Link', 'router'), '58D9C3': ('Motorola', 'phone'),
    '58D9D5': ('Tenda', 'router'), '58DF59': ('Cisco', 'ap'), '58E28F': ('Apple', 'phone'), '58E488': ('Amazon', 'tv'), '58E6BA': ('Apple', 'phone'), '58E6C5': ('Espressif', 'iot'),
    '58EA1F': ('Xiaomi', 'phone'), '58ED99': ('ZTE', 'router'), '58F2FC': ('Huawei', 'router'), '58F39C': ('Cisco', 'ap'), '58F8D7': ('Huawei', 'router'), '58F987': ('Huawei', 'router'),
    '58FB3E': ('Huawei', 'router'), '58FB84': ('Intel', 'pc'), '58FDB1': ('LG', 'tv'), '58FE7E': ('ZTE', 'router'), '58FFA1': ('ZTE', 'router'), '5C013B': ('Espressif', 'iot'),
    '5C0214': ('Xiaomi', 'phone'), '5C0339': ('Huawei', 'router'), '5C0610': ('Cisco', 'ap'), '5C07A6': ('Huawei', 'router'), '5C0947': ('Apple', 'phone'), '5C0979': ('Huawei', 'router'),
    '5C0A5B': ('Samsung', 'phone'), '5C0B3B': ('Huawei', 'router'), '5C0CE6': ('Nintendo', 'console'), '5C101E': ('ZTE', 'router'), '5C10C5': ('Samsung', 'phone'), '5C13AC': ('Apple', 'phone'),
    '5C13CC': ('Apple', 'phone'), '5C1648': ('Oppo', 'phone'), '5C167D': ('Huawei', 'router'), '5C1720': ('Huawei', 'router'), '5C17CF': ('OnePlus', 'phone'), '5C1BF4': ('Apple', 'phone'),
    '5C1DD9': ('Apple', 'phone'), '5C23C2': ('Apple', 'phone'), '5C260A': ('Dell', 'pc'), '5C2D4A': ('MSI', 'pc'), '5C2E59': ('Samsung', 'phone'), '5C3192': ('Cisco', 'ap'),
    '5C337B': ('Google', 'phone'), '5C345B': ('Hikvision', 'camera'), '5C36B8': ('TCL', 'tv'), '5C3A3D': ('ZTE', 'router'), '5C3C27': ('Samsung', 'phone'), '5C3E06': ('Cisco', 'ap'),
    '5C3E1B': ('Apple', 'phone'), '5C4071': ('Xiaomi', 'phone'), '5C415A': ('Amazon', 'tv'), '5C4879': ('Huawei', 'router'), '5C497D': ('Samsung', 'phone'), '5C4CA9': ('Huawei', 'router'),
    '5C4DBF': ('ZTE', 'router'), '5C5015': ('Cisco', 'ap'), '5C50D9': ('Apple', 'phone'), '5C5136': ('Samsung', 'phone'), '5C514F': ('Intel', 'pc'), '5C5181': ('Samsung', 'phone'),
    '5C5188': ('Motorola', 'phone'), '5C521E': ('Nintendo', 'console'), '5C5230': ('Apple', 'phone'), '5C5284': ('Apple', 'phone'), '5C546D': ('Huawei', 'router'), '5C579B': ('Cisco', 'ap'),
    '5C5948': ('Apple', 'phone'), '5C5AC7': ('Cisco', 'ap'), '5C5E0A': ('Samsung', 'phone'), '5C5EBB': ('Huawei', 'router'), '5C5F67': ('Intel', 'pc'), '5C6117': ('Huawei', 'router'),
    '5C625A': ('Canon', 'printer'), '5C628B': ('TP-Link', 'router'), '5C636C': ('Cisco', 'ap'), '5C63BF': ('TP-Link', 'router'), '5C647A': ('Huawei', 'router'), '5C64F1': ('Cisco', 'ap'),
    '5C666C': ('Oppo', 'phone'), '5C6783': ('Intel', 'pc'), '5C7017': ('Apple', 'phone'), '5C7075': ('Huawei', 'router'), '5C70A3': ('LG', 'tv'), '5C710D': ('Cisco', 'ap'),
    '5C78F8': ('Huawei', 'router'), '5C7D5E': ('Huawei', 'router'), '5C7DAE': ('ZTE', 'router'), '5C80B6': ('Intel', 'pc'), '5C838F': ('Cisco', 'ap'), '5C843C': ('Sony', 'tv'),
    '5C8505': ('Huawei', 'router'), '5C865C': ('Samsung', 'phone'), '5C8730': ('Apple', 'phone'), '5C879C': ('Intel', 'pc'), '5C899A': ('TP-Link', 'router'), '5C89BC': ('Apple', 'phone'),
    '5C8A38': ('HP', 'pc'), '5C8B6B': ('Amazon', 'tv'), '5C8D4E': ('Apple', 'phone'), '5C9157': ('Huawei', 'router'), '5C9175': ('Apple', 'phone'), '5C95AE': ('Apple', 'phone'),
    '5C9666': ('Sony', 'tv'), '5C969D': ('Apple', 'phone'), '5C97F3': ('Apple', 'phone'), '5C9960': ('Samsung', 'phone'), '5C9977': ('Apple', 'phone'), '5C9AA1': ('Huawei', 'router'),
    '5C9BA6': ('Apple', 'phone'), '5CA06C': ('Realme', 'phone'), '5CA12E': ('Apple', 'phone'), '5CA39D': ('Samsung', 'phone'), '5CA47D': ('HP', 'pc'), '5CA48A': ('Cisco', 'ap'),
    '5CA4F4': ('ZTE', 'router'), '5CA62D': ('Cisco', 'ap'), '5CA64F': ('TP-Link', 'router'), '5CA6E6': ('TP-Link', 'router'), '5CA86A': ('Huawei', 'router'), '5CAC3D': ('Samsung', 'phone'),
    '5CAD76': ('TCL', 'tv'), '5CADBA': ('Apple', 'phone'), '5CADCF': ('Apple', 'phone'), '5CAF06': ('LG', 'tv'), '5CB00A': ('Huawei', 'router'), '5CB12E': ('Cisco', 'ap'),
    '5CB26D': ('Intel', 'pc'), '5CB395': ('Huawei', 'router'), '5CB43E': ('Huawei', 'router'), '5CB47E': ('Intel', 'pc'), '5CB524': ('Sony', 'tv'), '5CB8B7': ('Apple', 'phone'),
    '5CB901': ('HP', 'pc'), '5CBA2C': ('HP', 'pc'), '5CBA37': ('Microsoft', 'pc'), '5CBBEE': ('ZTE', 'router'), '5CBD9A': ('Huawei', 'router'), '5CC0A0': ('Huawei', 'router'),
    '5CC1D7': ('Samsung', 'phone'), '5CC1F2': ('Huawei', 'router'), '5CC307': ('Huawei', 'router'), '5CC5D4': ('Intel', 'pc'), '5CC787': ('Huawei', 'router'), '5CC9D3': ('Amazon', 'tv'),
    '5CCA1A': ('Microsoft', 'pc'), '5CCB99': ('Samsung', 'phone'), '5CCD5B': ('Intel', 'pc'), '5CCF7F': ('Espressif', 'iot'), '5CD06E': ('Xiaomi', 'phone'), '5CD2E4': ('Intel', 'pc'),
    '5CD33D': ('Samsung', 'phone'), '5CD89E': ('Huawei', 'router'), '5CD998': ('D-Link', 'router'), '5CDC49': ('Samsung', 'phone'), '5CE0C5': ('Intel', 'pc'), '5CE176': ('Cisco', 'ap'),
    '5CE42A': ('Intel', 'pc'), '5CE50C': ('Xiaomi', 'phone'), '5CE747': ('Huawei', 'router'), '5CE883': ('Huawei', 'router'), '5CE8EB': ('Samsung', 'phone'), '5CE91E': ('Apple', 'phone'),
    '5CE931': ('TP-Link', 'router'), '5CEB52': ('ZTE', 'router'), '5CED8C': ('HP', 'pc'), '5CEDF4': ('Samsung', 'phone'), '5CF51A': ('Dahua', 'camera'), '5CF5DA': ('Apple', 'phone'),
    '5CF6DC': ('Samsung', 'phone'), '5CF7E6': ('Apple', 'phone'), '5CF938': ('Apple', 'phone'), '5CF96A': ('Huawei', 'router'), '5CF9DD': ('Dell', 'pc'), '5CFC66': ('Cisco', 'ap'),
    '5CFFA9': ('ZTE', 'router'), '600194': ('Espressif', 'iot'), '6001B1': ('Huawei', 'router'), '600308': ('Apple', 'phone'), '6006E3': ('Apple', 'phone'), '6007C4': ('Oppo', 'phone'),
    '600810': ('Huawei', 'router'), '600F6B': ('Apple', 'phone'), '60109E': ('Huawei', 'router'), '60123C': ('Huawei', 'router'), '60128B': ('Canon', 'printer'), '601466': ('ZTE', 'router'),
    '60156F': ('TP-Link', 'router'), '60183A': ('Huawei', 'router'), '601888': ('ZTE', 'router'), '601895': ('Dell', 'pc'), '601AC7': ('Nintendo', 'console'), '601D91': ('Motorola', 'phone'),
    '601F56': ('Huawei', 'router'), '602101': ('Oppo', 'phone'), '602232': ('Ubiquiti', 'ap'), '6025ED': ('HP', 'pc'), '6026AA': ('Cisco', 'ap'), '6026EF': ('HP', 'pc'),
    '60292B': ('TP-Link', 'router'), '602AD0': ('Cisco', 'ap'), '602E20': ('Huawei', 'router'), '602ED5': ('Apple', 'phone'), '6030B3': ('Huawei', 'router'), '6030D4': ('Apple', 'phone'),
    '6032B1': ('TP-Link', 'router'), '60334B': ('Apple', 'phone'), '6036DD': ('Intel', 'pc'), '603A7C': ('TP-Link', 'router'), '603AAF': ('Samsung', 'phone'), '603CEE': ('LG', 'tv'),
    '603D29': ('Huawei', 'router'), '603E5F': ('Apple', 'phone'), '60415A': ('Google', 'phone'), '60452E': ('Intel', 'pc'), '6045BD': ('Microsoft', 'pc'), '6045CB': ('ASUSTek', 'pc'),
    '604DE1': ('Huawei', 'router'), '604F5B': ('Huawei', 'router'), '605355': ('Huawei', 'router'), '605375': ('Huawei', 'router'), '6055F9': ('Espressif', 'iot'), '6056B1': ('Huawei', 'router'),
    '605718': ('Intel', 'pc'), '6057C8': ('Apple', 'phone'), '605B30': ('Dell', 'pc'), '605E4F': ('Huawei', 'router'), '605FAA': ('Huawei', 'router'), '60634C': ('D-Link', 'router'),
    '606525': ('Apple', 'phone'), '606720': ('Intel', 'pc'), '60684E': ('Samsung', 'phone'), '606944': ('Apple', 'phone'), '606BB3': ('ZTE', 'router'), '606BBD': ('Samsung', 'phone'),
    '606BFF': ('Nintendo', 'console'), '606C66': ('Intel', 'pc'), '606EE8': ('Xiaomi', 'phone'), '60706C': ('Google', 'phone'), '6070C0': ('Apple', 'phone'), '60735C': ('Cisco', 'ap'),
    '6073BC': ('ZTE', 'router'), '60756C': ('LG', 'tv'), '6077E2': ('Samsung', 'phone'), '6079C9': ('Huawei', 'router'), '607EC9': ('Apple', 'phone'), '607ECD': ('Huawei', 'router'),
    '607EDD': ('Microsoft', 'pc'), '607FCB': ('Samsung', 'phone'), '608110': ('Apple', 'phone'), '608246': ('Apple', 'phone'), '608306': ('Huawei', 'router'), '608334': ('Huawei', 'router'),
    '608373': ('Apple', 'phone'), '6083E7': ('TP-Link', 'router'), '608B0E': ('Apple', 'phone'), '608C4A': ('Apple', 'phone'), '608D28': ('Motorola', 'phone'), '608E08': ('Samsung', 'phone'),
    '608F5C': ('Samsung', 'phone'), '609217': ('Apple', 'phone'), '6092C8': ('Roku', 'tv'), '609316': ('Apple', 'phone'), '609578': ('Samsung', 'phone'), '6095BD': ('Apple', 'phone'),
    '6096A4': ('Huawei', 'router'), '6099D1': ('Lenovo', 'pc'), '609AC1': ('Apple', 'phone'), '609BB4': ('Huawei', 'router'), '60A10A': ('Samsung', 'phone'), '60A2C6': ('Huawei', 'router'),
    '60A37D': ('Apple', 'phone'), '60A3E3': ('TP-Link', 'router'), '60A44C': ('ASUSTek', 'pc'), '60A4B7': ('TP-Link', 'router'), '60A4D0': ('Samsung', 'phone'), '60A5E2': ('Intel', 'pc'),
    '60A6C5': ('Huawei', 'router'), '60A751': ('Huawei', 'router'), '60A954': ('Cisco', 'ap'), '60AAEF': ('Huawei', 'router'), '60AB67': ('Xiaomi', 'phone'), '60AF6D': ('Samsung', 'phone'),
    '60B0E8': ('Huawei', 'router'), '60B4A2': ('Samsung', 'phone'), '60B76E': ('Google', 'phone'), '60B9C0': ('Cisco', 'ap'), '60BBEB': ('Huawei', 'router'), '60BD83': ('Huawei', 'router'),
    '60BEB5': ('Motorola', 'phone'), '60BEC4': ('Apple', 'phone'), '60C547': ('Apple', 'phone'), '60C5AD': ('Samsung', 'phone'), '60C727': ('Amazon', 'tv'), '60C7BE': ('Realme', 'phone'),
    '60C807': ('Apple', 'phone'), '60CA3A': ('Apple', 'phone'), '60CE41': ('Huawei', 'router'), '60CF84': ('ASUSTek', 'pc'), '60D039': ('Apple', 'phone'), '60D0A9': ('Samsung', 'phone'),
    '60D178': ('Cisco', 'ap'), '60D4E9': ('Oppo', 'phone'), '60D755': ('Huawei', 'router'), '60D9A0': ('Lenovo', 'pc'), '60D9C7': ('Apple', 'phone'), '60DD70': ('Apple', 'phone'),
    '60DD8E': ('Intel', 'pc'), '60DE18': ('Apple', 'phone'), '60DE44': ('Huawei', 'router'), '60DE94': ('Huawei', 'router'), '60DEF3': ('Huawei', 'router'), '60E327': ('TP-Link', 'router'),
    '60E32B': ('Intel', 'pc'), '60E3AC': ('LG', 'tv'), '60E5D8': ('ZTE', 'router'), '60E701': ('Huawei', 'router'), '60F18A': ('Huawei', 'router'), '60F262': ('Intel', 'pc'),
    '60F445': ('Apple', 'phone'), '60F549': ('Apple', 'phone'), '60F677': ('Intel', 'pc'), '60F723': ('Xiaomi', 'phone'), '60F81D': ('Apple', 'phone'), '60FA9D': ('Huawei', 'router'),
    '60FACD': ('Apple', 'phone'), '60FB42': ('Apple', 'phone'), '60FDA6': ('Apple', 'phone'), '60FEC5': ('Apple', 'phone'), '60FF12': ('Samsung', 'phone'), '64006A': ('Dell', 'pc'),
    '6400F1': ('Cisco', 'ap'), '64037F': ('Samsung', 'phone'), '64078C': ('Huawei', 'router'), '6407F6': ('Samsung', 'phone'), '640864': ('Cisco', 'ap'), '640980': ('Xiaomi', 'phone'),
    '640BD7': ('Apple', 'phone'), '640C91': ('Apple', 'phone'), '640D22': ('LG', 'tv'), '6411A4': ('Motorola', 'phone'), '641225': ('Cisco', 'ap'), '64136C': ('ZTE', 'router'),
    '6413AB': ('Huawei', 'router'), '64168D': ('Cisco', 'ap'), '6416F0': ('Huawei', 'router'), '6417CD': ('Samsung', 'phone'), '641B2F': ('Samsung', 'phone'), '641CAE': ('Samsung', 'phone'),
    '641CB0': ('Samsung', 'phone'), '64200C': ('Apple', 'phone'), '642315': ('Huawei', 'router'), '64244D': ('Ezviz', 'camera'), '642753': ('Huawei', 'router'), '642943': ('D-Link', 'router'),
    '6429FF': ('Huawei', 'router'), '642CAC': ('Huawei', 'router'), '642E41': ('Huawei', 'router'), '642F1C': ('Huawei', 'router'), '642F4F': ('Microsoft', 'pc'), '643135': ('Apple', 'phone'),
    '643150': ('HP', 'pc'), '6432A8': ('Intel', 'pc'), '643AEA': ('Cisco', 'ap'), '643E0A': ('Huawei', 'router'), '643E8C': ('Huawei', 'router'), '6441E6': ('Apple', 'phone'),
    '644842': ('Apple', 'phone'), '64497D': ('Intel', 'pc'), '644A7D': ('Intel', 'pc'), '644C36': ('Intel', 'pc'), '645106': ('HP', 'pc'), '6451F4': ('Huawei', 'router'),
    '6453E0': ('Huawei', 'router'), '645601': ('TP-Link', 'router'), '6456B5': ('Samsung', 'phone'), '6457BA': ('Intel', 'pc'), '645A36': ('Apple', 'phone'), '645AED': ('Apple', 'phone'),
    '645D86': ('Intel', 'pc'), '645DF4': ('Samsung', 'phone'), '645E10': ('Huawei', 'router'), '646140': ('Huawei', 'router'), '646306': ('Xiaomi', 'phone'), '64644A': ('Xiaomi', 'phone'),
    '6466B3': ('TP-Link', 'router'), '6466D8': ('Samsung', 'phone'), '6467CD': ('Huawei', 'router'), '646CB2': ('Samsung', 'phone'), '646D2F': ('Apple', 'phone'), '646D4E': ('Huawei', 'router'),
    '646D6C': ('Huawei', 'router'), '646E60': ('ZTE', 'router'), '646E97': ('TP-Link', 'router'), '646EE0': ('Intel', 'pc'), '647002': ('TP-Link', 'router'), '647033': ('Apple', 'phone'),
    '647520': ('ZTE', 'router'), '6476BA': ('Apple', 'phone'), '647791': ('Samsung', 'phone'), '647924': ('Huawei', 'router'), '6479F0': ('Intel', 'pc'), '647BCE': ('Samsung', 'phone'),
    '648099': ('Intel', 'pc'), '648505': ('ZTE', 'router'), '64876C': ('Huawei', 'router'), '648914': ('Espressif', 'iot'), '64899A': ('LG', 'tv'), '6489F1': ('Samsung', 'phone'),
    '648F3E': ('Cisco', 'ap'), '6490C1': ('Xiaomi', 'phone'), '64956C': ('LG', 'tv'), '649ABE': ('Apple', 'phone'), '649D38': ('Google', 'phone'), '649E31': ('Xiaomi', 'phone'),
    '649EF3': ('Cisco', 'ap'), '64A0E7': ('Cisco', 'ap'), '64A198': ('Huawei', 'router'), '64A200': ('Xiaomi', 'phone'), '64A28A': ('Huawei', 'router'), '64A2F9': ('OnePlus', 'phone'),
    '64A3CB': ('Apple', 'phone'), '64A5C3': ('Apple', 'phone'), '64A651': ('Huawei', 'router'), '64A963': ('Huawei', 'router'), '64ACE0': ('Samsung', 'phone'), '64AE0C': ('Cisco', 'ap'),
    '64B0A6': ('Apple', 'phone'), '64B0E8': ('Huawei', 'router'), '64B310': ('Samsung', 'phone'), '64B473': ('Xiaomi', 'phone'), '64B5C6': ('Nintendo', 'console'), '64B5F2': ('Samsung', 'phone'),
    '64B708': ('Espressif', 'iot'), '64B853': ('Samsung', 'phone'), '64B94E': ('Dell', 'pc'), '64B9E8': ('Apple', 'phone'), '64BAA4': ('ZTE', 'router'), '64BC0C': ('LG', 'tv'),
    '64BC43': ('Huawei', 'router'), '64BC58': ('Intel', 'pc'), '64BD6D': ('Apple', 'phone'), '64BF6B': ('Huawei', 'router'), '64C045': ('Apple', 'phone'), '64C2DE': ('LG', 'tv'),
    '64C394': ('Huawei', 'router'), '64C6D2': ('Epson', 'printer'), '64C753': ('Apple', 'phone'), '64C905': ('Apple', 'phone'), '64C9F1': ('Amazon', 'tv'), '64CA80': ('Realme', 'phone'),
    '64CC2E': ('Xiaomi', 'phone'), '64CDC2': ('Amazon', 'tv'), '64D0D6': ('Samsung', 'phone'), '64D2C4': ('Apple', 'phone'), '64D4DA': ('Intel', 'pc'), '64D562': ('Huawei', 'router'),
    '64D69A': ('Intel', 'pc'), '64D7C0': ('Huawei', 'router'), '64D814': ('Cisco', 'ap'), '64D989': ('Cisco', 'ap'), '64DB38': ('ZTE', 'router'), '64DB43': ('Motorola', 'phone'),
    '64DB8B': ('Hikvision', 'camera'), '64DDE9': ('Xiaomi', 'phone'), '64DE6D': ('Intel', 'pc'), '64E4A5': ('LG', 'tv'), '64E682': ('Apple', 'phone'), '64E7D8': ('Samsung', 'phone'),
    '64E833': ('Espressif', 'iot'), '64E881': ('HP', 'pc'), '64E950': ('Cisco', 'ap'), '64EB8C': ('Epson', 'printer'), '64EB94': ('ZTE', 'router'), '64F2FB': ('Ezviz', 'camera'),
    '64F69D': ('Cisco', 'ap'), '64F705': ('Huawei', 'router'), '64F81C': ('Huawei', 'router'), '64FD29': ('Dahua', 'camera'), '64FF06': ('Cisco', 'ap'), '680125': ('Amazon', 'tv'),
    '680489': ('Cisco', 'ap'), '680571': ('Samsung', 'phone'), '6805CA': ('Intel', 'pc'), '680715': ('Intel', 'pc'), '680927': ('Apple', 'phone'), '680947': ('Espressif', 'iot'),
    '681324': ('Huawei', 'router'), '6813F3': ('Amazon', 'tv'), '6815E4': ('Cisco', 'ap'), '681729': ('Intel', 'pc'), '681A47': ('Apple', 'phone'), '681AB2': ('ZTE', 'router'),
    '681BEF': ('Huawei', 'router'), '681C52': ('Cisco', 'ap'), '6822E5': ('Huawei', 'router'), '6825DD': ('Espressif', 'iot'), '682737': ('Samsung', 'phone'), '68275F': ('ZTE', 'router'),
    '68286C': ('Sony', 'tv'), '6828CF': ('HP', 'pc'), '682ADD': ('ZTE', 'router'), '682C7B': ('Cisco', 'ap'), '682E3C': ('Ubiquiti', 'ap'), '682F67': ('Apple', 'phone'),
    '683036': ('Apple', 'phone'), '683045': ('Huawei', 'router'), '683421': ('Intel', 'pc'), '6837E9': ('Amazon', 'tv'), '683A1E': ('Cisco', 'ap'), '683B09': ('Apple', 'phone'),
    '683B78': ('Cisco', 'ap'), '683E26': ('Intel', 'pc'), '683EC0': ('Apple', 'phone'), '684465': ('Apple', 'phone'), '684571': ('Huawei', 'router'), '6845CC': ('Apple', 'phone'),
    '6847C5': ('Intel', 'pc'), '684898': ('Samsung', 'phone'), '684983': ('Huawei', 'router'), '684992': ('Cisco', 'ap'), '684A5F': ('Apple', 'phone'), '684AAE': ('Huawei', 'router'),
    '684AE9': ('Samsung', 'phone'), '684C25': ('Huawei', 'router'), '684DB6': ('Xiaomi', 'phone'), '684F64': ('Dell', 'pc'), '685134': ('HP', 'pc'), '68545A': ('Intel', 'pc'),
    '6854FD': ('Amazon', 'tv'), '6855D4': ('Epson', 'printer'), '68572D': ('Tuya', 'iot'), '685ACF': ('Samsung', 'phone'), '685B35': ('Apple', 'phone'), '685D43': ('Intel', 'pc'),
    '685EDD': ('Apple', 'phone'), '686372': ('Huawei', 'router'), '68644B': ('Apple', 'phone'), '686725': ('Espressif', 'iot'), '686CE6': ('Microsoft', 'pc'), '686DBC': ('Hikvision', 'camera'),
    '687161': ('Cisco', 'ap'), '687251': ('Ubiquiti', 'ap'), '6872C3': ('Samsung', 'phone'), '68764F': ('Sony', 'tv'), '687724': ('TP-Link', 'router'), '6877DA': ('ZTE', 'router'),
    '687909': ('Cisco', 'ap'), '687A64': ('Intel', 'pc'), '687D6B': ('Samsung', 'phone'), '687DAC': ('Samsung', 'phone'), '687DB4': ('Cisco', 'ap'), '687F74': ('Cisco', 'ap'),
    '687FF0': ('TP-Link', 'router'), '6881E0': ('Huawei', 'router'), '6883CB': ('Apple', 'phone'), '6885A4': ('Oppo', 'phone'), '6886A7': ('Cisco', 'ap'), '68871C': ('Motorola', 'phone'),
    '6887BD': ('ZTE', 'router'), '6887C6': ('Cisco', 'ap'), '6889C1': ('Huawei', 'router'), '688AF0': ('ZTE', 'router'), '688F84': ('Huawei', 'router'), '689268': ('Motorola', 'phone'),
    '68944A': ('ZTE', 'router'), '68951B': ('Huawei', 'router'), '68962E': ('Huawei', 'router'), '68967B': ('Apple', 'phone'), '6899CD': ('Cisco', 'ap'), '689A87': ('Amazon', 'tv'),
    '689B43': ('Huawei', 'router'), '689C70': ('Apple', 'phone'), '689CE2': ('Cisco', 'ap'), '689DD2': ('Espressif', 'iot'), '689E0B': ('Cisco', 'ap'), '689E29': ('ZTE', 'router'),
    '689E6A': ('Huawei', 'router'), '689FD4': ('Amazon', 'tv'), '689FF0': ('ZTE', 'router'), '68A03E': ('Huawei', 'router'), '68A0F6': ('Huawei', 'router'), '68A46A': ('Huawei', 'router'),
    '68A593': ('Apple', 'phone'), '68A729': ('Apple', 'phone'), '68A828': ('Huawei', 'router'), '68A86D': ('Apple', 'phone'), '68AB1E': ('Apple', 'phone'), '68ABBC': ('Xiaomi', 'phone'),
    '68AE20': ('Apple', 'phone'), '68B599': ('HP', 'pc'), '68B5E3': ('Huawei', 'router'), '68B691': ('Amazon', 'tv'), '68B6B3': ('Espressif', 'iot'), '68B8BB': ('Xiaomi', 'phone'),
    '68BAE6': ('TP-Link', 'router'), '68BC0C': ('Cisco', 'ap'), '68BDAB': ('Cisco', 'ap'), '68BFC4': ('Samsung', 'phone'), '68C44C': ('Xiaomi', 'phone'), '68C44D': ('Motorola', 'phone'),
    '68C63A': ('Espressif', 'iot'), '68C6AC': ('Intel', 'pc'), '68CAC4': ('Apple', 'phone'), '68CAE4': ('Cisco', 'ap'), '68CC6E': ('Huawei', 'router'), '68D79A': ('Ubiquiti', 'ap'),
    '68D927': ('Huawei', 'router'), '68D93C': ('Apple', 'phone'), '68D972': ('Cisco', 'ap'), '68DBCA': ('Apple', 'phone'), '68DBF5': ('Amazon', 'tv'), '68DDB7': ('TP-Link', 'router'),
    '68DFDD': ('Xiaomi', 'phone'), '68DFE4': ('Samsung', 'phone'), '68E209': ('Huawei', 'router'), '68E580': ('Apple', 'phone'), '68E59E': ('Cisco', 'ap'), '68E7C2': ('Samsung', 'phone'),
    '68EBAE': ('Samsung', 'phone'), '68ECC5': ('Intel', 'pc'), '68EE8F': ('Espressif', 'iot'), '68EE96': ('Cisco', 'ap'), '68EF43': ('Apple', 'phone'), '68EFBD': ('Cisco', 'ap'),
    '68EFDC': ('Apple', 'phone'), '68F017': ('Google', 'phone'), '68F543': ('Huawei', 'router'), '68F63B': ('Amazon', 'tv'), '68F7D8': ('Microsoft', 'pc'), '68F90F': ('Intel', 'pc'),
    '68FB7E': ('Apple', 'phone'), '68FCB6': ('Oppo', 'phone'), '68FCCA': ('Samsung', 'phone'), '68FE71': ('Espressif', 'iot'), '68FEF7': ('Apple', 'phone'), '68FF7B': ('TP-Link', 'router'),
    '6C006B': ('Samsung', 'phone'), '6C028C': ('Huawei', 'router'), '6C0309': ('Cisco', 'ap'), '6C03B5': ('Cisco', 'ap'), '6C047A': ('Huawei', 'router'), '6C0699': ('Xiaomi', 'phone'),
    '6C06D6': ('Huawei', 'router'), '6C0C9A': ('Amazon', 'tv'), '6C0DC4': ('Xiaomi', 'phone'), '6C0E0D': ('Sony', 'tv'), '6C11BA': ('ZTE', 'router'), '6C1270': ('Apple', 'phone'),
    '6C13D5': ('Cisco', 'ap'), '6C146E': ('Huawei', 'router'), '6C1544': ('Microsoft', 'pc'), '6C1632': ('Huawei', 'router'), '6C198F': ('D-Link', 'router'), '6C19C0': ('Apple', 'phone'),
    '6C1A75': ('Huawei', 'router'), '6C1C71': ('Dahua', 'camera'), '6C1D2C': ('Huawei', 'router'), '6C1F8A': ('Apple', 'phone'), '6C2056': ('Cisco', 'ap'), '6C23B9': ('Sony', 'tv'),
    '6C2483': ('Microsoft', 'pc'), '6C2636': ('Huawei', 'router'), '6C2779': ('Microsoft', 'pc'), '6C2995': ('Intel', 'pc'), '6C29D2': ('Cisco', 'ap'), '6C2B59': ('Dell', 'pc'),
    '6C2F2C': ('Samsung', 'phone'), '6C2F80': ('Intel', 'pc'), '6C2F8A': ('Samsung', 'phone'), '6C2FA0': ('Espressif', 'iot'), '6C310E': ('Cisco', 'ap'), '6C3491': ('Huawei', 'router'),
    '6C3AFF': ('Apple', 'phone'), '6C3BE5': ('HP', 'pc'), '6C3C7C': ('Canon', 'printer'), '6C3C8C': ('Dell', 'pc'), '6C3DD8': ('Espressif', 'iot'), '6C3E6D': ('Apple', 'phone'),
    '6C4008': ('Apple', 'phone'), '6C410E': ('Cisco', 'ap'), '6C416A': ('Cisco', 'ap'), '6C41DE': ('Huawei', 'router'), '6C442A': ('Huawei', 'router'), '6C483F': ('Xiaomi', 'phone'),
    '6C4A85': ('Apple', 'phone'), '6C4CBC': ('TP-Link', 'router'), '6C4CE2': ('Intel', 'pc'), '6C4D73': ('Apple', 'phone'), '6C4EF6': ('Cisco', 'ap'), '6C4FA1': ('Cisco', 'ap'),
    '6C504D': ('Cisco', 'ap'), '6C51BF': ('Huawei', 'router'), '6C51E4': ('Huawei', 'router'), '6C5563': ('Samsung', 'phone'), '6C558D': ('Huawei', 'router'), '6C55B1': ('Amazon', 'tv'),
    '6C5697': ('Amazon', 'tv'), '6C5AB0': ('TP-Link', 'router'), '6C5AB5': ('TCL', 'tv'), '6C5C14': ('Oppo', 'phone'), '6C5D3A': ('Microsoft', 'pc'), '6C5E3B': ('Cisco', 'ap'),
    '6C5F1C': ('Lenovo', 'pc'), '6C6016': ('OnePlus', 'phone'), '6C60D0': ('Huawei', 'router'), '6C626D': ('MSI', 'pc'), '6C63F8': ('Ubiquiti', 'ap'), '6C67EF': ('Huawei', 'router'),
    '6C688A': ('Amazon', 'tv'), '6C6A77': ('Intel', 'pc'), '6C6C0F': ('Huawei', 'router'), '6C6CD3': ('Cisco', 'ap'), '6C709F': ('Apple', 'phone'), '6C70CB': ('Samsung', 'phone'),
    '6C710D': ('Cisco', 'ap'), '6C71D2': ('Huawei', 'router'), '6C7220': ('D-Link', 'router'), '6C72E7': ('Apple', 'phone'), '6C7637': ('Huawei', 'router'), '6C7742': ('ZTE', 'router'),
    '6C77F0': ('Huawei', 'router'), '6C7DB7': ('Cisco', 'ap'), '6C7E67': ('Apple', 'phone'), '6C7F0C': ('Cisco', 'ap'), '6C7F49': ('Huawei', 'router'), '6C8243': ('Huawei', 'router'),
    '6C8336': ('Samsung', 'phone'), '6C8814': ('Intel', 'pc'), '6C8B2F': ('ZTE', 'router'), '6C8BD3': ('Cisco', 'ap'), '6C8D77': ('Cisco', 'ap'), '6C8DC1': ('Apple', 'phone'),
    '6C8FB5': ('Microsoft', 'pc'), '6C9466': ('Intel', 'pc'), '6C94F8': ('Apple', 'phone'), '6C96CF': ('Apple', 'phone'), '6C976D': ('Motorola', 'phone'), '6C9989': ('Cisco', 'ap'),
    '6C999D': ('Amazon', 'tv'), '6C9CED': ('Cisco', 'ap'), '6CA100': ('Intel', 'pc'), '6CA75F': ('ZTE', 'router'), '6CAB05': ('Cisco', 'ap'), '6CAB31': ('Apple', 'phone'),
    '6CACC2': ('Samsung', 'phone'), '6CB0CE': ('Netgear', 'router'), '6CB133': ('Apple', 'phone'), '6CB158': ('TP-Link', 'router'), '6CB227': ('Sony', 'tv'), '6CB2AE': ('Cisco', 'ap'),
    '6CB456': ('Espressif', 'iot'), '6CB4FD': ('Huawei', 'router'), '6CB749': ('Huawei', 'router'), '6CB7E2': ('Huawei', 'router'), '6CB7F4': ('Samsung', 'phone'), '6CB881': ('ZTE', 'router'),
    '6CC217': ('HP', 'pc'), '6CC26B': ('Apple', 'phone'), '6CC3B2': ('Cisco', 'ap'), '6CC49F': ('HP', 'pc'), '6CC4AF': ('Espressif', 'iot'), '6CC7EC': ('Samsung', 'phone'),
    '6CC840': ('Espressif', 'iot'), '6CCDD6': ('Netgear', 'router'), '6CD008': ('ZTE', 'router'), '6CD032': ('LG', 'tv'), '6CD1E5': ('Huawei', 'router'), '6CD2BA': ('ZTE', 'router'),
    '6CD63F': ('Huawei', 'router'), '6CD68A': ('LG', 'tv'), '6CD6E3': ('Cisco', 'ap'), '6CD704': ('Huawei', 'router'), '6CD71F': ('Oppo', 'phone'), '6CDD30': ('Cisco', 'ap'),
    '6CDDBC': ('Samsung', 'phone'), '6CDEA9': ('Cisco', 'ap'), '6CE210': ('Espressif', 'iot'), '6CE5C9': ('Apple', 'phone'), '6CE85C': ('Apple', 'phone'), '6CE873': ('TP-Link', 'router'),
    '6CE874': ('Huawei', 'router'), '6CEBB6': ('Huawei', 'router'), '6CEFBD': ('Cisco', 'ap'), '6CF2D8': ('Canon', 'printer'), '6CF373': ('Samsung', 'phone'), '6CF37F': ('HP', 'pc'),
    '6CF6DA': ('Intel', 'pc'), '6CF784': ('Xiaomi', 'phone'), '6CFA89': ('Cisco', 'ap'), '6CFE54': ('Intel', 'pc'), '7001B5': ('Cisco', 'ap'), '70039F': ('Espressif', 'iot'),
    '70041D': ('Espressif', 'iot'), '700514': ('LG', 'tv'), '700810': ('Intel', 'pc'), '700971': ('Samsung', 'phone'), '700B4F': ('Cisco', 'ap'), '700F6A': ('Cisco', 'ap'),
    '70105C': ('Cisco', 'ap'), '70106F': ('HP', 'pc'), '70110E': ('ZTE', 'router'), '701124': ('Apple', 'phone'), '701384': ('Apple', 'phone'), '7014A6': ('Apple', 'phone'),
    '7015FB': ('Intel', 'pc'), '7018A7': ('Cisco', 'ap'), '70192F': ('Huawei', 'router'), '701AB8': ('Intel', 'pc'), '701CE7': ('Intel', 'pc'), '701F3C': ('Samsung', 'phone'),
    '701F53': ('Cisco', 'ap'), '70217F': ('Xiaomi', 'phone'), '7022FE': ('Apple', 'phone'), '702605': ('Sony', 'tv'), '702804': ('Realme', 'phone'), '70287D': ('Google', 'phone'),
    '70288B': ('Samsung', 'phone'), '702AD5': ('Samsung', 'phone'), '702C09': ('Nintendo', 'console'), '702E22': ('ZTE', 'router'), '702F35': ('Huawei', 'router'), '70317F': ('Apple', 'phone'),
    '703217': ('Intel', 'pc'), '703509': ('Cisco', 'ap'), '703A0E': ('HP', 'pc'), '703A51': ('Xiaomi', 'phone'), '703ACB': ('Google', 'phone'), '703C69': ('Apple', 'phone'),
    '703EAC': ('Apple', 'phone'), '7040FF': ('Huawei', 'router'), '704698': ('Huawei', 'router'), '70480F': ('Apple', 'phone'), '7048F7': ('Nintendo', 'console'), '704BCA': ('Espressif', 'iot'),
    '704CA2': ('Apple', 'phone'), '704D7B': ('ASUSTek', 'pc'), '704E6B': ('Huawei', 'router'), '704EE0': ('Samsung', 'phone'), '704F57': ('TP-Link', 'router'), '7054F5': ('Huawei', 'router'),
    '705681': ('Apple', 'phone'), '705A0F': ('HP', 'pc'), '705AAC': ('Samsung', 'phone'), '705E55': ('Realme', 'phone'), '705FA3': ('Xiaomi', 'phone'), '70617B': ('Cisco', 'ap'),
    '7062B8': ('D-Link', 'router'), '7062CB': ('Apple', 'phone'), '70662A': ('Sony', 'tv'), '7066B9': ('Huawei', 'router'), '70695A': ('Cisco', 'ap'), '706AC9': ('ZTE', 'router'),
    '706BB9': ('Cisco', 'ap'), '706D15': ('Cisco', 'ap'), '706E10': ('Huawei', 'router'), '706E6D': ('Cisco', 'ap'), '70700D': ('Apple', 'phone'), '707013': ('Huawei', 'router'),
    '70708B': ('Cisco', 'ap'), '7070AA': ('Amazon', 'tv'), '7070D5': ('Huawei', 'router'), '70720D': ('Lenovo', 'pc'), '70723C': ('Huawei', 'router'), '7072FE': ('Apple', 'phone'),
    '707362': ('Huawei', 'router'), '7073CB': ('Apple', 'phone'), '707990': ('Huawei', 'router'), '7079B3': ('Cisco', 'ap'), '707BE8': ('Huawei', 'router'), '707CE3': ('Huawei', 'router'),
    '707DB9': ('Cisco', 'ap'), '708105': ('Cisco', 'ap'), '7081EB': ('Apple', 'phone'), '7085C2': ('ASRock', 'pc'), '708976': ('Tuya', 'iot'), '708A09': ('Huawei', 'router'),
    '708BCD': ('ASUSTek', 'pc'), '708CB6': ('Huawei', 'router'), '708CF2': ('Apple', 'phone'), '7090B7': ('Huawei', 'router'), '709620': ('HP', 'pc'), '709684': ('Apple', 'phone'),
    '709751': ('Xiaomi', 'phone'), '709AC4': ('Huawei', 'router'), '709C45': ('Huawei', 'router'), '709CD1': ('Intel', 'pc'), '709E29': ('Sony', 'tv'), '709F2D': ('ZTE', 'router'),
    '70A04B': ('Intel', 'pc'), '70A2B3': ('Apple', 'phone'), '70A6CC': ('Intel', 'pc'), '70A741': ('Ubiquiti', 'ap'), '70A8A5': ('Microsoft', 'pc'), '70A8D3': ('Intel', 'pc'),
    '70A8E3': ('Huawei', 'router'), '70A983': ('Cisco', 'ap'), '70AD43': ('Amazon', 'tv'), '70AE2A': ('Apple', 'phone'), '70AED5': ('Apple', 'phone'), '70AF09': ('Espressif', 'iot'),
    '70B13D': ('Samsung', 'phone'), '70B306': ('Apple', 'phone'), '70B317': ('Cisco', 'ap'), '70B51A': ('Huawei', 'router'), '70B5E8': ('Dell', 'pc'), '70B8F6': ('Espressif', 'iot'),
    '70BB5B': ('Apple', 'phone'), '70BBE9': ('Xiaomi', 'phone'), '70BC10': ('Microsoft', 'pc'), '70BC48': ('Cisco', 'ap'), '70BD96': ('Cisco', 'ap'), '70BE8E': ('Huawei', 'router'),
    '70C288': ('Intel', 'pc'), '70C7F2': ('Huawei', 'router'), '70C9C6': ('Cisco', 'ap'), '70CA9B': ('Cisco', 'ap'), '70CD0D': ('Intel', 'pc'), '70CD60': ('Apple', 'phone'),
    '70CE8C': ('Samsung', 'phone'), '70CF49': ('Intel', 'pc'), '70D313': ('Huawei', 'router'), '70D379': ('Cisco', 'ap'), '70D823': ('Intel', 'pc'), '70D8C2': ('Intel', 'pc'),
    '70DA48': ('Cisco', 'ap'), '70DB98': ('Cisco', 'ap'), '70DDA8': ('Oppo', 'phone'), '70DDEF': ('Huawei', 'router'), '70DEE2': ('Apple', 'phone'), '70DF2F': ('Cisco', 'ap'),
    '70E422': ('Cisco', 'ap'), '70E72C': ('Apple', 'phone'), '70E997': ('Huawei', 'router'), '70EA1A': ('Cisco', 'ap'), '70EA5A': ('Apple', 'phone'), '70EBA5': ('Huawei', 'router'),
    '70ECE4': ('Apple', 'phone'), '70EF00': ('Apple', 'phone'), '70F087': ('Apple', 'phone'), '70F088': ('Nintendo', 'console'), '70F096': ('Cisco', 'ap'), '70F35A': ('Cisco', 'ap'),
    '70F8AE': ('Microsoft', 'pc'), '70F927': ('Samsung', 'phone'), '70F94A': ('Apple', 'phone'), '70FD45': ('Huawei', 'router'), '70FD46': ('Samsung', 'phone'), '7400E8': ('Huawei', 'router'),
    '74042B': ('Lenovo', 'pc'), '7404F1': ('Intel', 'pc'), '7405A5': ('TP-Link', 'router'), '740AE1': ('Huawei', 'router'), '740C2E': ('Cisco', 'ap'), '740CEE': ('Huawei', 'router'),
    '740EA4': ('Apple', 'phone'), '7411B2': ('Cisco', 'ap'), '741348': ('Amazon', 'tv'), '74136A': ('Motorola', 'phone'), '7413EA': ('Intel', 'pc'), '7414D0': ('Apple', 'phone'),
    '741575': ('Xiaomi', 'phone'), '7415F5': ('Apple', 'phone'), '74190A': ('Samsung', 'phone'), '741BB2': ('Apple', 'phone'), '741EB1': ('Samsung', 'phone'), '7422BB': ('Huawei', 'router'),
    '742344': ('Xiaomi', 'phone'), '74238D': ('ZTE', 'router'), '742435': ('Huawei', 'router'), '7426AC': ('Cisco', 'ap'), '7426FF': ('ZTE', 'router'), '742869': ('Huawei', 'router'),
    '742917': ('Apple', 'phone'), '742959': ('Apple', 'phone'), '743174': ('Apple', 'phone'), '7433E9': ('ZTE', 'router'), '74342B': ('Huawei', 'router'), '743822': ('Xiaomi', 'phone'),
    '7438B7': ('Canon', 'printer'), '743989': ('TP-Link', 'router'), '743AF4': ('Intel', 'pc'), '743C24': ('Huawei', 'router'), '743CDE': ('HP', 'pc'), '743EEA': ('ZTE', 'router'),
    '743F8E': ('Apple', 'phone'), '743FC2': ('Hikvision', 'camera'), '744218': ('Apple', 'phone'), '74428B': ('Apple', 'phone'), '744401': ('Netgear', 'router'), '74452D': ('Huawei', 'router'),
    '74458A': ('Samsung', 'phone'), '74460D': ('HP', 'pc'), '7446A0': ('HP', 'pc'), '744AA4': ('ZTE', 'router'), '744D6D': ('Huawei', 'router'), '744DBD': ('Espressif', 'iot'),
    '7450CD': ('Huawei', 'router'), '7451BA': ('Xiaomi', 'phone'), '74547D': ('Cisco', 'ap'), '7458F3': ('Amazon', 'tv'), '745909': ('Huawei', 'router'), '745AAA': ('Huawei', 'router'),
    '745F00': ('Samsung', 'phone'), '7460FA': ('Huawei', 'router'), '7463C2': ('Huawei', 'router'), '74650C': ('Apple', 'phone'), '746DFA': ('Samsung', 'phone'), '746F88': ('ZTE', 'router'),
    '747069': ('Huawei', 'router'), '7470FD': ('Intel', 'pc'), '74718B': ('Apple', 'phone'), '7473B4': ('Apple', 'phone'), '747446': ('Google', 'phone'), '747548': ('Amazon', 'tv'),
    '74761F': ('Microsoft', 'pc'), '747786': ('Apple', 'phone'), '747827': ('Dell', 'pc'), '748114': ('Apple', 'phone'), '7483C2': ('Ubiquiti', 'ap'), '748469': ('Nintendo', 'console'),
    '74860B': ('Cisco', 'ap'), '748669': ('Oppo', 'phone'), '74866F': ('ZTE', 'router'), '74867A': ('Dell', 'pc'), '7486E2': ('Dell', 'pc'), '74872E': ('Huawei', 'router'),
    '74882A': ('Huawei', 'router'), '7488BB': ('Cisco', 'ap'), '748927': ('Espressif', 'iot'), '748B23': ('Samsung', 'phone'), '748D08': ('Apple', 'phone'), '748DAA': ('Huawei', 'router'),
    '748F3C': ('Apple', 'phone'), '748FBF': ('Oppo', 'phone'), '748FC2': ('Cisco', 'ap'), '749781': ('ZTE', 'router'), '749B89': ('Huawei', 'router'), '749D8F': ('Huawei', 'router'),
    '749E75': ('HP', 'pc'), '749EAF': ('Apple', 'phone'), '749EF5': ('Samsung', 'phone'), '74A02F': ('Cisco', 'ap'), '74A063': ('Huawei', 'router'), '74A2E6': ('Cisco', 'ap'),
    '74A528': ('Huawei', 'router'), '74A6CD': ('Apple', 'phone'), '74A722': ('LG', 'tv'), '74A78E': ('ZTE', 'router'), '74A7EA': ('Amazon', 'tv'), '74A981': ('Huawei', 'router'),
    '74AB93': ('Amazon', 'tv'), '74ACB9': ('Ubiquiti', 'ap'), '74AD98': ('Cisco', 'ap'), '74B059': ('Motorola', 'phone'), '74B57E': ('ZTE', 'router'), '74B587': ('Apple', 'phone'),
    '74B725': ('Huawei', 'router'), '74B8A8': ('Huawei', 'router'), '74BC6B': ('Intel', 'pc'), '74BEF3': ('Motorola', 'phone'), '74BFC0': ('Canon', 'printer'), '74C14F': ('Huawei', 'router'),
    '74C17E': ('LG', 'tv'), '74C246': ('Amazon', 'tv'), '74C412': ('Microsoft', 'pc'), '74C929': ('Dahua', 'camera'), '74CC40': ('Apple', 'phone'), '74D02B': ('ASUSTek', 'pc'),
    '74D21D': ('Huawei', 'router'), '74D423': ('Amazon', 'tv'), '74D558': ('Oppo', 'phone'), '74D5E8': ('Apple', 'phone'), '74D637': ('Amazon', 'tv'), '74D6E5': ('Huawei', 'router'),
    '74D809': ('Microsoft', 'pc'), '74D83E': ('Intel', 'pc'), '74DA88': ('TP-Link', 'router'), '74DADA': ('D-Link', 'router'), '74DDF0': ('Tenda', 'router'), '74DFB9': ('Cisco', 'ap'),
    '74E147': ('Oppo', 'phone'), '74E1B6': ('Apple', 'phone'), '74E20C': ('Amazon', 'tv'), '74E28C': ('Microsoft', 'pc'), '74E2E7': ('Cisco', 'ap'), '74E2F5': ('Apple', 'phone'),
    '74E50B': ('Intel', 'pc'), '74E517': ('Microsoft', 'pc'), '74E5F9': ('Intel', 'pc'), '74E6B8': ('LG', 'tv'), '74E6E2': ('Dell', 'pc'), '74E987': ('Apple', 'phone'),
    '74E9BF': ('Huawei', 'router'), '74EA3A': ('TP-Link', 'router'), '74EB80': ('Samsung', 'phone'), '74ECB2': ('Amazon', 'tv'), '74EF4B': ('Oppo', 'phone'), '74F2FA': ('Xiaomi', 'phone'),
    '74F441': ('Samsung', 'phone'), '74F67A': ('Samsung', 'phone'), '74F90F': ('Huawei', 'router'), '74F92C': ('Ubiquiti', 'ap'), '74F9CA': ('Nintendo', 'console'), '74FA29': ('Ubiquiti', 'ap'),
    '74FC77': ('Huawei', 'router'), '74FECE': ('TP-Link', 'router'), '78009E': ('Samsung', 'phone'), '78028B': ('Apple', 'phone'), '7802B1': ('Cisco', 'ap'), '7802F8': ('Xiaomi', 'phone'),
    '7804E3': ('Huawei', 'router'), '7806C9': ('Huawei', 'router'), '78078F': ('Huawei', 'router'), '78084D': ('Huawei', 'router'), '780CB8': ('Intel', 'pc'), '780CF0': ('Cisco', 'ap'),
    '780E3E': ('Huawei', 'router'), '780F81': ('Cisco', 'ap'), '78119D': ('Cisco', 'ap'), '7811DC': ('Xiaomi', 'phone'), '781699': ('Huawei', 'router'), '7817BE': ('Huawei', 'router'),
    '7818A8': ('Huawei', 'router'), '781A32': ('Huawei', 'router'), '781C3C': ('Espressif', 'iot'), '781D4A': ('ZTE', 'router'), '781DBA': ('Huawei', 'router'), '781FDB': ('Samsung', 'phone'),
    '782051': ('TP-Link', 'router'), '7820A5': ('Nintendo', 'console'), '782184': ('Espressif', 'iot'), '782327': ('Samsung', 'phone'), '7824AF': ('ASUSTek', 'pc'), '7824BE': ('Cisco', 'ap'),
    '782599': ('Huawei', 'router'), '7825AD': ('Samsung', 'phone'), '7826A6': ('ZTE', 'router'), '782B46': ('Intel', 'pc'), '782B60': ('Huawei', 'router'), '782BCB': ('Dell', 'pc'),
    '782DAD': ('Huawei', 'router'), '78305D': ('ZTE', 'router'), '78312B': ('ZTE', 'router'), '7831C1': ('Apple', 'phone'), '78321B': ('D-Link', 'router'), '7833C6': ('Samsung', 'phone'),
    '783409': ('Huawei', 'router'), '7834B4': ('Huawei', 'router'), '7836CC': ('Oppo', 'phone'), '783716': ('Samsung', 'phone'), '783A84': ('Apple', 'phone'), '783F4D': ('Apple', 'phone'),
    '7840E4': ('Samsung', 'phone'), '78421C': ('Espressif', 'iot'), '7844FD': ('TP-Link', 'router'), '784558': ('Ubiquiti', 'ap'), '7845B3': ('Huawei', 'router'), '7845C4': ('Dell', 'pc'),
    '7845DC': ('Huawei', 'router'), '7846D4': ('Samsung', 'phone'), '78471D': ('Samsung', 'phone'), '784859': ('HP', 'pc'), '7849D7': ('Samsung', 'phone'), '784F43': ('Apple', 'phone'),
    '78521A': ('Samsung', 'phone'), '785237': ('ZTE', 'router'), '785333': ('Xiaomi', 'phone'), '78542E': ('D-Link', 'router'), '785773': ('Huawei', 'router'), '785860': ('Huawei', 'router'),
    '78595E': ('Samsung', 'phone'), '785B64': ('Huawei', 'router'), '785C5E': ('Huawei', 'router'), '785DC8': ('LG', 'tv'), '785ECC': ('Apple', 'phone'), '78605B': ('TP-Link', 'router'),
    '786089': ('Samsung', 'phone'), '786256': ('Huawei', 'router'), '7864A0': ('Cisco', 'ap'), '7864C0': ('Apple', 'phone'), '7866AE': ('ZTE', 'router'), '7867D7': ('Apple', 'phone'),
    '786A89': ('Huawei', 'router'), '786C1C': ('Apple', 'phone'), '786C84': ('Amazon', 'tv'), '786CAB': ('Oppo', 'phone'), '78725D': ('Cisco', 'ap'), '787462': ('Intel', 'pc'),
    '78753E': ('Apple', 'phone'), '787826': ('Huawei', 'router'), '787984': ('Apple', 'phone'), '787B8A': ('Apple', 'phone'), '787E42': ('ZTE', 'router'), '787E61': ('Apple', 'phone'),
    '78818C': ('Nintendo', 'console'), '788371': ('Huawei', 'router'), '78843C': ('Sony', 'tv'), '788517': ('Cisco', 'ap'), '7885F4': ('Huawei', 'router'), '78862E': ('Microsoft', 'pc'),
    '78886D': ('Apple', 'phone'), '788A20': ('Ubiquiti', 'ap'), '788CB5': ('TP-Link', 'router'), '7890A2': ('ZTE', 'router'), '78929C': ('Intel', 'pc'), '78960D': ('Apple', 'phone'),
    '78966E': ('Huawei', 'router'), '789682': ('ZTE', 'router'), '7898E8': ('D-Link', 'router'), '789987': ('Xiaomi', 'phone'), '789ED0': ('Samsung', 'phone'), '789F5B': ('Huawei', 'router'),
    '789F70': ('Apple', 'phone'), '789FAA': ('Huawei', 'router'), '78A03F': ('Amazon', 'tv'), '78A106': ('TP-Link', 'router'), '78A2A0': ('Nintendo', 'console'), '78A3E4': ('Apple', 'phone'),
    '78A6A0': ('Ezviz', 'camera'), '78A7C7': ('Apple', 'phone'), '78A873': ('Samsung', 'phone'), '78ABBB': ('Samsung', 'phone'), '78AC44': ('Dell', 'pc'), '78ACC0': ('HP', 'pc'),
    '78AF08': ('Intel', 'pc'), '78B46A': ('Huawei', 'router'), '78B554': ('Huawei', 'router'), '78B5F2': ('Huawei', 'router'), '78B6FE': ('Samsung', 'phone'), '78BAF9': ('Cisco', 'ap'),
    '78BC1A': ('Cisco', 'ap'), '78BDBC': ('Samsung', 'phone'), '78C05A': ('TP-Link', 'router'), '78C11D': ('Samsung', 'phone'), '78C1A7': ('ZTE', 'router'), '78C1AE': ('Ezviz', 'camera'),
    '78C3E9': ('Samsung', 'phone'), '78C5F8': ('Huawei', 'router'), '78C881': ('Sony', 'tv'), '78C884': ('Huawei', 'router'), '78CA39': ('Apple', 'phone'), '78CF2F': ('Huawei', 'router'),
    '78CFF9': ('Huawei', 'router'), '78D162': ('Apple', 'phone'), '78D294': ('Netgear', 'router'), '78D6DC': ('Motorola', 'phone'), '78D6F0': ('Samsung', 'phone'), '78D752': ('Huawei', 'router'),
    '78D75F': ('Apple', 'phone'), '78D840': ('Xiaomi', 'phone'), '78DA6E': ('Cisco', 'ap'), '78DAAF': ('Huawei', 'router'), '78DC87': ('Huawei', 'router'), '78DD33': ('Huawei', 'router'),
    '78E04D': ('Sony', 'tv'), '78E0C5': ('Samsung', 'phone'), '78E103': ('Amazon', 'tv'), '78E22C': ('Huawei', 'router'), '78E36D': ('Espressif', 'iot'), '78E3B5': ('HP', 'pc'),
    '78E3DE': ('Apple', 'phone'), '78E7D1': ('HP', 'pc'), '78E8B6': ('ZTE', 'router'), '78EB46': ('Huawei', 'router'), '78EDBC': ('OnePlus', 'phone'), '78EE4C': ('Espressif', 'iot'),
    '78F09B': ('Huawei', 'router'), '78F1C6': ('Cisco', 'ap'), '78F238': ('Samsung', 'phone'), '78F557': ('Huawei', 'router'), '78F5FD': ('Huawei', 'router'), '78F7BE': ('Samsung', 'phone'),
    '78F882': ('LG', 'tv'), '78FBD8': ('Apple', 'phone'), '78FD94': ('Apple', 'phone'), '78FF57': ('Intel', 'pc'), '7C004D': ('Huawei', 'router'), '7C0191': ('Apple', 'phone'),
    '7C035E': ('Xiaomi', 'phone'), '7C03AB': ('Xiaomi', 'phone'), '7C04D0': ('Apple', 'phone'), '7C0A3F': ('Samsung', 'phone'), '7C0BC6': ('Samsung', 'phone'), '7C0C5F': ('Espressif', 'iot'),
    '7C0CF1': ('Xiaomi', 'phone'), '7C0CFA': ('Huawei', 'router'), '7C0ECE': ('Cisco', 'ap'), '7C10C9': ('ASUSTek', 'pc'), '7C11BE': ('Apple', 'phone'), '7C11CB': ('Huawei', 'router'),
    '7C162A': ('Huawei', 'router'), '7C1960': ('Huawei', 'router'), '7C19E3': ('Google', 'phone'), '7C1AC0': ('Huawei', 'router'), '7C1B93': ('Huawei', 'router'), '7C1C68': ('Samsung', 'phone'),
    '7C1CF1': ('Huawei', 'router'), '7C1DD9': ('Xiaomi', 'phone'), '7C1E52': ('Microsoft', 'pc'), '7C210D': ('Cisco', 'ap'), '7C210E': ('Cisco', 'ap'), '7C214A': ('Intel', 'pc'),
    '7C2302': ('Samsung', 'phone'), '7C2499': ('Apple', 'phone'), '7C296F': ('Apple', 'phone'), '7C2A31': ('Intel', 'pc'), '7C2ACA': ('Apple', 'phone'), '7C2ADB': ('Xiaomi', 'phone'),
    '7C2C67': ('Espressif', 'iot'), '7C2EBD': ('Google', 'phone'), '7C2EDD': ('Samsung', 'phone'), '7C310E': ('Cisco', 'ap'), '7C33F9': ('Huawei', 'router'), '7C3626': ('Huawei', 'router'),
    '7C38AD': ('Samsung', 'phone'), '7C3953': ('ZTE', 'router'), '7C3985': ('Huawei', 'router'), '7C3B2D': ('Apple', 'phone'), '7C3D2B': ('Huawei', 'router'), '7C3E74': ('Huawei', 'router'),
    '7C4685': ('Motorola', 'phone'), '7C49EB': ('Xiaomi', 'phone'), '7C4B26': ('Apple', 'phone'), '7C4FAD': ('Espressif', 'iot'), '7C4FCD': ('Apple', 'phone'), '7C5049': ('Apple', 'phone'),
    '7C5079': ('Intel', 'pc'), '7C573C': ('HP', 'pc'), '7C59B1': ('Apple', 'phone'), '7C5CF8': ('Intel', 'pc'), '7C6097': ('Huawei', 'router'), '7C60DB': ('ZTE', 'router'),
    '7C6130': ('Apple', 'phone'), '7C6166': ('Amazon', 'tv'), '7C62E7': ('Cisco', 'ap'), '7C6305': ('Amazon', 'tv'), '7C6456': ('Samsung', 'phone'), '7C646C': ('LG', 'tv'),
    '7C669A': ('Huawei', 'router'), '7C67A2': ('Intel', 'pc'), '7C67AB': ('Roku', 'tv'), '7C68B9': ('Huawei', 'router'), '7C692B': ('Huawei', 'router'), '7C69F6': ('Cisco', 'ap'),
    '7C6B9C': ('Oppo', 'phone'), '7C6D12': ('Microsoft', 'pc'), '7C6D62': ('Apple', 'phone'), '7C6DF8': ('Apple', 'phone'), '7C70DB': ('Intel', 'pc'), '7C7398': ('Espressif', 'iot'),
    '7C73EB': ('Huawei', 'router'), '7C752D': ('Samsung', 'phone'), '7C7635': ('Intel', 'pc'), '7C7668': ('Huawei', 'router'), '7C787E': ('Samsung', 'phone'), '7C7A91': ('Intel', 'pc'),
    '7C7B1C': ('Motorola', 'phone'), '7C7BBF': ('Samsung', 'phone'), '7C7D21': ('ZTE', 'router'), '7C7D3D': ('Huawei', 'router'), '7C852F': ('Huawei', 'router'), '7C86F3': ('ZTE', 'router'),
    '7C8767': ('Cisco', 'ap'), '7C87CE': ('Espressif', 'iot'), '7C8931': ('Huawei', 'router'), '7C8956': ('Samsung', 'phone'), '7C8BB5': ('Samsung', 'phone'), '7C8BCA': ('TP-Link', 'router'),
    '7C90E9': ('Oppo', 'phone'), '7C9122': ('Samsung', 'phone'), '7C942A': ('Huawei', 'router'), '7C94B2': ('Philips', 'tv'), '7C95F3': ('Cisco', 'ap'), '7C97E1': ('Huawei', 'router'),
    '7C9A1D': ('Apple', 'phone'), '7C9EBD': ('Espressif', 'iot'), '7CA05E': ('Motorola', 'phone'), '7CA177': ('Huawei', 'router'), '7CA1AE': ('Apple', 'phone'), '7CA23E': ('Huawei', 'router'),
    '7CA449': ('Xiaomi', 'phone'), '7CA53E': ('Motorola', 'phone'), '7CA62A': ('HP', 'pc'), '7CA8EC': ('HP', 'pc'), '7CAB60': ('Apple', 'phone'), '7CAD4F': ('Cisco', 'ap'),
    '7CAD74': ('Cisco', 'ap'), '7CB073': ('Realme', 'phone'), '7CB0C2': ('Intel', 'pc'), '7CB15D': ('Huawei', 'router'), '7CB21B': ('Cisco', 'ap'), '7CB27D': ('Intel', 'pc'),
    '7CB30A': ('ZTE', 'router'), '7CB353': ('Cisco', 'ap'), '7CB566': ('Intel', 'pc'), '7CB59B': ('TP-Link', 'router'), '7CB59F': ('Huawei', 'router'), '7CBB8A': ('Nintendo', 'console'),
    '7CC06F': ('Apple', 'phone'), '7CC0AA': ('Microsoft', 'pc'), '7CC180': ('Apple', 'phone'), '7CC225': ('Samsung', 'phone'), '7CC294': ('Xiaomi', 'phone'), '7CC2C6': ('TP-Link', 'router'),
    '7CC385': ('Huawei', 'router'), '7CC3A1': ('Apple', 'phone'), '7CC537': ('Apple', 'phone'), '7CC882': ('Huawei', 'router'), '7CC8DF': ('Apple', 'phone'), '7CC95A': ('Dell', 'pc'),
    '7CCCB8': ('Intel', 'pc'), '7CD1AD': ('Apple', 'phone'), '7CD1C3': ('Apple', 'phone'), '7CD2DA': ('Apple', 'phone'), '7CD3E5': ('Huawei', 'router'), '7CD544': ('Espressif', 'iot'),
    '7CD566': ('Amazon', 'tv'), '7CD62C': ('Apple', 'phone'), '7CD661': ('Xiaomi', 'phone'), '7CD95C': ('Google', 'phone'), '7CD9A0': ('Huawei', 'router'), '7CDC73': ('Huawei', 'router'),
    '7CDFA1': ('Espressif', 'iot'), '7CE53F': ('Huawei', 'router'), '7CE8B1': ('Espressif', 'iot'), '7CECB1': ('Apple', 'phone'), '7CED8D': ('Microsoft', 'pc'), '7CEDC6': ('Amazon', 'tv'),
    '7CF05F': ('Apple', 'phone'), '7CF0E5': ('OnePlus', 'phone'), '7CF17E': ('TP-Link', 'router'), '7CF31B': ('LG', 'tv'), '7CF34D': ('Apple', 'phone'), '7CF666': ('Tuya', 'iot'),
    '7CF854': ('Samsung', 'phone'), '7CF880': ('Cisco', 'ap'), '7CF90E': ('Samsung', 'phone'), '7CFAD6': ('Realme', 'phone'), '7CFADF': ('Apple', 'phone'), '7CFC16': ('Apple', 'phone'),
    '7CFD6B': ('Xiaomi', 'phone'), '80000B': ('Intel', 'pc'), '80006E': ('Apple', 'phone'), '80030D': ('Canon', 'printer'), '80045F': ('Apple', 'phone'), '800518': ('Huawei', 'router'),
    '8006D9': ('ZTE', 'router'), '800794': ('Samsung', 'phone'), '800C67': ('Apple', 'phone'), '800CF9': ('Amazon', 'tv'), '800D3F': ('Samsung', 'phone'), '800EA9': ('TCL', 'tv'),
    '801242': ('Apple', 'phone'), '801316': ('Intel', 'pc'), '801382': ('Huawei', 'router'), '801844': ('Dell', 'pc'), '8018A7': ('Samsung', 'phone'), '801934': ('Intel', 'pc'),
    '801970': ('Samsung', 'phone'), '801D39': ('Apple', 'phone'), '8020FD': ('Samsung', 'phone'), '80248F': ('Cisco', 'ap'), '8025D2': ('Huawei', 'router'), '802689': ('D-Link', 'router'),
    '80276C': ('Cisco', 'ap'), '802A13': ('Realme', 'phone'), '802AA8': ('Ubiquiti', 'ap'), '802D1A': ('ZTE', 'router'), '802DBF': ('Cisco', 'ap'), '802EC3': ('Huawei', 'router'),
    '802EDE': ('Huawei', 'router'), '8030E0': ('HP', 'pc'), '8031F0': ('Samsung', 'phone'), '803253': ('Intel', 'pc'), '8035C1': ('Xiaomi', 'phone'), '803773': ('Netgear', 'router'),
    '8038BC': ('Huawei', 'router'), '8038FB': ('Intel', 'pc'), '80398C': ('Samsung', 'phone'), '803C04': ('TP-Link', 'router'), '803C20': ('Huawei', 'router'), '803FD4': ('Apple', 'phone'),
    '804126': ('Huawei', 'router'), '80456B': ('Espressif', 'iot'), '8045DD': ('Intel', 'pc'), '804715': ('Apple', 'phone'), '804786': ('Samsung', 'phone'), '80489F': ('Hikvision', 'camera'),
    '804971': ('Apple', 'phone'), '804A14': ('Apple', 'phone'), '804DCB': ('Huawei', 'router'), '804E70': ('Samsung', 'phone'), '804E81': ('Samsung', 'phone'), '8053E0': ('Espressif', 'iot'),
    '80542D': ('Samsung', 'phone'), '80549C': ('Samsung', 'phone'), '8054D9': ('Huawei', 'router'), '8054E3': ('Apple', 'phone'), '805719': ('Samsung', 'phone'), '8058F8': ('Motorola', 'phone'),
    '805A04': ('LG', 'tv'), '805FC5': ('Apple', 'phone'), '806036': ('Huawei', 'router'), '806132': ('Cisco', 'ap'), '80646F': ('Espressif', 'iot'), '80647C': ('Tuya', 'iot'),
    '80656D': ('Samsung', 'phone'), '80657C': ('Apple', 'phone'), '806599': ('Espressif', 'iot'), '806933': ('Huawei', 'router'), '806A00': ('Cisco', 'ap'), '806C1B': ('Motorola', 'phone'),
    '806D71': ('Amazon', 'tv'), '806F1C': ('Huawei', 'router'), '807039': ('Huawei', 'router'), '80717A': ('Huawei', 'router'), '807264': ('Huawei', 'router'), '8075BF': ('Samsung', 'phone'),
    '807B3E': ('Samsung', 'phone'), '807C0A': ('ZTE', 'router'), '807C62': ('Hikvision', 'camera'), '807D14': ('Huawei', 'router'), '807D3A': ('Espressif', 'iot'), '808223': ('Apple', 'phone'),
    '8083F6': ('Apple', 'phone'), '808426': ('Huawei', 'router'), '808489': ('Intel', 'pc'), '808544': ('Intelbras', 'router'), '8086D9': ('Samsung', 'phone'), '8086F2': ('Intel', 'pc'),
    '80878F': ('Xiaomi', 'phone'), '808800': ('ZTE', 'router'), '808917': ('TP-Link', 'router'), '808943': ('Samsung', 'phone'), '808ABD': ('Samsung', 'phone'), '808DB7': ('HP', 'pc'),
    '808F1D': ('TP-Link', 'router'), '808F97': ('Xiaomi', 'phone'), '808FE8': ('Intelbras', 'router'), '80929F': ('Apple', 'phone'), '80953A': ('Apple', 'phone'), '809621': ('Lenovo', 'pc'),
    '809698': ('Apple', 'phone'), '8099E7': ('Sony', 'tv'), '809B20': ('Intel', 'pc'), '809FE4': ('Tenda', 'router'), '809FF5': ('Samsung', 'phone'), '80A63C': ('Amazon', 'tv'),
    '80A997': ('Apple', 'phone'), '80AD16': ('Xiaomi', 'phone'), '80AE54': ('TP-Link', 'router'), '80AF19': ('Apple', 'phone'), '80B03D': ('Apple', 'phone'), '80B07B': ('ZTE', 'router'),
    '80B54E': ('Espressif', 'iot'), '80B575': ('Huawei', 'router'), '80B655': ('Intel', 'pc'), '80B686': ('Huawei', 'router'), '80B82A': ('Realme', 'phone'), '80B989': ('Apple', 'phone'),
    '80BE05': ('Apple', 'phone'), '80BEAF': ('Hikvision', 'camera'), '80C01E': ('Intel', 'pc'), '80C16E': ('HP', 'pc'), '80C327': ('Apple', 'phone'), '80C5E6': ('Microsoft', 'pc'),
    '80CC12': ('Huawei', 'router'), '80CC9C': ('Netgear', 'router'), '80CE62': ('HP', 'pc'), '80CEB9': ('Samsung', 'phone'), '80CF41': ('Lenovo', 'pc'), '80CFA2': ('Huawei', 'router'),
    '80D09B': ('Huawei', 'router'), '80D1CE': ('Apple', 'phone'), '80D2E5': ('Nintendo', 'console'), '80D4A5': ('Huawei', 'router'), '80D605': ('Apple', 'phone'), '80DACE': ('Huawei', 'router'),
    '80E01D': ('Cisco', 'ap'), '80E1BF': ('Huawei', 'router'), '80E4BA': ('Intel', 'pc'), '80E63C': ('Xiaomi', 'phone'), '80E650': ('Apple', 'phone'), '80E769': ('Realme', 'phone'),
    '80E82C': ('HP', 'pc'), '80E86F': ('Cisco', 'ap'), '80E8A4': ('ZTE', 'router'), '80EA07': ('TP-Link', 'router'), '80EA96': ('Apple', 'phone'), '80ED2C': ('Apple', 'phone'),
    '80F1A4': ('Huawei', 'router'), '80F1B2': ('Espressif', 'iot'), '80F3DA': ('Espressif', 'iot'), '80F5AE': ('Hikvision', 'camera'), '80FB06': ('Huawei', 'router'), '80FF60': ('Huawei', 'router'),
    '8400D2': ('Sony', 'tv'), '840511': ('Apple', 'phone'), '84083A': ('Intel', 'pc'), '840B2D': ('Samsung', 'phone'), '840C6D': ('Cisco', 'ap'), '840D8E': ('Espressif', 'iot'),
    '840F4C': ('Apple', 'phone'), '84100D': ('Motorola', 'phone'), '84119E': ('Samsung', 'phone'), '84139F': ('ZTE', 'router'), '84144D': ('Intel', 'pc'), '8415D3': ('Huawei', 'router'),
    '841623': ('ZTE', 'router'), '8416F9': ('TP-Link', 'router'), '841985': ('Samsung', 'phone'), '841B5E': ('Netgear', 'router'), '841B77': ('Intel', 'pc'), '841C70': ('ZTE', 'router'),
    '841FE8': ('Espressif', 'iot'), '8421F1': ('Huawei', 'router'), '842289': ('Samsung', 'phone'), '842519': ('Samsung', 'phone'), '8425DB': ('Samsung', 'phone'), '842789': ('Apple', 'phone'),
    '842859': ('Amazon', 'tv'), '842999': ('Apple', 'phone'), '842B2B': ('Dell', 'pc'), '842BBC': ('Dell', 'pc'), '842E27': ('Samsung', 'phone'), '842F57': ('Apple', 'phone'),
    '8432EA': ('ZTE', 'router'), '843497': ('HP', 'pc'), '8437D5': ('Samsung', 'phone'), '843835': ('Apple', 'phone'), '843838': ('Samsung', 'phone'), '843A4B': ('Intel', 'pc'),
    '843C99': ('ZTE', 'router'), '843CFC': ('Huawei', 'router'), '843DC6': ('Cisco', 'ap'), '843E92': ('Huawei', 'router'), '844167': ('Apple', 'phone'), '844693': ('Xiaomi', 'phone'),
    '8446FE': ('Huawei', 'router'), '844765': ('Huawei', 'router'), '844880': ('Amazon', 'tv'), '845075': ('Huawei', 'router'), '845181': ('Samsung', 'phone'), '8454DF': ('Huawei', 'router'),
    '8455A5': ('Samsung', 'phone'), '845733': ('Microsoft', 'pc'), '8457EB': ('Motorola', 'phone'), '845A3E': ('Cisco', 'ap'), '845B12': ('Huawei', 'router'), '845C31': ('Dell', 'pc'),
    '845CF3': ('Intel', 'pc'), '845F04': ('Samsung', 'phone'), '8463D6': ('Microsoft', 'pc'), '8464DD': ('Huawei', 'router'), '8467E8': ('Huawei', 'router'), '84683E': ('Intel', 'pc'),
    '846878': ('Apple', 'phone'), '846FCE': ('Oppo', 'phone'), '84716A': ('Huawei', 'router'), '84742A': ('ZTE', 'router'), '847460': ('ZTE', 'router'), '847637': ('Huawei', 'router'),
    '847848': ('Ubiquiti', 'ap'), '84788B': ('Apple', 'phone'), '8478AC': ('Cisco', 'ap'), '847B57': ('Intel', 'pc'), '847BEB': ('Dell', 'pc'), '847CEE': ('Cisco', 'ap'),
    '847D7E': ('Cisco', 'ap'), '84802D': ('Cisco', 'ap'), '848506': ('Apple', 'phone'), '84850A': ('ZTE', 'router'), '8488E1': ('Apple', 'phone'), '8489AD': ('Apple', 'phone'),
    '848A8D': ('Cisco', 'ap'), '848C8D': ('Apple', 'phone'), '848DC7': ('Cisco', 'ap'), '848E0C': ('Apple', 'phone'), '848EDF': ('Sony', 'tv'), '848F69': ('Dell', 'pc'),
    '849265': ('Intel', 'pc'), '8492E5': ('Huawei', 'router'), '8493A0': ('Huawei', 'router'), '8493B2': ('ZTE', 'router'), '849437': ('Apple', 'phone'), '849459': ('Hikvision', 'camera'),
    '849866': ('Samsung', 'phone'), '849A40': ('Hikvision', 'camera'), '849FB5': ('Huawei', 'router'), '84A134': ('Apple', 'phone'), '84A466': ('Samsung', 'phone'), '84A6C8': ('Intel', 'pc'),
    '84A824': ('Google', 'phone'), '84A8E4': ('Huawei', 'router'), '84A93E': ('HP', 'pc'), '84A9C4': ('Huawei', 'router'), '84AB1A': ('Apple', 'phone'), '84AC16': ('Apple', 'phone'),
    '84AD58': ('Huawei', 'router'), '84AD8D': ('Apple', 'phone'), '84AEDE': ('Xiaomi', 'phone'), '84B153': ('Apple', 'phone'), '84B1E2': ('Microsoft', 'pc'), '84B1E4': ('Apple', 'phone'),
    '84B261': ('Cisco', 'ap'), '84B517': ('Cisco', 'ap'), '84B541': ('Samsung', 'phone'), '84B802': ('Cisco', 'ap'), '84B890': ('TP-Link', 'router'), '84B8B8': ('Motorola', 'phone'),
    '84BA3B': ('Canon', 'printer'), '84BE52': ('Huawei', 'router'), '84C065': ('Nintendo', 'console'), '84C0EF': ('Samsung', 'phone'), '84C5A6': ('Intel', 'pc'), '84C7BB': ('Espressif', 'iot'),
    '84C7EA': ('Sony', 'tv'), '84C9B2': ('D-Link', 'router'), '84CC63': ('Huawei', 'router'), '84CCA8': ('Espressif', 'iot'), '84D1C1': ('Intel', 'pc'), '84D328': ('Apple', 'phone'),
    '84D3D5': ('Huawei', 'router'), '84D47E': ('HP', 'pc'), '84D6D0': ('Amazon', 'tv'), '84D7DE': ('Huawei', 'router'), '84D81B': ('TP-Link', 'router'), '84DBA4': ('Huawei', 'router'),
    '84DBAC': ('Huawei', 'router'), '84DD84': ('Cisco', 'ap'), '84E342': ('Tuya', 'iot'), '84E657': ('Sony', 'tv'), '84E986': ('Huawei', 'router'), '84E9C1': ('Realme', 'phone'),
    '84EAED': ('Roku', 'tv'), '84EBEF': ('Cisco', 'ap'), '84EE7F': ('Huawei', 'router'), '84EEE4': ('Samsung', 'phone'), '84EF18': ('Intel', 'pc'), '84F03B': ('Espressif', 'iot'),
    '84F147': ('Cisco', 'ap'), '84F2C1': ('ZTE', 'router'), '84F3EB': ('Espressif', 'iot'), '84F5EB': ('ZTE', 'router'), '84F703': ('Espressif', 'iot'), '84FCAC': ('Apple', 'phone'),
    '84FCE6': ('Espressif', 'iot'), '84FCFE': ('Apple', 'phone'), '84FDD1': ('Intel', 'pc'), '84FE40': ('Huawei', 'router'), '84FFC2': ('Cisco', 'ap'), '88039E': ('Apple', 'phone'),
    '8803E9': ('Oppo', 'phone'), '88074B': ('LG', 'tv'), '881032': ('Apple', 'phone'), '88108F': ('Huawei', 'router'), '881196': ('Huawei', 'router'), '8813BF': ('Espressif', 'iot'),
    '881544': ('Cisco', 'ap'), '881566': ('Huawei', 'router'), '8815C5': ('Huawei', 'router'), '8817A8': ('Apple', 'phone'), '881908': ('Apple', 'phone'), '881DFC': ('Cisco', 'ap'),
    '881E5A': ('Apple', 'phone'), '881FA1': ('Apple', 'phone'), '88200D': ('Apple', 'phone'), '88225B': ('HP', 'pc'), '882510': ('HP', 'pc'), '882593': ('TP-Link', 'router'),
    '8828B3': ('Huawei', 'router'), '88299C': ('Samsung', 'phone'), '8829BF': ('Amazon', 'tv'), '882C31': ('Apple', 'phone'), '882F92': ('Xiaomi', 'phone'), '88329B': ('Samsung', 'phone'),
    '88365F': ('LG', 'tv'), '8836CF': ('Huawei', 'router'), '883A30': ('HP', 'pc'), '883D24': ('Google', 'phone'), '883F27': ('Huawei', 'router'), '883FD3': ('Huawei', 'router'),
    '884033': ('Huawei', 'router'), '88403B': ('Huawei', 'router'), '8841C1': ('Amazon', 'tv'), '8843E1': ('Cisco', 'ap'), '884477': ('Huawei', 'router'), '884604': ('Xiaomi', 'phone'),
    '884D7C': ('Apple', 'phone'), '884F59': ('Cisco', 'ap'), '8851F2': ('Apple', 'phone'), '8851FB': ('HP', 'pc'), '8852EB': ('Xiaomi', 'phone'), '88532E': ('Intel', 'pc'),
    '885395': ('Apple', 'phone'), '8853D4': ('Huawei', 'router'), '88541F': ('Google', 'phone'), '8854E0': ('Xiaomi', 'phone'), '8856A6': ('Espressif', 'iot'), '885721': ('Espressif', 'iot'),
    '885A06': ('Oppo', 'phone'), '885A92': ('Cisco', 'ap'), '885DFB': ('ZTE', 'router'), '885E54': ('Samsung', 'phone'), '8863C5': ('Huawei', 'router'), '8863DF': ('Apple', 'phone'),
    '886440': ('Apple', 'phone'), '886639': ('Huawei', 'router'), '88665A': ('Apple', 'phone'), '8866A5': ('Apple', 'phone'), '8867DC': ('Huawei', 'router'), '88684B': ('Oppo', 'phone'),
    '88693D': ('Huawei', 'router'), '886B6E': ('Apple', 'phone'), '886BDB': ('Apple', 'phone'), '886C60': ('Xiaomi', 'phone'), '886D2D': ('Huawei', 'router'), '886EEB': ('Huawei', 'router'),
    '886FD4': ('Dell', 'pc'), '887015': ('Apple', 'phone'), '88708C': ('Lenovo', 'pc'), '8871E5': ('Amazon', 'tv'), '887460': ('Huawei', 'router'), '887477': ('Huawei', 'router'),
    '887556': ('Cisco', 'ap'), '887598': ('Samsung', 'phone'), '8876B9': ('D-Link', 'router'), '887873': ('Intel', 'pc'), '88797E': ('Motorola', 'phone'), '887ABC': ('Cisco', 'ap'),
    '887B2C': ('ZTE', 'router'), '887E9B': ('Apple', 'phone'), '887FD5': ('ZTE', 'router'), '8881B9': ('Huawei', 'router'), '888322': ('Samsung', 'phone'), '888603': ('Huawei', 'router'),
    '888717': ('Canon', 'printer'), '88892F': ('Huawei', 'router'), '888AF5': ('Intel', 'pc'), '888E68': ('Huawei', 'router'), '888FA4': ('Huawei', 'router'), '88908D': ('Cisco', 'ap'),
    '889986': ('TP-Link', 'router'), '889B39': ('Samsung', 'phone'), '889CAD': ('Cisco', 'ap'), '889E96': ('ZTE', 'router'), '889F6F': ('Samsung', 'phone'), '88A0BE': ('Huawei', 'router'),
    '88A29E': ('Raspberry Pi', 'iot'), '88A2D7': ('Huawei', 'router'), '88A303': ('Samsung', 'phone'), '88A479': ('Apple', 'phone'), '88A9B7': ('Apple', 'phone'), '88ADD2': ('Samsung', 'phone'),
    '88AE07': ('Apple', 'phone'), '88AE35': ('Realme', 'phone'), '88B111': ('Intel', 'pc'), '88B291': ('Apple', 'phone'), '88B4A6': ('Motorola', 'phone'), '88B4BE': ('Huawei', 'router'),
    '88B7EB': ('Apple', 'phone'), '88B899': ('Huawei', 'router'), '88B8D0': ('Oppo', 'phone'), '88B945': ('Apple', 'phone'), '88B951': ('Xiaomi', 'phone'), '88BCC1': ('Huawei', 'router'),
    '88BD45': ('Samsung', 'phone'), '88BFE4': ('Huawei', 'router'), '88C08B': ('Apple', 'phone'), '88C174': ('ZTE', 'router'), '88C227': ('Huawei', 'router'), '88C344': ('Google', 'phone'),
    '88C397': ('Xiaomi', 'phone'), '88C663': ('Apple', 'phone'), '88C6E8': ('Huawei', 'router'), '88C78F': ('ZTE', 'router'), '88C9D0': ('LG', 'tv'), '88C9E8': ('Sony', 'tv'),
    '88CB87': ('Apple', 'phone'), '88CE3F': ('Huawei', 'router'), '88CEFA': ('Huawei', 'router'), '88CF98': ('Huawei', 'router'), '88D274': ('ZTE', 'router'), '88D50C': ('Oppo', 'phone'),
    '88D546': ('Apple', 'phone'), '88D7F6': ('ASUSTek', 'pc'), '88D82E': ('Intel', 'pc'), '88DA04': ('Huawei', 'router'), '88DDB8': ('Huawei', 'router'), '88DE39': ('Hikvision', 'camera'),
    '88DEA9': ('Roku', 'tv'), '88E056': ('Huawei', 'router'), '88E3AB': ('Huawei', 'router'), '88E87F': ('Apple', 'phone'), '88E9A4': ('HP', 'pc'), '88E9FE': ('Apple', 'phone'),
    '88F031': ('Cisco', 'ap'), '88F077': ('Cisco', 'ap'), '88F155': ('Espressif', 'iot'), '88F2CE': ('Apple', 'phone'), '88F4DA': ('Intel', 'pc'), '88F56E': ('Huawei', 'router'),
    '88F6DC': ('Huawei', 'router'), '88F872': ('Huawei', 'router'), '88FC5D': ('Cisco', 'ap'), '8C006D': ('Apple', 'phone'), '8C04BA': ('Dell', 'pc'), '8C0528': ('Tenda', 'router'),
    '8C054D': ('Huawei', 'router'), '8C0572': ('Huawei', 'router'), '8C08AA': ('Apple', 'phone'), '8C0D76': ('Huawei', 'router'), '8C0EE3': ('Oppo', 'phone'), '8C0F7E': ('TCL', 'tv'),
    '8C0FC9': ('Huawei', 'router'), '8C142A': ('Cisco', 'ap'), '8C14B4': ('ZTE', 'router'), '8C15C7': ('Huawei', 'router'), '8C1759': ('Intel', 'pc'), '8C17B6': ('Huawei', 'router'),
    '8C1801': ('ZTE', 'router'), '8C1952': ('Amazon', 'tv'), '8C1ABF': ('Samsung', 'phone'), '8C1D96': ('Intel', 'pc'), '8C1E80': ('Cisco', 'ap'), '8C210A': ('TP-Link', 'router'),
    '8C2114': ('Huawei', 'router'), '8C22D2': ('Hikvision', 'camera'), '8C2505': ('Huawei', 'router'), '8C26AA': ('Apple', 'phone'), '8C2937': ('Apple', 'phone'), '8C2A85': ('Amazon', 'tv'),
    '8C2DAA': ('Apple', 'phone'), '8C2E72': ('Samsung', 'phone'), '8C3066': ('Ubiquiti', 'ap'), '8C3396': ('Apple', 'phone'), '8C3401': ('Oppo', 'phone'), '8C3446': ('Huawei', 'router'),
    '8C34FD': ('Huawei', 'router'), '8C3AE3': ('LG', 'tv'), '8C3BAD': ('Netgear', 'router'), '8C426D': ('Huawei', 'router'), '8C44A5': ('Cisco', 'ap'), '8C44BB': ('Tenda', 'router'),
    '8C4598': ('Espressif', 'iot'), '8C47BE': ('Dell', 'pc'), '8C4962': ('Roku', 'tv'), '8C4B14': ('Espressif', 'iot'), '8C4E46': ('Motorola', 'phone'), '8C4EBB': ('Amazon', 'tv'),
    '8C4F00': ('Espressif', 'iot'), '8C53C3': ('Xiaomi', 'phone'), '8C554A': ('Intel', 'pc'), '8C5646': ('LG', 'tv'), '8C56C5': ('Nintendo', 'console'), '8C5877': ('Apple', 'phone'),
    '8C5AC1': ('Huawei', 'router'), '8C5AF8': ('Xiaomi', 'phone'), '8C5EBD': ('Huawei', 'router'), '8C604F': ('Cisco', 'ap'), '8C6422': ('Sony', 'tv'), '8C64A2': ('OnePlus', 'phone'),
    '8C683A': ('Huawei', 'router'), '8C68C8': ('ZTE', 'router'), '8C6A3B': ('Samsung', 'phone'), '8C6BDB': ('Huawei', 'router'), '8C6D77': ('Huawei', 'router'), '8C705A': ('Intel', 'pc'),
    '8C71F8': ('Samsung', 'phone'), '8C7712': ('Samsung', 'phone'), '8C7909': ('HP', 'pc'), '8C7967': ('ZTE', 'router'), '8C79F5': ('Samsung', 'phone'), '8C7A3D': ('Xiaomi', 'phone'),
    '8C7AAA': ('Apple', 'phone'), '8C7B9D': ('Apple', 'phone'), '8C7C92': ('Apple', 'phone'), '8C8283': ('Apple', 'phone'), '8C83E1': ('Samsung', 'phone'), '8C83E8': ('Huawei', 'router'),
    '8C8442': ('Cisco', 'ap'), '8C8590': ('Apple', 'phone'), '8C85C1': ('HP', 'pc'), '8C861E': ('Apple', 'phone'), '8C862A': ('Huawei', 'router'), '8C86DD': ('TP-Link', 'router'),
    '8C8881': ('Cisco', 'ap'), '8C89A5': ('MSI', 'pc'), '8C8ACD': ('Huawei', 'router'), '8C8C29': ('Espressif', 'iot'), '8C8D28': ('Intel', 'pc'), '8C8E0D': ('ZTE', 'router'),
    '8C8EF2': ('Apple', 'phone'), '8C8FE9': ('Apple', 'phone'), '8C902D': ('TP-Link', 'router'), '8C91A4': ('Apple', 'phone'), '8C938B': ('Realme', 'phone'), '8C941F': ('Cisco', 'ap'),
    '8C9461': ('Cisco', 'ap'), '8C94DF': ('Espressif', 'iot'), '8C986B': ('Apple', 'phone'), '8C9885': ('Samsung', 'phone'), '8CA229': ('Huawei', 'router'), '8CA2F5': ('Huawei', 'router'),
    '8CA3EC': ('Samsung', 'phone'), '8CA5CF': ('Huawei', 'router'), '8CA6DF': ('TP-Link', 'router'), '8CA96D': ('Huawei', 'router'), '8CA982': ('Intel', 'pc'), '8CAAB5': ('Espressif', 'iot'),
    '8CAACE': ('Xiaomi', 'phone'), '8CB0E9': ('Samsung', 'phone'), '8CB50E': ('Cisco', 'ap'), '8CB64F': ('Cisco', 'ap'), '8CB84A': ('Samsung', 'phone'), '8CB87E': ('Intel', 'pc'),
    '8CBEBE': ('Xiaomi', 'phone'), '8CBFA6': ('Samsung', 'phone'), '8CBFEA': ('Espressif', 'iot'), '8CC246': ('Apple', 'phone'), '8CC5D0': ('Samsung', 'phone'), '8CC681': ('Intel', 'pc'),
    '8CC8CD': ('Samsung', 'phone'), '8CC9E9': ('Huawei', 'router'), '8CCDE8': ('Nintendo', 'console'), '8CCE4E': ('Espressif', 'iot'), '8CCF09': ('Dell', 'pc'), '8CD0B2': ('Xiaomi', 'phone'),
    '8CD9D6': ('Xiaomi', 'phone'), '8CDC02': ('ZTE', 'router'), '8CDCD4': ('HP', 'pc'), '8CDEE6': ('Samsung', 'phone'), '8CDEF9': ('Xiaomi', 'phone'), '8CE081': ('ZTE', 'router'),
    '8CE117': ('ZTE', 'router'), '8CE5C0': ('Samsung', 'phone'), '8CE5EF': ('Huawei', 'router'), '8CE748': ('Hikvision', 'camera'), '8CE9B4': ('Dahua', 'camera'), '8CE9EE': ('Intel', 'pc'),
    '8CE9FF': ('Dell', 'pc'), '8CEA48': ('Samsung', 'phone'), '8CEBC6': ('Huawei', 'router'), '8CEC4B': ('Dell', 'pc'), '8CEC7B': ('Apple', 'phone'), '8CEDE1': ('Ubiquiti', 'ap'),
    '8CEEFD': ('ZTE', 'router'), '8CF112': ('Motorola', 'phone'), '8CF4F5': ('Apple', 'phone'), '8CF5A3': ('Samsung', 'phone'), '8CF67D': ('Netgear', 'router'), '8CF8C5': ('Intel', 'pc'),
    '8CFABA': ('Apple', 'phone'), '8CFADD': ('Huawei', 'router'), '8CFD18': ('Huawei', 'router'), '8CFD49': ('Espressif', 'iot'), '8CFE57': ('Apple', 'phone'), '9000DB': ('Samsung', 'phone'),
    '900117': ('Huawei', 'router'), '9002A9': ('Dahua', 'camera'), '900325': ('Huawei', 'router'), '900628': ('Samsung', 'phone'), '9006DB': ('Huawei', 'router'), '9009DF': ('Intel', 'pc'),
    '900A48': ('Samsung', 'phone'), '900CC8': ('Google', 'phone'), '901057': ('Intel', 'pc'), '901195': ('Amazon', 'tv'), '901506': ('Espressif', 'iot'), '9016BA': ('Huawei', 'router'),
    '90173F': ('Huawei', 'router'), '9017AC': ('Huawei', 'router'), '9017C8': ('Huawei', 'router'), '90187C': ('Samsung', 'phone'), '901C23': ('Huawei', 'router'), '901D27': ('ZTE', 'router'),
    '901F94': ('TP-Link', 'router'), '9020C2': ('HP', 'pc'), '9020D7': ('Microsoft', 'pc'), '90235B': ('Amazon', 'tv'), '9025F2': ('Huawei', 'router'), '9027E4': ('Apple', 'phone'),
    '902AEE': ('Xiaomi', 'phone'), '902BD2': ('Huawei', 'router'), '902C09': ('Apple', 'phone'), '902E1C': ('Intel', 'pc'), '9035A2': ('Apple', 'phone'), '90380C': ('Espressif', 'iot'),
    '90395F': ('Amazon', 'tv'), '903C92': ('Apple', 'phone'), '903FC3': ('Huawei', 'router'), '903FEA': ('Huawei', 'router'), '9041B2': ('Ubiquiti', 'ap'), '904528': ('Nintendo', 'console'),
    '904748': ('Sony', 'tv'), '9047C2': ('Intel', 'pc'), '9049FA': ('Intel', 'pc'), '904C81': ('HP', 'pc'), '904CC5': ('Apple', 'phone'), '904DE2': ('Apple', 'phone'),
    '904E2B': ('Huawei', 'router'), '9051F8': ('HP', 'pc'), '905671': ('Cisco', 'ap'), '905E44': ('Huawei', 'router'), '905F7A': ('Apple', 'phone'), '9060F1': ('Apple', 'phone'),
    '9061AE': ('Intel', 'pc'), '90623F': ('Apple', 'phone'), '90633B': ('Samsung', 'phone'), '90649B': ('Espressif', 'iot'), '9064AD': ('Huawei', 'router'), '906584': ('Intel', 'pc'),
    '90671C': ('Huawei', 'router'), '9068C3': ('Motorola', 'phone'), '906989': ('Samsung', 'phone'), '906AEB': ('Microsoft', 'pc'), '907069': ('Espressif', 'iot'), '907240': ('Apple', 'phone'),
    '90735A': ('Motorola', 'phone'), '9074F2': ('Huawei', 'router'), '9077EE': ('Cisco', 'ap'), '907841': ('Intel', 'pc'), '9078B2': ('Xiaomi', 'phone'), '9079CF': ('ZTE', 'router'),
    '907E43': ('ZTE', 'router'), '90808F': ('Huawei', 'router'), '90812A': ('Apple', 'phone'), '908158': ('Apple', 'phone'), '908175': ('Samsung', 'phone'), '90840D': ('Apple', 'phone'),
    '908593': ('Cisco', 'ap'), '90869B': ('ZTE', 'router'), '908855': ('Cisco', 'ap'), '908A80': ('Cisco', 'ap'), '908C43': ('Apple', 'phone'), '908D6C': ('Apple', 'phone'),
    '908D6E': ('Dell', 'pc'), '908D78': ('D-Link', 'router'), '909412': ('Oppo', 'phone'), '909497': ('Huawei', 'router'), '9094E4': ('D-Link', 'router'), '909507': ('Huawei', 'router'),
    '90972E': ('Cisco', 'ap'), '9097D5': ('Espressif', 'iot'), '9097F3': ('Samsung', 'phone'), '909838': ('Huawei', 'router'), '909A4A': ('TP-Link', 'router'), '909B6F': ('Apple', 'phone'),
    '909C4A': ('Apple', 'phone'), '90A25B': ('Apple', 'phone'), '90A57D': ('Huawei', 'router'), '90A5AF': ('Huawei', 'router'), '90A822': ('Amazon', 'tv'), '90AC6D': ('Apple', 'phone'),
    '90AE1B': ('TP-Link', 'router'), '90B021': ('Intel', 'pc'), '90B0ED': ('Apple', 'phone'), '90B11C': ('Dell', 'pc'), '90B141': ('Motorola', 'phone'), '90B144': ('Samsung', 'phone'),
    '90B176': ('Intel', 'pc'), '90B21F': ('Apple', 'phone'), '90B339': ('Espressif', 'iot'), '90B622': ('Samsung', 'phone'), '90B790': ('Apple', 'phone'), '90B931': ('Apple', 'phone'),
    '90B942': ('ZTE', 'router'), '90B9F9': ('Motorola', 'phone'), '90BA09': ('Huawei', 'router'), '90C115': ('Sony', 'tv'), '90C1C6': ('Apple', 'phone'), '90C710': ('ZTE', 'router'),
    '90C7D8': ('ZTE', 'router'), '90C97E': ('Huawei', 'router'), '90CAFA': ('Google', 'phone'), '90CC7A': ('Huawei', 'router'), '90CCDF': ('Intel', 'pc'), '90CDE8': ('Apple', 'phone'),
    '90D432': ('ZTE', 'router'), '90D733': ('Huawei', 'router'), '90D8F3': ('ZTE', 'router'), '90DA72': ('Espressif', 'iot'), '90DD5D': ('Apple', 'phone'), '90DF7D': ('Realme', 'phone'),
    '90E17B': ('Apple', 'phone'), '90E2BA': ('Intel', 'pc'), '90E5B1': ('Espressif', 'iot'), '90E6BA': ('ASUSTek', 'pc'), '90E95E': ('Cisco', 'ap'), '90EB50': ('Cisco', 'ap'),
    '90ECEA': ('Apple', 'phone'), '90EEC7': ('Samsung', 'phone'), '90F1AA': ('Samsung', 'phone'), '90F644': ('Huawei', 'router'), '90F652': ('TP-Link', 'router'), '90F80C': ('Samsung', 'phone'),
    '90F82E': ('Amazon', 'tv'), '90F970': ('Huawei', 'router'), '90F9B7': ('Huawei', 'router'), '90FB5D': ('Xiaomi', 'phone'), '90FD61': ('Apple', 'phone'), '90FD73': ('ZTE', 'router'),
    '9400B0': ('Huawei', 'router'), '9401C2': ('Samsung', 'phone'), '94049C': ('Huawei', 'router'), '9408C7': ('Huawei', 'router'), '940B19': ('Huawei', 'router'), '940B83': ('ZTE', 'router'),
    '940BCD': ('Apple', 'phone'), '940C6D': ('TP-Link', 'router'), '940C98': ('Apple', 'phone'), '940D4B': ('Cisco', 'ap'), '940E5F': ('Apple', 'phone'), '940E6B': ('Huawei', 'router'),
    '940EE7': ('Huawei', 'router'), '94105A': ('Dell', 'pc'), '9415B2': ('Huawei', 'router'), '941625': ('Apple', 'phone'), '941700': ('Xiaomi', 'phone'), '941865': ('Netgear', 'router'),
    '941882': ('HP', 'pc'), '941DD4': ('Google', 'phone'), '942157': ('Apple', 'phone'), '942453': ('Huawei', 'router'), '942533': ('Huawei', 'router'), '94261D': ('Huawei', 'router'),
    '94270E': ('Intel', 'pc'), '94286F': ('ZTE', 'router'), '942A6F': ('Ubiquiti', 'ap'), '942B68': ('Apple', 'phone'), '942D3A': ('ZTE', 'router'), '942DDC': ('Samsung', 'phone'),
    '9433D8': ('Cisco', 'ap'), '94350A': ('Samsung', 'phone'), '943589': ('Huawei', 'router'), '9437F7': ('Huawei', 'router'), '94390E': ('Intel', 'pc'), '943A91': ('Amazon', 'tv'),
    '943B22': ('Netgear', 'router'), '943CC6': ('Espressif', 'iot'), '943FC2': ('HP', 'pc'), '943FD6': ('Apple', 'phone'), '9440C9': ('HP', 'pc'), '9440F3': ('Huawei', 'router'),
    '944560': ('Google', 'phone'), '944667': ('Cisco', 'ap'), '944788': ('Huawei', 'router'), '9449F6': ('Huawei', 'router'), '945103': ('Samsung', 'phone'), '9451DC': ('Espressif', 'iot'),
    '945244': ('Samsung', 'phone'), '9453FF': ('Intel', 'pc'), '9454C5': ('Espressif', 'iot'), '9454CE': ('Oppo', 'phone'), '9457A5': ('HP', 'pc'), '9458CB': ('Nintendo', 'console'),
    '945915': ('Amazon', 'tv'), '945AEA': ('Huawei', 'router'), '945AFC': ('Amazon', 'tv'), '945C9A': ('Apple', 'phone'), '946010': ('Huawei', 'router'), '9460D5': ('HP', 'pc'),
    '94626D': ('Xiaomi', 'phone'), '9463D1': ('Samsung', 'phone'), '946424': ('HP', 'pc'), '94652D': ('OnePlus', 'phone'), '94659C': ('Intel', 'pc'), '946A7C': ('OnePlus', 'phone'),
    '94742E': ('Mercusys', 'router'), '9476B7': ('Samsung', 'phone'), '94772B': ('Huawei', 'router'), '947AF4': ('Huawei', 'router'), '947BAE': ('Xiaomi', 'phone'), '947BE7': ('Samsung', 'phone'),
    '947D77': ('Huawei', 'router'), '948580': ('Amazon', 'tv'), '9487E0': ('Xiaomi', 'phone'), '948978': ('Apple', 'phone'), '948AC6': ('Realme', 'phone'), '948B93': ('Xiaomi', 'phone'),
    '948BC1': ('Samsung', 'phone'), '948E6D': ('Nintendo', 'console'), '949010': ('Huawei', 'router'), '949426': ('Apple', 'phone'), '9495A0': ('Google', 'phone'), '9497AE': ('Oppo', 'phone'),
    '949869': ('ZTE', 'router'), '949AA9': ('Microsoft', 'pc'), '949CBE': ('Huawei', 'router'), '949F8B': ('ZTE', 'router'), '94A07D': ('Huawei', 'router'), '94A25D': ('Huawei', 'router'),
    '94A4F9': ('Huawei', 'router'), '94A67E': ('Netgear', 'router'), '94A7B7': ('ZTE', 'router'), '94A990': ('Espressif', 'iot'), '94AD05': ('Huawei', 'router'), '94AD23': ('Apple', 'phone'),
    '94AEF0': ('Cisco', 'ap'), '94B01F': ('Apple', 'phone'), '94B10A': ('Samsung', 'phone'), '94B271': ('Huawei', 'router'), '94B40F': ('HP', 'pc'), '94B43A': ('Samsung', 'phone'),
    '94B555': ('Espressif', 'iot'), '94B609': ('Intel', 'pc'), '94B86D': ('Intel', 'pc'), '94B97E': ('Espressif', 'iot'), '94BE46': ('Motorola', 'phone'), '94BF2D': ('Apple', 'phone'),
    '94BF80': ('ZTE', 'router'), '94CBCD': ('ZTE', 'router'), '94CE0F': ('Huawei', 'router'), '94CE2C': ('Sony', 'tv'), '94CFB0': ('Huawei', 'router'), '94D00D': ('Huawei', 'router'),
    '94D029': ('Oppo', 'phone'), '94D2BC': ('Huawei', 'router'), '94D331': ('Xiaomi', 'phone'), '94D469': ('Cisco', 'ap'), '94D54D': ('Huawei', 'router'), '94D771': ('Samsung', 'phone'),
    '94D9B3': ('TP-Link', 'router'), '94DB56': ('Sony', 'tv'), '94DBDA': ('Huawei', 'router'), '94DDF8': ('Brother', 'printer'), '94DF34': ('Huawei', 'router'), '94E129': ('Samsung', 'phone'),
    '94E1AC': ('Hikvision', 'camera'), '94E23C': ('Intel', 'pc'), '94E300': ('Huawei', 'router'), '94E3EE': ('ZTE', 'router'), '94E4BA': ('Huawei', 'router'), '94E686': ('Espressif', 'iot'),
    '94E6BA': ('Samsung', 'phone'), '94E6F7': ('Intel', 'pc'), '94E70B': ('Intel', 'pc'), '94E7EA': ('Huawei', 'router'), '94E7F3': ('Huawei', 'router'), '94E96A': ('Apple', 'phone'),
    '94E9EE': ('Huawei', 'router'), '94EA32': ('Apple', 'phone'), '94EB2C': ('Google', 'phone'), '94EC13': ('Ezviz', 'camera'), '94EF50': ('TP-Link', 'router'), '94F128': ('HP', 'pc'),
    '94F6A3': ('Apple', 'phone'), '94F6D6': ('Apple', 'phone'), '94FC9A': ('Google', 'phone'), '94FE22': ('Huawei', 'router'), '94FF06': ('HP', 'pc'), '98006A': ('ZTE', 'router'),
    '9800C6': ('Apple', 'phone'), '9801A7': ('Apple', 'phone'), '98038E': ('TP-Link', 'router'), '9803D8': ('Apple', 'phone'), '98045F': ('Huawei', 'router'), '98063C': ('Samsung', 'phone'),
    '980709': ('Huawei', 'router'), '98076A': ('Apple', 'phone'), '9809CF': ('OnePlus', 'phone'), '980C82': ('Samsung', 'phone'), '980CA5': ('Motorola', 'phone'), '980D51': ('Huawei', 'router'),
    '980D6F': ('Samsung', 'phone'), '980DAF': ('Apple', 'phone'), '9810E8': ('Apple', 'phone'), '9812E0': ('Xiaomi', 'phone'), '981333': ('ZTE', 'router'), '98171A': ('Xiaomi', 'phone'),
    '9817F1': ('ZTE', 'router'), '981888': ('Cisco', 'ap'), '981A35': ('Huawei', 'router'), '981CA2': ('Apple', 'phone'), '981DFA': ('Samsung', 'phone'), '98226E': ('Amazon', 'tv'),
    '98247B': ('Huawei', 'router'), '98254A': ('TP-Link', 'router'), '982A0A': ('Intelbras', 'router'), '982AFD': ('Huawei', 'router'), '982BA6': ('Motorola', 'phone'), '982CBC': ('Intel', 'pc'),
    '982D68': ('Samsung', 'phone'), '982FF8': ('Huawei', 'router'), '9835ED': ('Huawei', 'router'), '98398E': ('Samsung', 'phone'), '983A1F': ('Google', 'phone'), '983B8F': ('Intel', 'pc'),
    '983C8C': ('Apple', 'phone'), '983DAE': ('Espressif', 'iot'), '983F60': ('Huawei', 'router'), '983FA4': ('ZTE', 'router'), '983FE8': ('Samsung', 'phone'), '9840BB': ('Dell', 'pc'),
    '98415C': ('Nintendo', 'console'), '9842F5': ('Apple', 'phone'), '9843FA': ('Intel', 'pc'), '9844CE': ('Huawei', 'router'), '98460A': ('Apple', 'phone'), '984827': ('TP-Link', 'router'),
    '984874': ('Huawei', 'router'), '984B06': ('Huawei', 'router'), '984BE1': ('HP', 'pc'), '984E8A': ('Samsung', 'phone'), '984FEE': ('Intel', 'pc'), '98502E': ('Apple', 'phone'),
    '9851FC': ('Huawei', 'router'), '985207': ('Huawei', 'router'), '9852B1': ('Samsung', 'phone'), '98535F': ('Huawei', 'router'), '98541B': ('Intel', 'pc'), '98597A': ('Intel', 'pc'),
    '985A98': ('Huawei', 'router'), '985AEB': ('Apple', 'phone'), '985F41': ('Intel', 'pc'), '985FD3': ('Microsoft', 'pc'), '9860CA': ('Apple', 'phone'), '986110': ('Huawei', 'router'),
    '986610': ('ZTE', 'router'), '98698A': ('Apple', 'phone'), '986CF5': ('ZTE', 'router'), '986F60': ('Oppo', 'phone'), '98751A': ('Huawei', 'router'), '987552': ('Xiaomi', 'phone'),
    '987A14': ('Microsoft', 'pc'), '987A9B': ('TCL', 'tv'), '987EB5': ('Huawei', 'router'), '9880EE': ('Samsung', 'phone'), '98818A': ('Huawei', 'router'), '988389': ('Samsung', 'phone'),
    '98876C': ('Huawei', 'router'), '98886C': ('Huawei', 'router'), '9888E0': ('Espressif', 'iot'), '988B0A': ('Hikvision', 'camera'), '988D46': ('Intel', 'pc'), '988F00': ('HP', 'pc'),
    '989096': ('Dell', 'pc'), '9893CC': ('LG', 'tv'), '9897CC': ('TP-Link', 'router'), '989891': ('ZTE', 'router'), '9898FB': ('Google', 'phone'), '989AB9': ('ZTE', 'router'),
    '989C57': ('Huawei', 'router'), '989DE5': ('Hikvision', 'camera'), '989E63': ('Apple', 'phone'), '989F1E': ('Huawei', 'router'), '98A2C0': ('Cisco', 'ap'), '98A316': ('Espressif', 'iot'),
    '98A375': ('Huawei', 'router'), '98A5F9': ('Apple', 'phone'), '98ACEF': ('Realme', 'phone'), '98AD1D': ('Huawei', 'router'), '98AF65': ('Intel', 'pc'), '98B08B': ('Samsung', 'phone'),
    '98B379': ('Apple', 'phone'), '98B3EF': ('Huawei', 'router'), '98B6E9': ('Nintendo', 'console'), '98B8BA': ('LG', 'tv'), '98B8BC': ('Samsung', 'phone'), '98B8E3': ('Apple', 'phone'),
    '98BA5F': ('TP-Link', 'router'), '98BD80': ('Intel', 'pc'), '98C063': ('Huawei', 'router'), '98C08A': ('Huawei', 'router'), '98C377': ('Espressif', 'iot'), '98C400': ('Cisco', 'ap'),
    '98CA33': ('Apple', 'phone'), '98CAB5': ('Apple', 'phone'), '98CCF3': ('Amazon', 'tv'), '98CDAC': ('Espressif', 'iot'), '98CF7D': ('Apple', 'phone'), '98D293': ('Google', 'phone'),
    '98D3D7': ('Huawei', 'router'), '98D6BB': ('Apple', 'phone'), '98D6F7': ('LG', 'tv'), '98D742': ('Samsung', 'phone'), '98D7E1': ('Cisco', 'ap'), '98DAC4': ('TP-Link', 'router'),
    '98DD60': ('Apple', 'phone'), '98DED0': ('TP-Link', 'router'), '98DF82': ('Hikvision', 'camera'), '98E081': ('Xiaomi', 'phone'), '98E0D9': ('Apple', 'phone'), '98E255': ('Nintendo', 'console'),
    '98E55B': ('Intelbras', 'router'), '98E743': ('Dell', 'pc'), '98E7F4': ('HP', 'pc'), '98E7F5': ('Huawei', 'router'), '98E859': ('Apple', 'phone'), '98E8FA': ('Nintendo', 'console'),
    '98EE8C': ('ZTE', 'router'), '98EE94': ('Xiaomi', 'phone'), '98F04C': ('Cisco', 'ap'), '98F083': ('Huawei', 'router'), '98F0AB': ('Apple', 'phone'), '98F112': ('Hikvision', 'camera'),
    '98F2B3': ('HP', 'pc'), '98F3F6': ('Huawei', 'router'), '98F428': ('ZTE', 'router'), '98F4AB': ('Espressif', 'iot'), '98F537': ('ZTE', 'router'), '98F621': ('Xiaomi', 'phone'),
    '98F9CC': ('Dahua', 'camera'), '98FA2E': ('Sony', 'tv'), '98FAE3': ('Xiaomi', 'phone'), '98FB27': ('Samsung', 'phone'), '98FC11': ('Cisco', 'ap'), '98FE3E': ('Intel', 'pc'),
    '98FE54': ('Raspberry Pi', 'iot'), '98FE94': ('Apple', 'phone'), '98FEE1': ('Apple', 'phone'), '98FFD0': ('Lenovo', 'pc'), '9C0298': ('Samsung', 'phone'), '9C0351': ('Huawei', 'router'),
    '9C04EB': ('Apple', 'phone'), '9C05D6': ('Ubiquiti', 'ap'), '9C098B': ('Cisco', 'ap'), '9C09CA': ('Huawei', 'router'), '9C0CDF': ('Oppo', 'phone'), '9C139E': ('Espressif', 'iot'),
    '9C1463': ('Dahua', 'camera'), '9C1A25': ('Apple', 'phone'), '9C1C12': ('HP', 'pc'), '9C1D36': ('Huawei', 'router'), '9C207B': ('Apple', 'phone'), '9C216A': ('TP-Link', 'router'),
    '9C2595': ('Samsung', 'phone'), '9C28B3': ('Apple', 'phone'), '9C28EF': ('Huawei', 'router'), '9C28F7': ('Xiaomi', 'phone'), '9C293F': ('Apple', 'phone'), '9C2976': ('Intel', 'pc'),
    '9C2A83': ('Samsung', 'phone'), '9C2E7A': ('Samsung', 'phone'), '9C2EA1': ('Xiaomi', 'phone'), '9C2F4E': ('ZTE', 'router'), '9C32CE': ('Canon', 'printer'), '9C35EB': ('Apple', 'phone'),
    '9C3708': ('HP', 'pc'), '9C37CB': ('Sony', 'tv'), '9C37F4': ('Huawei', 'router'), '9C3818': ('Cisco', 'ap'), '9C3928': ('Samsung', 'phone'), '9C3AAF': ('Samsung', 'phone'),
    '9C3DCF': ('Netgear', 'router'), '9C3E53': ('Apple', 'phone'), '9C4782': ('TP-Link', 'router'), '9C4929': ('Huawei', 'router'), '9C4DC2': ('Cisco', 'ap'), '9C4E20': ('Cisco', 'ap'),
    '9C4E36': ('Intel', 'pc'), '9C4F5F': ('Google', 'phone'), '9C4FAC': ('ZTE', 'router'), '9C4FDA': ('Apple', 'phone'), '9C52F8': ('Huawei', 'router'), '9C5322': ('TP-Link', 'router'),
    '9C5416': ('Cisco', 'ap'), '9C5636': ('Huawei', 'router'), '9C5766': ('Huawei', 'router'), '9C57AD': ('Cisco', 'ap'), '9C583C': ('Apple', 'phone'), '9C5884': ('Apple', 'phone'),
    '9C5A81': ('Xiaomi', 'phone'), '9C5C8E': ('ASUSTek', 'pc'), '9C5CF9': ('Sony', 'tv'), '9C5F5A': ('Oppo', 'phone'), '9C5FB0': ('Samsung', 'phone'), '9C6076': ('Apple', 'phone'),
    '9C61D7': ('Huawei', 'router'), '9C635B': ('ZTE', 'router'), '9C63ED': ('ZTE', 'router'), '9C648B': ('Apple', 'phone'), '9C65B0': ('Samsung', 'phone'), '9C65EB': ('Intel', 'pc'),
    '9C6697': ('Cisco', 'ap'), '9C67D6': ('Intel', 'pc'), '9C69D1': ('Huawei', 'router'), '9C6B00': ('ASRock', 'pc'), '9C6B72': ('Realme', 'phone'), '9C6C15': ('Microsoft', 'pc'),
    '9C6F52': ('ZTE', 'router'), '9C713A': ('Huawei', 'router'), '9C7370': ('Huawei', 'router'), '9C73B1': ('Samsung', 'phone'), '9C7403': ('Oppo', 'phone'), '9C741A': ('Huawei', 'router'),
    '9C746F': ('Huawei', 'router'), '9C760E': ('Apple', 'phone'), '9C79E3': ('Apple', 'phone'), '9C7BEF': ('HP', 'pc'), '9C7DA3': ('Huawei', 'router'), '9C823F': ('Huawei', 'router'),
    '9C8306': ('Samsung', 'phone'), '9C84BF': ('Apple', 'phone'), '9C862B': ('Motorola', 'phone'), '9C8BA0': ('Apple', 'phone'), '9C8C6E': ('Samsung', 'phone'), '9C8CD8': ('HP', 'pc'),
    '9C8E99': ('HP', 'pc'), '9C8E9C': ('Huawei', 'router'), '9C924F': ('Apple', 'phone'), '9C9567': ('Huawei', 'router'), '9C9613': ('Lenovo', 'pc'), '9C96D5': ('Espressif', 'iot'),
    '9C971B': ('Intel', 'pc'), '9C9774': ('Huawei', 'router'), '9C9793': ('Huawei', 'router'), '9C99A0': ('Xiaomi', 'phone'), '9C9C1F': ('Espressif', 'iot'), '9C9D7E': ('Xiaomi', 'phone'),
    '9C9E6E': ('Espressif', 'iot'), '9C9E71': ('Huawei', 'router'), '9C9ED5': ('Xiaomi', 'phone'), '9CA118': ('Huawei', 'router'), '9CA2F4': ('TP-Link', 'router'), '9CA513': ('Samsung', 'phone'),
    '9CA615': ('TP-Link', 'router'), '9CA9B8': ('Cisco', 'ap'), '9CA9C5': ('Apple', 'phone'), '9CA9E4': ('ZTE', 'router'), '9CAA1B': ('Microsoft', 'pc'), '9CAA5D': ('Oppo', 'phone'),
    '9CADE0': ('Intel', 'pc'), '9CAED3': ('Epson', 'printer'), '9CAFCA': ('Cisco', 'ap'), '9CB150': ('Intel', 'pc'), '9CB2B2': ('Huawei', 'router'), '9CB2E8': ('Huawei', 'router'),
    '9CB400': ('ZTE', 'router'), '9CB654': ('HP', 'pc'), '9CBCA6': ('HP', 'pc'), '9CBCF0': ('Xiaomi', 'phone'), '9CBFCD': ('Huawei', 'router'), '9CC172': ('Huawei', 'router'),
    '9CC394': ('Apple', 'phone'), '9CC8E9': ('Amazon', 'tv'), '9CC9EB': ('Netgear', 'router'), '9CCC01': ('Espressif', 'iot'), '9CD24B': ('ZTE', 'router'), '9CD35B': ('Samsung', 'phone'),
    '9CD36D': ('Netgear', 'router'), '9CD57D': ('Cisco', 'ap'), '9CD643': ('D-Link', 'router'), '9CD917': ('Motorola', 'phone'), '9CDA3E': ('Intel', 'pc'), '9CDAA8': ('Apple', 'phone'),
    '9CDAB7': ('HP', 'pc'), '9CDBAF': ('Huawei', 'router'), '9CDC71': ('HP', 'pc'), '9CDF8A': ('Huawei', 'router'), '9CE063': ('Samsung', 'phone'), '9CE087': ('Espressif', 'iot'),
    '9CE176': ('Cisco', 'ap'), '9CE330': ('Cisco', 'ap'), '9CE33F': ('Apple', 'phone'), '9CE374': ('Huawei', 'router'), '9CE635': ('Nintendo', 'console'), '9CE65E': ('Apple', 'phone'),
    '9CE6E7': ('Samsung', 'phone'), '9CE91C': ('ZTE', 'router'), '9CEC61': ('Huawei', 'router'), '9CF1D4': ('Roku', 'tv'), '9CF27E': ('Samsung', 'phone'), '9CF387': ('Apple', 'phone'),
    '9CF3AC': ('Apple', 'phone'), '9CF48E': ('Apple', 'phone'), '9CF531': ('Oppo', 'phone'), '9CFA76': ('Apple', 'phone'), '9CFB77': ('Oppo', 'phone'), '9CFC01': ('Apple', 'phone'),
    '9CFC28': ('Apple', 'phone'), '9CFCE8': ('Intel', 'pc'), 'A002A5': ('Intel', 'pc'), 'A002DC': ('Amazon', 'tv'), 'A00460': ('Netgear', 'router'), 'A00798': ('Samsung', 'phone'),
    'A0086F': ('Huawei', 'router'), 'A0092E': ('ZTE', 'router'), 'A00A9A': ('Huawei', 'router'), 'A00BBA': ('Samsung', 'phone'), 'A00E98': ('Huawei', 'router'), 'A00F37': ('Cisco', 'ap'),
    'A01077': ('ZTE', 'router'), 'A01081': ('Samsung', 'phone'), 'A01217': ('Oppo', 'phone'), 'A01828': ('Apple', 'phone'), 'A01B9E': ('Samsung', 'phone'), 'A01C8D': ('Huawei', 'router'),
    'A01D48': ('HP', 'pc'), 'A020A6': ('Espressif', 'iot'), 'A02195': ('Samsung', 'phone'), 'A021B7': ('Netgear', 'router'), 'A0239F': ('Cisco', 'ap'), 'A025D7': ('HP', 'pc'),
    'A027B6': ('Samsung', 'phone'), 'A02919': ('Dell', 'pc'), 'A02942': ('Intel', 'pc'), 'A02BB8': ('HP', 'pc'), 'A031DB': ('Huawei', 'router'), 'A03299': ('Lenovo', 'pc'),
    'A0334F': ('Cisco', 'ap'), 'A03679': ('Huawei', 'router'), 'A0369F': ('Intel', 'pc'), 'A036BC': ('ASUSTek', 'pc'), 'A039F7': ('LG', 'tv'), 'A03BE3': ('Apple', 'phone'),
    'A03D6E': ('Cisco', 'ap'), 'A03D6F': ('Cisco', 'ap'), 'A0406F': ('Huawei', 'router'), 'A040A0': ('Netgear', 'router'), 'A04147': ('Huawei', 'router'), 'A042D1': ('Huawei', 'router'),
    'A0445C': ('Huawei', 'router'), 'A0465A': ('Motorola', 'phone'), 'A0481C': ('HP', 'pc'), 'A04839': ('Huawei', 'router'), 'A04A5E': ('Microsoft', 'pc'), 'A04E8D': ('Cisco', 'ap'),
    'A04EA7': ('Apple', 'phone'), 'A04ECF': ('Apple', 'phone'), 'A04F52': ('Intel', 'pc'), 'A04F85': ('LG', 'tv'), 'A0510B': ('Intel', 'pc'), 'A05272': ('Apple', 'phone'),
    'A0552E': ('ZTE', 'router'), 'A0554F': ('Cisco', 'ap'), 'A0562C': ('Samsung', 'phone'), 'A056F3': ('Apple', 'phone'), 'A057E3': ('Huawei', 'router'), 'A05911': ('Cisco', 'ap'),
    'A05950': ('Intel', 'pc'), 'A06025': ('Espressif', 'iot'), 'A06090': ('Samsung', 'phone'), 'A06391': ('Netgear', 'router'), 'A070B7': ('Huawei', 'router'), 'A07591': ('Samsung', 'phone'),
    'A0764E': ('Espressif', 'iot'), 'A07817': ('Apple', 'phone'), 'A0782D': ('Apple', 'phone'), 'A07CE4': ('Huawei', 'router'), 'A07D9C': ('Samsung', 'phone'), 'A08069': ('Intel', 'pc'),
    'A0821F': ('Samsung', 'phone'), 'A08527': ('Intel', 'pc'), 'A085E3': ('Espressif', 'iot'), 'A085FC': ('Microsoft', 'pc'), 'A086C6': ('Xiaomi', 'phone'), 'A087BE': ('Apple', 'phone'),
    'A08869': ('Intel', 'pc'), 'A0889D': ('Huawei', 'router'), 'A088B4': ('Intel', 'pc'), 'A08CF8': ('Huawei', 'router'), 'A08CFD': ('HP', 'pc'), 'A08D16': ('Huawei', 'router'),
    'A09169': ('LG', 'tv'), 'A091A2': ('OnePlus', 'phone'), 'A091C8': ('ZTE', 'router'), 'A09208': ('Tuya', 'iot'), 'A09347': ('Oppo', 'phone'), 'A09351': ('Cisco', 'ap'),
    'A0941A': ('Oppo', 'phone'), 'A0999B': ('Apple', 'phone'), 'A09A8E': ('Apple', 'phone'), 'A09D22': ('Apple', 'phone'), 'A09F7A': ('D-Link', 'router'), 'A0A001': ('HP', 'pc'),
    'A0A0DC': ('Huawei', 'router'), 'A0A309': ('Apple', 'phone'), 'A0A33B': ('Huawei', 'router'), 'A0A3B3': ('Espressif', 'iot'), 'A0A3F0': ('D-Link', 'router'), 'A0A47F': ('Cisco', 'ap'),
    'A0A4C5': ('Intel', 'pc'), 'A0A8CD': ('Intel', 'pc'), 'A0AB1B': ('D-Link', 'router'), 'A0AC69': ('Samsung', 'phone'), 'A0AD62': ('Huawei', 'router'), 'A0AD9F': ('ASUSTek', 'pc'),
    'A0AF12': ('Huawei', 'router'), 'A0AFBD': ('Intel', 'pc'), 'A0B0BD': ('Samsung', 'phone'), 'A0B15C': ('Google', 'phone'), 'A0B339': ('Intel', 'pc'), 'A0B3CC': ('HP', 'pc'),
    'A0B40F': ('Apple', 'phone'), 'A0B439': ('Cisco', 'ap'), 'A0B4A5': ('Samsung', 'phone'), 'A0B765': ('Espressif', 'iot'), 'A0BC6F': ('Cisco', 'ap'), 'A0BD1D': ('Dahua', 'camera'),
    'A0C1C5': ('Apple', 'phone'), 'A0C20D': ('Huawei', 'router'), 'A0C589': ('Intel', 'pc'), 'A0C7D2': ('Cisco', 'ap'), 'A0C926': ('Huawei', 'router'), 'A0CBFD': ('Samsung', 'phone'),
    'A0CF5B': ('Cisco', 'ap'), 'A0CFF5': ('ZTE', 'router'), 'A0D05B': ('Samsung', 'phone'), 'A0D0DC': ('Amazon', 'tv'), 'A0D1B3': ('Apple', 'phone'), 'A0D2B1': ('Amazon', 'tv'),
    'A0D365': ('Intel', 'pc'), 'A0D37A': ('Intel', 'pc'), 'A0D3C1': ('HP', 'pc'), 'A0D722': ('Samsung', 'phone'), 'A0D795': ('Apple', 'phone'), 'A0D7A0': ('Huawei', 'router'),
    'A0D7F3': ('Samsung', 'phone'), 'A0D807': ('Huawei', 'router'), 'A0DD6C': ('Espressif', 'iot'), 'A0DE0F': ('Huawei', 'router'), 'A0DF15': ('Huawei', 'router'), 'A0E0AF': ('Cisco', 'ap'),
    'A0E390': ('Apple', 'phone'), 'A0E453': ('Sony', 'tv'), 'A0E70B': ('Intel', 'pc'), 'A0EC80': ('ZTE', 'router'), 'A0ECF9': ('Cisco', 'ap'), 'A0EDCD': ('Apple', 'phone'),
    'A0EE1A': ('Apple', 'phone'), 'A0F262': ('Espressif', 'iot'), 'A0F3C1': ('TP-Link', 'router'), 'A0F479': ('Huawei', 'router'), 'A0F849': ('Cisco', 'ap'), 'A0FAC8': ('Huawei', 'router'),
    'A0FBC5': ('Apple', 'phone'), 'A0FF0C': ('Hikvision', 'camera'), 'A4004E': ('Cisco', 'ap'), 'A400E2': ('Huawei', 'router'), 'A402B7': ('Amazon', 'tv'), 'A402B9': ('Intel', 'pc'),
    'A407B6': ('Samsung', 'phone'), 'A40801': ('Amazon', 'tv'), 'A40987': ('Apple', 'phone'), 'A409B3': ('Huawei', 'router'), 'A40CC3': ('Cisco', 'ap'), 'A40E75': ('HP', 'pc'),
    'A40F98': ('Oppo', 'phone'), 'A410B6': ('Cisco', 'ap'), 'A41194': ('Lenovo', 'pc'), 'A411BB': ('Cisco', 'ap'), 'A41232': ('Oppo', 'phone'), 'A41437': ('Hikvision', 'camera'),
    'A416C0': ('Apple', 'phone'), 'A416E7': ('Huawei', 'router'), 'A4178B': ('Huawei', 'router'), 'A41875': ('Cisco', 'ap'), 'A41A3A': ('TP-Link', 'router'), 'A41A6E': ('ZTE', 'router'),
    'A41F72': ('Dell', 'pc'), 'A422B6': ('Motorola', 'phone'), 'A426CA': ('Intel', 'pc'), 'A42902': ('Hikvision', 'camera'), 'A42A95': ('D-Link', 'router'), 'A42B8C': ('Netgear', 'router'),
    'A42BB0': ('TP-Link', 'router'), 'A42DF1': ('Motorola', 'phone'), 'A4307A': ('Samsung', 'phone'), 'A43135': ('Apple', 'phone'), 'A434D9': ('Intel', 'pc'), 'A4373E': ('Huawei', 'router'),
    'A43828': ('Huawei', 'router'), 'A438CC': ('Nintendo', 'console'), 'A439B3': ('Xiaomi', 'phone'), 'A43B0E': ('Huawei', 'router'), 'A43D78': ('Oppo', 'phone'), 'A43FA7': ('HP', 'pc'),
    'A44027': ('ZTE', 'router'), 'A4423B': ('Intel', 'pc'), 'A44280': ('Apple', 'phone'), 'A44343': ('Huawei', 'router'), 'A44380': ('Huawei', 'router'), 'A44519': ('Xiaomi', 'phone'),
    'A446B4': ('Huawei', 'router'), 'A44BD5': ('Xiaomi', 'phone'), 'A44BD9': ('Hikvision', 'camera'), 'A44C11': ('Cisco', 'ap'), 'A44CC8': ('Dell', 'pc'), 'A44E31': ('Intel', 'pc'),
    'A45046': ('Xiaomi', 'phone'), 'A4516F': ('Microsoft', 'pc'), 'A4530E': ('Cisco', 'ap'), 'A45590': ('Xiaomi', 'phone'), 'A45630': ('Cisco', 'ap'), 'A45C27': ('Nintendo', 'console'),
    'A45D36': ('HP', 'pc'), 'A45E60': ('Apple', 'phone'), 'A46706': ('Apple', 'phone'), 'A46BB6': ('Intel', 'pc'), 'A46C24': ('Huawei', 'router'), 'A46C2A': ('Cisco', 'ap'),
    'A46CF1': ('Samsung', 'phone'), 'A46DA4': ('Huawei', 'router'), 'A46E17': ('Cisco', 'ap'), 'A470D6': ('Motorola', 'phone'), 'A47174': ('Huawei', 'router'), 'A475B9': ('Samsung', 'phone'),
    'A47733': ('Google', 'phone'), 'A477F3': ('Apple', 'phone'), 'A47806': ('Cisco', 'ap'), 'A47952': ('Huawei', 'router'), 'A47AEB': ('Huawei', 'router'), 'A47B1A': ('Huawei', 'router'),
    'A47B9D': ('Espressif', 'iot'), 'A47CC9': ('Huawei', 'router'), 'A47E39': ('ZTE', 'router'), 'A483E7': ('Apple', 'phone'), 'A48431': ('Samsung', 'phone'), 'A48873': ('Cisco', 'ap'),
    'A48CDB': ('Lenovo', 'pc'), 'A4933F': ('Huawei', 'router'), 'A4934C': ('Cisco', 'ap'), 'A493AD': ('Huawei', 'router'), 'A493FE': ('Huawei', 'router'), 'A49700': ('Cisco', 'ap'),
    'A49947': ('Huawei', 'router'), 'A49A58': ('Samsung', 'phone'), 'A49B4F': ('Huawei', 'router'), 'A49BCD': ('Cisco', 'ap'), 'A49DDD': ('Samsung', 'phone'), 'A49FE7': ('Samsung', 'phone'),
    'A4A24A': ('Cisco', 'ap'), 'A4A459': ('Hikvision', 'camera'), 'A4A46B': ('Huawei', 'router'), 'A4A490': ('Samsung', 'phone'), 'A4A584': ('Cisco', 'ap'), 'A4A930': ('Xiaomi', 'phone'),
    'A4AAFE': ('Huawei', 'router'), 'A4AC0F': ('Huawei', 'router'), 'A4B197': ('Apple', 'phone'), 'A4B1C1': ('Intel', 'pc'), 'A4B239': ('Cisco', 'ap'), 'A4B439': ('Cisco', 'ap'),
    'A4B61E': ('Huawei', 'router'), 'A4B805': ('Apple', 'phone'), 'A4BA70': ('Xiaomi', 'phone'), 'A4BA76': ('Huawei', 'router'), 'A4BADB': ('Dell', 'pc'), 'A4BB6D': ('Dell', 'pc'),
    'A4BDC4': ('Huawei', 'router'), 'A4BE2B': ('Huawei', 'router'), 'A4BF01': ('Intel', 'pc'), 'A4C0E1': ('Nintendo', 'console'), 'A4C1E8': ('Nintendo', 'console'), 'A4C337': ('Apple', 'phone'),
    'A4C361': ('Apple', 'phone'), 'A4C3BE': ('Xiaomi', 'phone'), 'A4C3F0': ('Intel', 'pc'), 'A4C494': ('Intel', 'pc'), 'A4C54E': ('Huawei', 'router'), 'A4C64F': ('Huawei', 'router'),
    'A4C69A': ('Samsung', 'phone'), 'A4C6F0': ('Apple', 'phone'), 'A4C74B': ('Huawei', 'router'), 'A4C788': ('Xiaomi', 'phone'), 'A4C939': ('Oppo', 'phone'), 'A4CAA0': ('Huawei', 'router'),
    'A4CB8F': ('Espressif', 'iot'), 'A4CBF6': ('Huawei', 'router'), 'A4CCB3': ('Xiaomi', 'phone'), 'A4CCB9': ('Realme', 'phone'), 'A4CF03': ('Realme', 'phone'), 'A4CF12': ('Espressif', 'iot'),
    'A4CF99': ('Apple', 'phone'), 'A4D18C': ('Apple', 'phone'), 'A4D1D2': ('Apple', 'phone'), 'A4D23E': ('Apple', 'phone'), 'A4D5C2': ('Hikvision', 'camera'), 'A4D73C': ('Epson', 'printer'),
    'A4D931': ('Apple', 'phone'), 'A4D990': ('Samsung', 'phone'), 'A4DCBE': ('Huawei', 'router'), 'A4DCD5': ('Cisco', 'ap'), 'A4DD58': ('Huawei', 'router'), 'A4E287': ('Xiaomi', 'phone'),
    'A4E57C': ('Espressif', 'iot'), 'A4E972': ('Espressif', 'iot'), 'A4E975': ('Apple', 'phone'), 'A4EBD3': ('Samsung', 'phone'), 'A4EE57': ('Epson', 'printer'), 'A4F00F': ('Espressif', 'iot'),
    'A4F01F': ('Canon', 'printer'), 'A4F05E': ('Oppo', 'phone'), 'A4F1E8': ('Apple', 'phone'), 'A4F33B': ('ZTE', 'router'), 'A4F6E6': ('Apple', 'phone'), 'A4F6E8': ('Apple', 'phone'),
    'A4F841': ('Apple', 'phone'), 'A4F8FF': ('Ubiquiti', 'ap'), 'A4F921': ('Apple', 'phone'), 'A4F933': ('Intel', 'pc'), 'A4FC14': ('Apple', 'phone'), 'A4FCE7': ('Huawei', 'router'),
    'A4FF9F': ('Xiaomi', 'phone'), 'A802DB': ('ZTE', 'router'), 'A8032A': ('Espressif', 'iot'), 'A803CC': ('Samsung', 'phone'), 'A80600': ('Samsung', 'phone'), 'A809B1': ('Huawei', 'router'),
    'A80C0D': ('Cisco', 'ap'), 'A80C63': ('Huawei', 'router'), 'A80DE1': ('Huawei', 'router'), 'A8154D': ('TP-Link', 'router'), 'A816B2': ('LG', 'tv'), 'A816D0': ('Samsung', 'phone'),
    'A81AF1': ('Apple', 'phone'), 'A81B5A': ('Oppo', 'phone'), 'A82066': ('Apple', 'phone'), 'A823FE': ('LG', 'tv'), 'A82948': ('TP-Link', 'router'), 'A829DC': ('TP-Link', 'router'),
    'A82BB9': ('Samsung', 'phone'), 'A82BCD': ('Huawei', 'router'), 'A82BD5': ('Xiaomi', 'phone'), 'A82C89': ('Apple', 'phone'), 'A830BC': ('Samsung', 'phone'), 'A8346A': ('Samsung', 'phone'),
    'A83512': ('Huawei', 'router'), 'A83759': ('Huawei', 'router'), 'A83B5C': ('Huawei', 'router'), 'A83CA5': ('Dell', 'pc'), 'A83ED3': ('Huawei', 'router'), 'A84021': ('ZTE', 'router'),
    'A842A1': ('TP-Link', 'router'), 'A842E3': ('Espressif', 'iot'), 'A84616': ('Huawei', 'router'), 'A84674': ('Espressif', 'iot'), 'A8469D': ('Cisco', 'ap'), 'A848FA': ('Espressif', 'iot'),
    'A8494D': ('Huawei', 'router'), 'A84A28': ('Apple', 'phone'), 'A84B4D': ('Samsung', 'phone'), 'A84FB1': ('Cisco', 'ap'), 'A85081': ('Huawei', 'router'), 'A8515B': ('Samsung', 'phone'),
    'A851AB': ('Apple', 'phone'), 'A852D4': ('HP', 'pc'), 'A8574E': ('TP-Link', 'router'), 'A8595F': ('Intel', 'pc'), 'A85AE0': ('Huawei', 'router'), 'A85B78': ('Apple', 'phone'),
    'A85BB7': ('Apple', 'phone'), 'A85BF7': ('HP', 'pc'), 'A85C2C': ('Apple', 'phone'), 'A85E45': ('ASUSTek', 'pc'), 'A85F61': ('Apple', 'phone'), 'A860B6': ('Apple', 'phone'),
    'A8637D': ('D-Link', 'router'), 'A864F1': ('Intel', 'pc'), 'A8667F': ('Apple', 'phone'), 'A86A86': ('Xiaomi', 'phone'), 'A86DAA': ('Intel', 'pc'), 'A86E4E': ('Huawei', 'router'),
    'A86E84': ('TP-Link', 'router'), 'A8724D': ('Intel', 'pc'), 'A87484': ('ZTE', 'router'), 'A87650': ('Samsung', 'phone'), 'A87971': ('Huawei', 'router'), 'A8798D': ('Samsung', 'phone'),
    'A87C01': ('Samsung', 'phone'), 'A87C45': ('Huawei', 'router'), 'A87CF8': ('Apple', 'phone'), 'A87D12': ('Huawei', 'router'), 'A87EEA': ('Intel', 'pc'), 'A88055': ('Tuya', 'iot'),
    'A8817E': ('Apple', 'phone'), 'A88195': ('Samsung', 'phone'), 'A886DD': ('Apple', 'phone'), 'A887B3': ('Samsung', 'phone'), 'A88808': ('Apple', 'phone'), 'A888CE': ('Oppo', 'phone'),
    'A88940': ('Huawei', 'router'), 'A88C3E': ('Microsoft', 'pc'), 'A88E24': ('Apple', 'phone'), 'A88FD9': ('Apple', 'phone'), 'A8913D': ('Apple', 'phone'), 'A8922C': ('LG', 'tv'),
    'A89675': ('Motorola', 'phone'), 'A8968A': ('Apple', 'phone'), 'A89892': ('Oppo', 'phone'), 'A89969': ('Dell', 'pc'), 'A89A8C': ('ZTE', 'router'), 'A89C6C': ('Ubiquiti', 'ap'),
    'A89C78': ('Apple', 'phone'), 'A89CED': ('Xiaomi', 'phone'), 'A89D21': ('Cisco', 'ap'), 'A89FBA': ('Samsung', 'phone'), 'A8A159': ('ASRock', 'pc'), 'A8A668': ('ZTE', 'router'),
    'A8AA7C': ('Huawei', 'router'), 'A8AB18': ('Tuya', 'iot'), 'A8ABB5': ('Apple', 'phone'), 'A8B1D4': ('Cisco', 'ap'), 'A8B271': ('Huawei', 'router'), 'A8B456': ('Cisco', 'ap'),
    'A8B57C': ('Roku', 'tv'), 'A8B86E': ('LG', 'tv'), 'A8BA25': ('HP', 'pc'), 'A8BA69': ('Samsung', 'phone'), 'A8BB56': ('Apple', 'phone'), 'A8BBCF': ('Apple', 'phone'),
    'A8BD27': ('HP', 'pc'), 'A8BE27': ('Apple', 'phone'), 'A8C092': ('Huawei', 'router'), 'A8C252': ('Huawei', 'router'), 'A8C407': ('Huawei', 'router'), 'A8C56F': ('Oppo', 'phone'),
    'A8C83A': ('Huawei', 'router'), 'A8CA77': ('Amazon', 'tv'), 'A8CA7B': ('Huawei', 'router'), 'A8CA87': ('Dahua', 'camera'), 'A8CAB9': ('Samsung', 'phone'), 'A8D081': ('Huawei', 'router'),
    'A8D162': ('Samsung', 'phone'), 'A8D4E0': ('Huawei', 'router'), 'A8D601': ('Huawei', 'router'), 'A8D88D': ('Motorola', 'phone'), 'A8DB03': ('Samsung', 'phone'), 'A8DDBC': ('Tuya', 'iot'),
    'A8E3EE': ('Sony', 'tv'), 'A8E544': ('Huawei', 'router'), 'A8E621': ('Amazon', 'tv'), 'A8E978': ('Huawei', 'router'), 'A8EE67': ('Samsung', 'phone'), 'A8EF5F': ('Realme', 'phone'),
    'A8F059': ('Huawei', 'router'), 'A8F07C': ('Huawei', 'router'), 'A8F266': ('Huawei', 'router'), 'A8F274': ('Samsung', 'phone'), 'A8F5AC': ('Huawei', 'router'), 'A8FAD8': ('Apple', 'phone'),
    'A8FB45': ('Google', 'phone'), 'A8FD07': ('Espressif', 'iot'), 'A8FE9D': ('Apple', 'phone'), 'A8FFBA': ('Huawei', 'router'), 'AC007A': ('Apple', 'phone'), 'AC00D0': ('ZTE', 'router'),
    'AC0416': ('ZTE', 'router'), 'AC05C7': ('Intel', 'pc'), 'AC075F': ('Huawei', 'router'), 'AC0775': ('Apple', 'phone'), 'AC0BFB': ('Espressif', 'iot'), 'AC0D1B': ('LG', 'tv'),
    'AC0EAB': ('Espressif', 'iot'), 'AC1203': ('Intel', 'pc'), 'AC1518': ('Espressif', 'iot'), 'AC15A2': ('TP-Link', 'router'), 'AC15F4': ('Apple', 'phone'), 'AC1615': ('Apple', 'phone'),
    'AC162D': ('HP', 'pc'), 'AC16DE': ('Intel', 'pc'), 'AC17C8': ('Cisco', 'ap'), 'AC1826': ('Epson', 'printer'), 'AC198E': ('Intel', 'pc'), 'AC1A3D': ('Dell', 'pc'),
    'AC1C26': ('Ezviz', 'camera'), 'AC1D06': ('Apple', 'phone'), 'AC1E92': ('Samsung', 'phone'), 'AC1E9E': ('Xiaomi', 'phone'), 'AC1EA9': ('Intelbras', 'router'), 'AC1F74': ('Apple', 'phone'),
    'AC220B': ('ASUSTek', 'pc'), 'AC2241': ('Huawei', 'router'), 'AC276E': ('Espressif', 'iot'), 'AC293A': ('Apple', 'phone'), 'AC2AA1': ('Cisco', 'ap'), 'AC2B6E': ('Intel', 'pc'),
    'AC2FE5': ('Canon', 'printer'), 'AC3184': ('Huawei', 'router'), 'AC3328': ('Huawei', 'router'), 'AC3613': ('Samsung', 'phone'), 'AC3870': ('Lenovo', 'pc'), 'AC3971': ('Realme', 'phone'),
    'AC3A67': ('Cisco', 'ap'), 'AC3A7A': ('Roku', 'tv'), 'AC3C0B': ('Apple', 'phone'), 'AC3DCB': ('Intel', 'pc'), 'AC3EB1': ('Google', 'phone'), 'AC416A': ('Amazon', 'tv'),
    'AC4500': ('Apple', 'phone'), 'AC45CA': ('Oppo', 'phone'), 'AC45EF': ('Intel', 'pc'), 'AC471B': ('Huawei', 'router'), 'AC49DB': ('Apple', 'phone'), 'AC4A56': ('Cisco', 'ap'),
    'AC4A67': ('Cisco', 'ap'), 'AC4E74': ('Tenda', 'router'), 'AC4E91': ('Huawei', 'router'), 'AC51AB': ('Huawei', 'router'), 'AC5322': ('Samsung', 'phone'), 'AC5A14': ('Samsung', 'phone'),
    'AC5AF0': ('LG', 'tv'), 'AC5AFC': ('Intel', 'pc'), 'AC5C2C': ('Apple', 'phone'), 'AC5E14': ('Huawei', 'router'), 'AC5F3E': ('Samsung', 'phone'), 'AC5FEA': ('OnePlus', 'phone'),
    'AC6089': ('Huawei', 'router'), 'AC6175': ('Huawei', 'router'), 'AC61EA': ('Apple', 'phone'), 'AC63BE': ('Amazon', 'tv'), 'AC6462': ('ZTE', 'router'), 'AC6490': ('Huawei', 'router'),
    'AC675D': ('Intel', 'pc'), 'AC6784': ('Google', 'phone'), 'AC67B2': ('Espressif', 'iot'), 'AC69CF': ('Cisco', 'ap'), 'AC6C90': ('Samsung', 'phone'), 'AC6F73': ('Xiaomi', 'phone'),
    'AC7289': ('Intel', 'pc'), 'AC7352': ('Oppo', 'phone'), 'AC74B1': ('Intel', 'pc'), 'AC751D': ('Huawei', 'router'), 'AC764C': ('Oppo', 'phone'), 'AC7A56': ('Cisco', 'ap'),
    'AC7A94': ('Oppo', 'phone'), 'AC7BA1': ('Intel', 'pc'), 'AC7E01': ('Huawei', 'router'), 'AC7E8A': ('Cisco', 'ap'), 'AC7F3E': ('Apple', 'phone'), 'AC800A': ('Sony', 'tv'),
    'AC80FB': ('Samsung', 'phone'), 'AC8247': ('Intel', 'pc'), 'AC82F0': ('Apple', 'phone'), 'AC84C6': ('TP-Link', 'router'), 'AC853D': ('Huawei', 'router'), 'AC86A3': ('Apple', 'phone'),
    'AC87A3': ('Apple', 'phone'), 'AC88FD': ('Apple', 'phone'), 'AC8AC7': ('Huawei', 'router'), 'AC8B32': ('Huawei', 'router'), 'AC8BA9': ('Ubiquiti', 'ap'), 'AC8C46': ('Xiaomi', 'phone'),
    'AC8D34': ('Huawei', 'router'), 'AC8EBD': ('Microsoft', 'pc'), 'AC9073': ('Huawei', 'router'), 'AC9085': ('Apple', 'phone'), 'AC91A1': ('Dell', 'pc'), 'AC9232': ('Huawei', 'router'),
    'AC936A': ('Huawei', 'router'), 'AC9738': ('Apple', 'phone'), 'AC9929': ('Huawei', 'router'), 'AC9B0A': ('Sony', 'tv'), 'AC9E17': ('ASUSTek', 'pc'), 'ACA016': ('Cisco', 'ap'),
    'ACA26A': ('Espressif', 'iot'), 'ACA31E': ('HP', 'pc'), 'ACA704': ('Espressif', 'iot'), 'ACA7F1': ('TP-Link', 'router'), 'ACAD4B': ('ZTE', 'router'), 'ACAE19': ('Roku', 'tv'),
    'ACAFB9': ('Samsung', 'phone'), 'ACB3B5': ('Huawei', 'router'), 'ACB480': ('Dell', 'pc'), 'ACB92F': ('Hikvision', 'camera'), 'ACBC32': ('Apple', 'phone'), 'ACBCB5': ('Apple', 'phone'),
    'ACBCD9': ('Cisco', 'ap'), 'ACBD70': ('Huawei', 'router'), 'ACBDF7': ('Cisco', 'ap'), 'ACC048': ('OnePlus', 'phone'), 'ACC1EE': ('Xiaomi', 'phone'), 'ACC33A': ('Samsung', 'phone'),
    'ACC3E5': ('Cisco', 'ap'), 'ACC4BD': ('Oppo', 'phone'), 'ACC5B4': ('Huawei', 'router'), 'ACC906': ('Apple', 'phone'), 'ACC9FF': ('Realme', 'phone'), 'ACCB51': ('Hikvision', 'camera'),
    'ACCCFC': ('Amazon', 'tv'), 'ACCF5C': ('Apple', 'phone'), 'ACCF85': ('Huawei', 'router'), 'ACD074': ('Espressif', 'iot'), 'ACD31D': ('Cisco', 'ap'), 'ACD400': ('Cisco', 'ap'),
    'ACD618': ('OnePlus', 'phone'), 'ACDCCA': ('Huawei', 'router'), 'ACDFA1': ('Apple', 'phone'), 'ACE011': ('Huawei', 'router'), 'ACE215': ('Huawei', 'router'), 'ACE2D3': ('HP', 'pc'),
    'ACE342': ('Huawei', 'router'), 'ACE4B5': ('Apple', 'phone'), 'ACE4D8': ('Xiaomi', 'phone'), 'ACE6BB': ('Google', 'phone'), 'ACE6FB': ('Apple', 'phone'), 'ACE87B': ('Huawei', 'router'),
    'ACEAEA': ('Huawei', 'router'), 'ACEBE6': ('Espressif', 'iot'), 'ACED5C': ('Intel', 'pc'), 'ACEE9E': ('Samsung', 'phone'), 'ACF1DF': ('D-Link', 'router'), 'ACF2C5': ('Cisco', 'ap'),
    'ACF5E6': ('Cisco', 'ap'), 'ACF6F7': ('LG', 'tv'), 'ACF7F3': ('Xiaomi', 'phone'), 'ACF878': ('Tuya', 'iot'), 'ACF970': ('Huawei', 'router'), 'ACFAE4': ('Nintendo', 'console'),
    'ACFDCE': ('Intel', 'pc'), 'ACFDEC': ('Apple', 'phone'), 'ACFF6B': ('Huawei', 'router'), 'B000B4': ('Cisco', 'ap'), 'B00875': ('Huawei', 'router'), 'B00AD5': ('ZTE', 'router'),
    'B00B22': ('Huawei', 'router'), 'B00BE2': ('Xiaomi', 'phone'), 'B00CD1': ('HP', 'pc'), 'B01656': ('Huawei', 'router'), 'B01831': ('Apple', 'phone'), 'B01921': ('TP-Link', 'router'),
    'B019C6': ('Apple', 'phone'), 'B01BFC': ('Cisco', 'ap'), 'B01F8C': ('HP', 'pc'), 'B0216F': ('Huawei', 'router'), 'B02491': ('Huawei', 'router'), 'B02680': ('Cisco', 'ap'),
    'B02A43': ('Google', 'phone'), 'B02B64': ('Cisco', 'ap'), 'B02EE0': ('Huawei', 'router'), 'B03495': ('Apple', 'phone'), 'B0359F': ('Intel', 'pc'), 'B035B5': ('Apple', 'phone'),
    'B03795': ('LG', 'tv'), 'B03956': ('Netgear', 'router'), 'B03ACE': ('Huawei', 'router'), 'B03CDC': ('Intel', 'pc'), 'B03F64': ('Apple', 'phone'), 'B03FD3': ('Espressif', 'iot'),
    'B042B7': ('Huawei', 'router'), 'B04502': ('Huawei', 'router'), 'B04692': ('Oppo', 'phone'), 'B047BF': ('Samsung', 'phone'), 'B047E9': ('Intel', 'pc'), 'B0481A': ('Apple', 'phone'),
    'B0487A': ('TP-Link', 'router'), 'B04A6A': ('Samsung', 'phone'), 'B04AB4': ('Motorola', 'phone'), 'B04E26': ('TP-Link', 'router'), 'B04F13': ('Dell', 'pc'), 'B05476': ('Samsung', 'phone'),
    'B05508': ('Huawei', 'router'), 'B05A7B': ('Huawei', 'router'), 'B05ADA': ('HP', 'pc'), 'B05B67': ('Huawei', 'router'), 'B06088': ('Intel', 'pc'), 'B064E0': ('Samsung', 'phone'),
    'B065BD': ('Apple', 'phone'), 'B067B5': ('Apple', 'phone'), 'B06A41': ('Google', 'phone'), 'B06E72': ('Realme', 'phone'), 'B06EBF': ('ASUSTek', 'pc'), 'B06FE0': ('Samsung', 'phone'),
    'B0702D': ('Apple', 'phone'), 'B07219': ('Apple', 'phone'), 'B0735D': ('Huawei', 'router'), 'B0739C': ('Amazon', 'tv'), 'B075D5': ('ZTE', 'router'), 'B0761B': ('Huawei', 'router'),
    'B07994': ('Motorola', 'phone'), 'B07ADF': ('Huawei', 'router'), 'B07B25': ('Dell', 'pc'), 'B07C8E': ('Brother', 'printer'), 'B07D47': ('Cisco', 'ap'), 'B07D64': ('Intel', 'pc'),
    'B07FB9': ('Netgear', 'router'), 'B08184': ('Espressif', 'iot'), 'B082E2': ('ASUSTek', 'pc'), 'B083FE': ('Dell', 'pc'), 'B08900': ('Huawei', 'router'), 'B08B92': ('ZTE', 'router'),
    'B08BA8': ('Amazon', 'tv'), 'B08BCF': ('Cisco', 'ap'), 'B08BD0': ('Cisco', 'ap'), 'B08C75': ('Apple', 'phone'), 'B08D57': ('Cisco', 'ap'), 'B0907E': ('Cisco', 'ap'),
    'B09200': ('Apple', 'phone'), 'B09575': ('TP-Link', 'router'), 'B0958E': ('TP-Link', 'router'), 'B098BC': ('Huawei', 'router'), 'B0995A': ('Huawei', 'router'), 'B099D7': ('Samsung', 'phone'),
    'B09C63': ('Xiaomi', 'phone'), 'B09CB2': ('Google', 'phone'), 'B09FBA': ('Apple', 'phone'), 'B0A187': ('Realme', 'phone'), 'B0A460': ('Intel', 'pc'), 'B0A4F0': ('Huawei', 'router'),
    'B0A5B3': ('HP', 'pc'), 'B0A604': ('Espressif', 'iot'), 'B0A651': ('Cisco', 'ap'), 'B0A732': ('Espressif', 'iot'), 'B0A737': ('Roku', 'tv'), 'B0A7B9': ('TP-Link', 'router'),
    'B0AA36': ('Oppo', 'phone'), 'B0AA77': ('Cisco', 'ap'), 'B0ACD2': ('ZTE', 'router'), 'B0B194': ('ZTE', 'router'), 'B0B21C': ('Espressif', 'iot'), 'B0B5C3': ('Oppo', 'phone'),
    'B0B867': ('HP', 'pc'), 'B0B98A': ('Netgear', 'router'), 'B0BBA9': ('Apple', 'phone'), 'B0BE76': ('TP-Link', 'router'), 'B0BE83': ('Apple', 'phone'), 'B0C19E': ('ZTE', 'router'),
    'B0C2C7': ('Motorola', 'phone'), 'B0C38E': ('Huawei', 'router'), 'B0C4E7': ('Samsung', 'phone'), 'B0C53C': ('Cisco', 'ap'), 'B0C554': ('D-Link', 'router'), 'B0C559': ('Samsung', 'phone'),
    'B0C61C': ('Huawei', 'router'), 'B0C787': ('Huawei', 'router'), 'B0C952': ('Oppo', 'phone'), 'B0CA68': ('Apple', 'phone'), 'B0CAE7': ('Huawei', 'router'), 'B0CBD8': ('Espressif', 'iot'),
    'B0CCFE': ('Huawei', 'router'), 'B0CFCB': ('Amazon', 'tv'), 'B0D09C': ('Samsung', 'phone'), 'B0D4E6': ('TP-Link', 'router'), 'B0D576': ('Apple', 'phone'), 'B0D5FB': ('Google', 'phone'),
    'B0D77E': ('Huawei', 'router'), 'B0DCEF': ('Intel', 'pc'), 'B0DE28': ('Apple', 'phone'), 'B0DE31': ('Samsung', 'phone'), 'B0DF3A': ('Samsung', 'phone'), 'B0DFC1': ('Tenda', 'router'),
    'B0E17E': ('Huawei', 'router'), 'B0E235': ('Xiaomi', 'phone'), 'B0E45C': ('Samsung', 'phone'), 'B0E4D5': ('Google', 'phone'), 'B0E5ED': ('Huawei', 'router'), 'B0E5EF': ('Apple', 'phone'),
    'B0E5F9': ('Apple', 'phone'), 'B0E892': ('Epson', 'printer'), 'B0EB57': ('Huawei', 'router'), 'B0EC69': ('Apple', 'phone'), 'B0EC71': ('Samsung', 'phone'), 'B0ECDD': ('Huawei', 'router'),
    'B0EE7B': ('Roku', 'tv'), 'B0F079': ('Oppo', 'phone'), 'B0F1D8': ('Apple', 'phone'), 'B0F2F6': ('Samsung', 'phone'), 'B0F7C4': ('Amazon', 'tv'), 'B0FA8B': ('Huawei', 'router'),
    'B0FAEB': ('Cisco', 'ap'), 'B0FC0D': ('Amazon', 'tv'), 'B0FEE5': ('Huawei', 'router'), 'B0FF0D': ('Hikvision', 'camera'), 'B40216': ('Cisco', 'ap'), 'B40421': ('ZTE', 'router'),
    'B405A1': ('Xiaomi', 'phone'), 'B407F9': ('Samsung', 'phone'), 'B40931': ('Huawei', 'router'), 'B40AD8': ('Sony', 'tv'), 'B40B1D': ('Samsung', 'phone'), 'B40EDE': ('Intel', 'pc'),
    'B40F3B': ('Tenda', 'router'), 'B4107A': ('Amazon', 'tv'), 'B41324': ('Google', 'phone'), 'B41489': ('Cisco', 'ap'), 'B414E6': ('Huawei', 'router'), 'B41513': ('Huawei', 'router'),
    'B41584': ('Samsung', 'phone'), 'B418D1': ('Apple', 'phone'), 'B41974': ('Apple', 'phone'), 'B41A1D': ('Samsung', 'phone'), 'B41BB0': ('Apple', 'phone'), 'B41C30': ('ZTE', 'router'),
    'B41DC4': ('Huawei', 'router'), 'B41F4D': ('Sony', 'tv'), 'B4205B': ('Oppo', 'phone'), 'B42200': ('Brother', 'printer'), 'B423A2': ('Google', 'phone'), 'B42802': ('Intel', 'pc'),
    'B42BB9': ('Huawei', 'router'), 'B43052': ('Huawei', 'router'), 'B43161': ('Realme', 'phone'), 'B437D8': ('D-Link', 'router'), 'B43836': ('Huawei', 'router'), 'B4394C': ('Huawei', 'router'),
    'B43A28': ('Samsung', 'phone'), 'B43A45': ('Espressif', 'iot'), 'B43AE2': ('Huawei', 'router'), 'B440A4': ('Apple', 'phone'), 'B440DC': ('Samsung', 'phone'), 'B44116': ('Espressif', 'iot'),
    'B44326': ('Huawei', 'router'), 'B44389': ('Huawei', 'router'), 'B44506': ('Dell', 'pc'), 'B44735': ('Espressif', 'iot'), 'B44BD2': ('Apple', 'phone'), 'B44C3B': ('Dahua', 'camera'),
    'B44C90': ('Cisco', 'ap'), 'B4527D': ('Sony', 'tv'), 'B4527E': ('Sony', 'tv'), 'B454F2': ('Huawei', 'router'), 'B45575': ('Apple', 'phone'), 'B456E3': ('Apple', 'phone'),
    'B457E6': ('Oppo', 'phone'), 'B45976': ('Apple', 'phone'), 'B45BD1': ('TP-Link', 'router'), 'B45D50': ('HP', 'pc'), 'B45F84': ('ZTE', 'router'), 'B460ED': ('Xiaomi', 'phone'),
    'B46142': ('Huawei', 'router'), 'B46293': ('Samsung', 'phone'), 'B46921': ('Intel', 'pc'), 'B46BFC': ('Intel', 'pc'), 'B46D83': ('Intel', 'pc'), 'B46E08': ('Huawei', 'router'),
    'B47064': ('Samsung', 'phone'), 'B472D4': ('ZTE', 'router'), 'B47443': ('Samsung', 'phone'), 'B476A4': ('Huawei', 'router'), 'B479A7': ('Samsung', 'phone'), 'B47AF1': ('HP', 'pc'),
    'B47B1A': ('Huawei', 'router'), 'B47C9C': ('Amazon', 'tv'), 'B47CA6': ('ZTE', 'router'), 'B47E9F': ('Xiaomi', 'phone'), 'B48351': ('Intel', 'pc'), 'B485E1': ('Apple', 'phone'),
    'B48655': ('Huawei', 'router'), 'B48901': ('Huawei', 'router'), 'B48A0A': ('Espressif', 'iot'), 'B48B19': ('Apple', 'phone'), 'B49107': ('Huawei', 'router'), 'B49691': ('Intel', 'pc'),
    'B496A5': ('Apple', 'phone'), 'B49842': ('ZTE', 'router'), 'B499BA': ('HP', 'pc'), 'B49A7D': ('Oppo', 'phone'), 'B49CDF': ('Apple', 'phone'), 'B49D02': ('Samsung', 'phone'),
    'B4A10A': ('Huawei', 'router'), 'B4A382': ('Hikvision', 'camera'), 'B4A4E3': ('Cisco', 'ap'), 'B4A5AC': ('Oppo', 'phone'), 'B4A64A': ('Espressif', 'iot'), 'B4A898': ('Huawei', 'router'),
    'B4A8B9': ('Cisco', 'ap'), 'B4AE2B': ('Microsoft', 'pc'), 'B4AEC1': ('Apple', 'phone'), 'B4B024': ('TP-Link', 'router'), 'B4B055': ('Huawei', 'router'), 'B4B291': ('LG', 'tv'),
    'B4B362': ('ZTE', 'router'), 'B4B52F': ('HP', 'pc'), 'B4B650': ('Realme', 'phone'), 'B4B676': ('Intel', 'pc'), 'B4B686': ('HP', 'pc'), 'B4B742': ('Amazon', 'tv'),
    'B4BFE9': ('Espressif', 'iot'), 'B4BFF6': ('Samsung', 'phone'), 'B4C0C3': ('TP-Link', 'router'), 'B4C2F7': ('Huawei', 'router'), 'B4C3D9': ('Huawei', 'router'), 'B4C4FC': ('Xiaomi', 'phone'),
    'B4CADD': ('Cisco', 'ap'), 'B4CB57': ('Oppo', 'phone'), 'B4CD27': ('Huawei', 'router'), 'B4CE40': ('Samsung', 'phone'), 'B4D1F6': ('Huawei', 'router'), 'B4D5BD': ('Intel', 'pc'),
    'B4D5E5': ('Samsung', 'phone'), 'B4DE31': ('Cisco', 'ap'), 'B4DEDF': ('ZTE', 'router'), 'B4DF91': ('Cisco', 'ap'), 'B4E10F': ('Dell', 'pc'), 'B4E1C4': ('Microsoft', 'pc'),
    'B4E3D0': ('LG', 'tv'), 'B4E454': ('Amazon', 'tv'), 'B4E5C5': ('Huawei', 'router'), 'B4E62D': ('Espressif', 'iot'), 'B4E9B0': ('Cisco', 'ap'), 'B4E9B8': ('Dell', 'pc'),
    'B4EF39': ('Samsung', 'phone'), 'B4F0AB': ('Apple', 'phone'), 'B4F18C': ('Huawei', 'router'), 'B4F1DA': ('LG', 'tv'), 'B4F49B': ('Huawei', 'router'), 'B4F58E': ('Huawei', 'router'),
    'B4F61C': ('Apple', 'phone'), 'B4F7A1': ('LG', 'tv'), 'B4FA48': ('Apple', 'phone'), 'B4FBE4': ('Ubiquiti', 'ap'), 'B4FBF9': ('Huawei', 'router'), 'B4FEB5': ('Espressif', 'iot'),
    'B4FF98': ('Huawei', 'router'), 'B8005B': ('Huawei', 'router'), 'B8011F': ('Apple', 'phone'), 'B80305': ('Intel', 'pc'), 'B80533': ('Apple', 'phone'), 'B805AB': ('ZTE', 'router'),
    'B8060D': ('Tuya', 'iot'), 'B80756': ('Cisco', 'ap'), 'B808CF': ('Intel', 'pc'), 'B808D7': ('Huawei', 'router'), 'B8098A': ('Apple', 'phone'), 'B80B9A': ('Huawei', 'router'),
    'B8114B': ('Cisco', 'ap'), 'B8144D': ('Apple', 'phone'), 'B8145C': ('Huawei', 'router'), 'B817C2': ('Apple', 'phone'), 'B81D1F': ('Huawei', 'router'), 'B81DAA': ('LG', 'tv'),
    'B81E9E': ('Huawei', 'router'), 'B81F3F': ('Espressif', 'iot'), 'B8211C': ('Apple', 'phone'), 'B8220C': ('Apple', 'phone'), 'B827C5': ('Huawei', 'router'), 'B827EB': ('Raspberry Pi', 'iot'),
    'B82A72': ('Dell', 'pc'), 'B82AA9': ('Apple', 'phone'), 'B82B68': ('Huawei', 'router'), 'B83184': ('HP', 'pc'), 'B831B5': ('Microsoft', 'pc'), 'B83446': ('Motorola', 'phone'),
    'B8374A': ('Apple', 'phone'), 'B8374B': ('HP', 'pc'), 'B83765': ('Oppo', 'phone'), 'B837B2': ('HP', 'pc'), 'B83861': ('Cisco', 'ap'), 'B83865': ('HP', 'pc'),
    'B83A08': ('Tenda', 'router'), 'B83A5A': ('HP', 'pc'), 'B83BCC': ('Xiaomi', 'phone'), 'B83C20': ('Huawei', 'router'), 'B83C28': ('Apple', 'phone'), 'B83E59': ('Roku', 'tv'),
    'B841A4': ('Apple', 'phone'), 'B844D9': ('Apple', 'phone'), 'B845EB': ('Apple', 'phone'), 'B8496D': ('Apple', 'phone'), 'B84FA7': ('Apple', 'phone'), 'B84FD5': ('Microsoft', 'pc'),
    'B850D8': ('Xiaomi', 'phone'), 'B85213': ('ZTE', 'router'), 'B852E0': ('Xiaomi', 'phone'), 'B85384': ('Xiaomi', 'phone'), 'B853AC': ('Apple', 'phone'), 'B85600': ('Huawei', 'router'),
    'B857D6': ('Cisco', 'ap'), 'B857D8': ('Samsung', 'phone'), 'B85A73': ('Samsung', 'phone'), 'B85C5C': ('Microsoft', 'pc'), 'B85D0A': ('Apple', 'phone'), 'B85DC3': ('Huawei', 'router'),
    'B85E7B': ('Samsung', 'phone'), 'B85F98': ('Amazon', 'tv'), 'B85FB0': ('Huawei', 'router'), 'B8621F': ('Cisco', 'ap'), 'B8634D': ('Apple', 'phone'), 'B86870': ('Nintendo', 'console'),
    'B86CE0': ('HP', 'pc'), 'B86CE8': ('Samsung', 'phone'), 'B8752E': ('Huawei', 'router'), 'B87826': ('Nintendo', 'console'), 'B8782E': ('Apple', 'phone'), 'B87B4D': ('Espressif', 'iot'),
    'B87BC5': ('Apple', 'phone'), 'B87BD4': ('Google', 'phone'), 'B87CD0': ('Huawei', 'router'), 'B87E39': ('Motorola', 'phone'), 'B87E40': ('Huawei', 'router'), 'B87EE5': ('Intelbras', 'router'),
    'B88198': ('Intel', 'pc'), 'B881FA': ('Apple', 'phone'), 'B88303': ('HP', 'pc'), 'B8857B': ('Huawei', 'router'), 'B88584': ('Dell', 'pc'), 'B88A60': ('Intel', 'pc'),
    'B88AEC': ('Nintendo', 'console'), 'B88D12': ('Apple', 'phone'), 'B88E82': ('Huawei', 'router'), 'B88F27': ('Realme', 'phone'), 'B89047': ('Apple', 'phone'), 'B89436': ('Huawei', 'router'),
    'B894E7': ('Xiaomi', 'phone'), 'B898AD': ('Motorola', 'phone'), 'B89A2A': ('Intel', 'pc'), 'B89FCC': ('Huawei', 'router'), 'B8A0B8': ('Samsung', 'phone'), 'B8A175': ('Roku', 'tv'),
    'B8A25D': ('Motorola', 'phone'), 'B8A377': ('Cisco', 'ap'), 'B8A386': ('D-Link', 'router'), 'B8A825': ('Samsung', 'phone'), 'B8AB61': ('Cisco', 'ap'), 'B8AC6F': ('Dell', 'pc'),
    'B8AE6E': ('Nintendo', 'console'), 'B8AF67': ('HP', 'pc'), 'B8B2F8': ('Apple', 'phone'), 'B8B409': ('Samsung', 'phone'), 'B8B4C9': ('Cisco', 'ap'), 'B8B81E': ('Intel', 'pc'),
    'B8BA66': ('Microsoft', 'pc'), 'B8BB11': ('Espressif', 'iot'), 'B8BBAF': ('Samsung', 'phone'), 'B8BC1B': ('Huawei', 'router'), 'B8BC5B': ('Samsung', 'phone'), 'B8BEBF': ('Cisco', 'ap'),
    'B8BF83': ('Intel', 'pc'), 'B8C111': ('Apple', 'phone'), 'B8C385': ('Huawei', 'router'), 'B8C68E': ('Samsung', 'phone'), 'B8C74A': ('Oppo', 'phone'), 'B8C75D': ('Apple', 'phone'),
    'B8C924': ('Cisco', 'ap'), 'B8C9B5': ('Oppo', 'phone'), 'B8CA3A': ('Dell', 'pc'), 'B8CB29': ('Dell', 'pc'), 'B8D4BC': ('ZTE', 'router'), 'B8D4C3': ('Huawei', 'router'),
    'B8D4E7': ('HP', 'pc'), 'B8D61A': ('Espressif', 'iot'), 'B8D6F6': ('Huawei', 'router'), 'B8D9CE': ('Samsung', 'phone'), 'B8DAE8': ('Huawei', 'router'), 'B8DB38': ('Google', 'phone'),
    'B8DD71': ('ZTE', 'router'), 'B8E28C': ('Motorola', 'phone'), 'B8E3B1': ('Huawei', 'router'), 'B8E3BF': ('ZTE', 'router'), 'B8E60C': ('Apple', 'phone'), 'B8E856': ('Apple', 'phone'),
    'B8EA98': ('Xiaomi', 'phone'), 'B8F009': ('Espressif', 'iot'), 'B8F0B9': ('ZTE', 'router'), 'B8F12A': ('Apple', 'phone'), 'B8F4A4': ('Google', 'phone'), 'B8F6B1': ('Apple', 'phone'),
    'B8F775': ('Intel', 'pc'), 'B8F862': ('Espressif', 'iot'), 'B8F883': ('TP-Link', 'router'), 'B8F934': ('Sony', 'tv'), 'B8FBB3': ('TP-Link', 'router'), 'B8FE90': ('Cisco', 'ap'),
    'B8FE96': ('Amazon', 'tv'), 'B8FF61': ('Apple', 'phone'), 'BC0358': ('Intel', 'pc'), 'BC071D': ('TP-Link', 'router'), 'BC091B': ('Intel', 'pc'), 'BC0963': ('Apple', 'phone'),
    'BC0EAB': ('Samsung', 'phone'), 'BC0F64': ('Intel', 'pc'), 'BC0F9A': ('D-Link', 'router'), 'BC107B': ('Samsung', 'phone'), 'BC1485': ('Samsung', 'phone'), 'BC1665': ('Cisco', 'ap'),
    'BC1695': ('ZTE', 'router'), 'BC16F5': ('Cisco', 'ap'), 'BC17B8': ('Intel', 'pc'), 'BC1827': ('Apple', 'phone'), 'BC1896': ('Huawei', 'router'), 'BC1926': ('Espressif', 'iot'),
    'BC1AE4': ('Huawei', 'router'), 'BC1D89': ('Motorola', 'phone'), 'BC1E85': ('Huawei', 'router'), 'BC20A4': ('Samsung', 'phone'), 'BC2228': ('D-Link', 'router'), 'BC25E0': ('Huawei', 'router'),
    'BC26C7': ('Cisco', 'ap'), 'BC277A': ('Samsung', 'phone'), 'BC2978': ('Hikvision', 'camera'), 'BC2A51': ('Apple', 'phone'), 'BC2CE6': ('Cisco', 'ap'), 'BC2DEF': ('Realme', 'phone'),
    'BC2EF6': ('Huawei', 'router'), 'BC305B': ('Dell', 'pc'), 'BC325F': ('Dahua', 'camera'), 'BC32B2': ('Samsung', 'phone'), 'BC3329': ('Sony', 'tv'), 'BC3340': ('Cisco', 'ap'),
    'BC351E': ('Tuya', 'iot'), 'BC36F7': ('Huawei', 'router'), 'BC37D3': ('Apple', 'phone'), 'BC3898': ('Intel', 'pc'), 'BC3AEA': ('Oppo', 'phone'), 'BC3BAF': ('Apple', 'phone'),
    'BC3D85': ('Huawei', 'router'), 'BC3F8F': ('Huawei', 'router'), 'BC41A0': ('ZTE', 'router'), 'BC4486': ('Samsung', 'phone'), 'BC4529': ('ZTE', 'router'), 'BC455B': ('Samsung', 'phone'),
    'BC4699': ('TP-Link', 'router'), 'BC4760': ('Samsung', 'phone'), 'BC4A56': ('Cisco', 'ap'), 'BC4C78': ('Huawei', 'router'), 'BC4CA0': ('Huawei', 'router'), 'BC4CC4': ('Apple', 'phone'),
    'BC4F2D': ('Apple', 'phone'), 'BC5274': ('Samsung', 'phone'), 'BC52B7': ('Apple', 'phone'), 'BC542F': ('Intel', 'pc'), 'BC5436': ('Apple', 'phone'), 'BC5451': ('Samsung', 'phone'),
    'BC5A56': ('Cisco', 'ap'), 'BC5E33': ('Hikvision', 'camera'), 'BC5FF4': ('ASRock', 'pc'), 'BC60A7': ('Sony', 'tv'), 'BC6193': ('Xiaomi', 'phone'), 'BC620E': ('Huawei', 'router'),
    'BC629C': ('ZTE', 'router'), 'BC64D9': ('Oppo', 'phone'), 'BC671C': ('Cisco', 'ap'), 'BC6778': ('Apple', 'phone'), 'BC68C3': ('Huawei', 'router'), 'BC6AD1': ('Xiaomi', 'phone'),
    'BC6C21': ('Apple', 'phone'), 'BC6C96': ('Tenda', 'router'), 'BC6E64': ('Sony', 'tv'), 'BC6EE2': ('Intel', 'pc'), 'BC72B1': ('Samsung', 'phone'), 'BC744B': ('Nintendo', 'console'),
    'BC74EA': ('Apple', 'phone'), 'BC7574': ('Huawei', 'router'), 'BC765E': ('Samsung', 'phone'), 'BC7670': ('Huawei', 'router'), 'BC76C5': ('Huawei', 'router'), 'BC7737': ('Intel', 'pc'),
    'BC79AD': ('Samsung', 'phone'), 'BC7ABF': ('Samsung', 'phone'), 'BC7B72': ('Huawei', 'router'), 'BC7E8B': ('Samsung', 'phone'), 'BC7F7B': ('Huawei', 'router'), 'BC7FA4': ('Xiaomi', 'phone'),
    'BC804E': ('Apple', 'phone'), 'BC8385': ('Microsoft', 'pc'), 'BC851F': ('Samsung', 'phone'), 'BC89A6': ('Nintendo', 'console'), 'BC89A7': ('Apple', 'phone'), 'BC89C1': ('Apple', 'phone'),
    'BC8CCD': ('Samsung', 'phone'), 'BC8D1F': ('Cisco', 'ap'), 'BC901C': ('Huawei', 'router'), 'BC926B': ('Apple', 'phone'), 'BC9307': ('Samsung', 'phone'), 'BC9789': ('Huawei', 'router'),
    'BC98DF': ('Motorola', 'phone'), 'BC9930': ('Huawei', 'router'), 'BC9A53': ('Huawei', 'router'), 'BC9B5E': ('Hikvision', 'camera'), 'BC9C31': ('Huawei', 'router'), 'BC9EBB': ('Nintendo', 'console'),
    'BC9F58': ('Apple', 'phone'), 'BC9FE4': ('HP', 'pc'), 'BC9FEF': ('Apple', 'phone'), 'BCA080': ('Samsung', 'phone'), 'BCA0B9': ('Huawei', 'router'), 'BCA231': ('Huawei', 'router'),
    'BCA511': ('Netgear', 'router'), 'BCA58B': ('Samsung', 'phone'), 'BCA5A9': ('Apple', 'phone'), 'BCA8A6': ('Intel', 'pc'), 'BCA920': ('Apple', 'phone'), 'BCABF5': ('Cisco', 'ap'),
    'BCAD28': ('Hikvision', 'camera'), 'BCAEC5': ('ASUSTek', 'pc'), 'BCB0E7': ('Huawei', 'router'), 'BCB1D3': ('Cisco', 'ap'), 'BCB1F3': ('Samsung', 'phone'), 'BCB2CC': ('Samsung', 'phone'),
    'BCB30E': ('Cisco', 'ap'), 'BCB863': ('Apple', 'phone'), 'BCBAC2': ('Hikvision', 'camera'), 'BCBB58': ('Apple', 'phone'), 'BCBCCA': ('Huawei', 'router'), 'BCBD84': ('ZTE', 'router'),
    'BCBF2E': ('ASUSTek', 'pc'), 'BCC427': ('Huawei', 'router'), 'BCC493': ('Cisco', 'ap'), 'BCC810': ('Cisco', 'ap'), 'BCC8CC': ('Epson', 'printer'), 'BCCD7F': ('Huawei', 'router'),
    'BCCD99': ('Intel', 'pc'), 'BCCE25': ('Nintendo', 'console'), 'BCD074': ('Apple', 'phone'), 'BCD11F': ('Samsung', 'phone'), 'BCD165': ('Cisco', 'ap'), 'BCD177': ('TP-Link', 'router'),
    'BCD206': ('Huawei', 'router'), 'BCD22C': ('Intel', 'pc'), 'BCD295': ('Cisco', 'ap'), 'BCD7A5': ('HP', 'pc'), 'BCD7D4': ('Roku', 'tv'), 'BCD810': ('Amazon', 'tv'),
    'BCD849': ('TP-Link', 'router'), 'BCDB09': ('Cisco', 'ap'), 'BCDDC2': ('Espressif', 'iot'), 'BCDF58': ('Google', 'phone'), 'BCE143': ('Apple', 'phone'), 'BCE265': ('Huawei', 'router'),
    'BCE63F': ('Samsung', 'phone'), 'BCE712': ('Cisco', 'ap'), 'BCE8FA': ('Oppo', 'phone'), 'BCEAFA': ('HP', 'pc'), 'BCEBE8': ('Samsung', 'phone'), 'BCEC5D': ('Apple', 'phone'),
    'BCEE7B': ('ASUSTek', 'pc'), 'BCF105': ('Intel', 'pc'), 'BCF171': ('Intel', 'pc'), 'BCF1F2': ('Cisco', 'ap'), 'BCF45F': ('ZTE', 'router'), 'BCF5AC': ('LG', 'tv'),
    'BCF685': ('D-Link', 'router'), 'BCF730': ('Samsung', 'phone'), 'BCF88B': ('ZTE', 'router'), 'BCFAEB': ('Cisco', 'ap'), 'BCFCE7': ('ASUSTek', 'pc'), 'BCFED9': ('Apple', 'phone'),
    'BCFF4D': ('Espressif', 'iot'), 'BCFF54': ('ZTE', 'router'), 'BCFFEB': ('Motorola', 'phone'), 'C00195': ('Amazon', 'tv'), 'C0060C': ('Huawei', 'router'), 'C006C3': ('TP-Link', 'router'),
    'C01173': ('Samsung', 'phone'), 'C014FE': ('Cisco', 'ap'), 'C0151B': ('Sony', 'tv'), 'C01693': ('Xiaomi', 'phone'), 'C0174D': ('Samsung', 'phone'), 'C01754': ('Apple', 'phone'),
    'C01ADA': ('Apple', 'phone'), 'C01C6A': ('Google', 'phone'), 'C0238D': ('Samsung', 'phone'), 'C0255C': ('Cisco', 'ap'), 'C025A5': ('Dell', 'pc'), 'C025E9': ('TP-Link', 'router'),
    'C02897': ('Cisco', 'ap'), 'C02C17': ('Cisco', 'ap'), 'C02C5C': ('Apple', 'phone'), 'C02E25': ('Oppo', 'phone'), 'C02FCD': ('Oppo', 'phone'), 'C0335E': ('Microsoft', 'pc'),
    'C03379': ('Huawei', 'router'), 'C0395A': ('Dahua', 'camera'), 'C03A55': ('TP-Link', 'router'), 'C03C59': ('Intel', 'pc'), 'C03D03': ('Samsung', 'phone'), 'C03E50': ('Huawei', 'router'),
    'C03E75': ('Huawei', 'router'), 'C03EBA': ('Dell', 'pc'), 'C03F0E': ('Netgear', 'router'), 'C03FDD': ('Huawei', 'router'), 'C041F6': ('LG', 'tv'), 'C04327': ('Realme', 'phone'),
    'C04442': ('Apple', 'phone'), 'C0470E': ('Dell', 'pc'), 'C048E6': ('Samsung', 'phone'), 'C04943': ('ZTE', 'router'), 'C049EF': ('Espressif', 'iot'), 'C04A00': ('TP-Link', 'router'),
    'C04E30': ('Espressif', 'iot'), 'C04E8A': ('Huawei', 'router'), 'C0515C': ('ZTE', 'router'), 'C0517E': ('Hikvision', 'camera'), 'C05234': ('Huawei', 'router'), 'C056E3': ('Hikvision', 'camera'),
    'C0582E': ('Cisco', 'ap'), 'C05B44': ('Xiaomi', 'phone'), 'C05BBD': ('Huawei', 'router'), 'C05D89': ('Espressif', 'iot'), 'C06118': ('TP-Link', 'router'), 'C06194': ('Huawei', 'router'),
    'C0626B': ('Cisco', 'ap'), 'C06394': ('Apple', 'phone'), 'C064E4': ('Cisco', 'ap'), 'C06599': ('Samsung', 'phone'), 'C067AF': ('Cisco', 'ap'), 'C06B55': ('Motorola', 'phone'),
    'C06C0C': ('Apple', 'phone'), 'C06DED': ('Hikvision', 'camera'), 'C07009': ('Huawei', 'router'), 'C076B3': ('TP-Link', 'router'), 'C07831': ('Huawei', 'router'), 'C07982': ('TCL', 'tv'),
    'C07AD6': ('Samsung', 'phone'), 'C07BBC': ('Cisco', 'ap'), 'C083C9': ('Huawei', 'router'), 'C0847A': ('Apple', 'phone'), 'C084E0': ('Huawei', 'router'), 'C087EB': ('Samsung', 'phone'),
    'C08997': ('Samsung', 'phone'), 'C08B05': ('Huawei', 'router'), 'C08B2A': ('Cisco', 'ap'), 'C08C60': ('Cisco', 'ap'), 'C08C71': ('Motorola', 'phone'), 'C08D51': ('Amazon', 'tv'),
    'C091B9': ('Amazon', 'tv'), 'C09296': ('ZTE', 'router'), 'C094AD': ('ZTE', 'router'), 'C0956D': ('Apple', 'phone'), 'C095CF': ('Amazon', 'tv'), 'C09727': ('Samsung', 'phone'),
    'C09AD0': ('Apple', 'phone'), 'C09B63': ('Huawei', 'router'), 'C09F05': ('Oppo', 'phone'), 'C09F42': ('Apple', 'phone'), 'C09FE1': ('ZTE', 'router'), 'C0A0BB': ('D-Link', 'router'),
    'C0A36D': ('Huawei', 'router'), 'C0A4CF': ('Nintendo', 'console'), 'C0A53E': ('Apple', 'phone'), 'C0A5E8': ('Intel', 'pc'), 'C0A600': ('Apple', 'phone'), 'C0A810': ('Intel', 'pc'),
    'C0A938': ('Huawei', 'router'), 'C0AB2B': ('Huawei', 'router'), 'C0B101': ('ZTE', 'router'), 'C0B22F': ('Apple', 'phone'), 'C0B47D': ('Huawei', 'router'), 'C0B5CD': ('Huawei', 'router'),
    'C0B658': ('Apple', 'phone'), 'C0B6F9': ('Intel', 'pc'), 'C0B883': ('Intel', 'pc'), 'C0BC9A': ('Huawei', 'router'), 'C0BDC8': ('Samsung', 'phone'), 'C0BDD1': ('Samsung', 'phone'),
    'C0BFAC': ('Huawei', 'router'), 'C0BFC0': ('Huawei', 'router'), 'C0C1C0': ('Cisco', 'ap'), 'C0C687': ('Cisco', 'ap'), 'C0C7DB': ('Apple', 'phone'), 'C0C9E3': ('TP-Link', 'router'),
    'C0CCF8': ('Apple', 'phone'), 'C0CDD6': ('Espressif', 'iot'), 'C0CECD': ('Apple', 'phone'), 'C0D012': ('Apple', 'phone'), 'C0D026': ('Huawei', 'router'), 'C0D193': ('Huawei', 'router'),
    'C0D2DD': ('Samsung', 'phone'), 'C0D3C0': ('Samsung', 'phone'), 'C0D46B': ('Huawei', 'router'), 'C0D5E2': ('Samsung', 'phone'), 'C0D6D5': ('Microsoft', 'pc'), 'C0DA5E': ('Huawei', 'router'),
    'C0DCD7': ('Huawei', 'router'), 'C0DCDA': ('Samsung', 'phone'), 'C0E018': ('Huawei', 'router'), 'C0E1BE': ('Huawei', 'router'), 'C0E3FB': ('Huawei', 'router'), 'C0E42D': ('TP-Link', 'router'),
    'C0E579': ('Huawei', 'router'), 'C0E862': ('Apple', 'phone'), 'C0EDE5': ('Oppo', 'phone'), 'C0EEFB': ('OnePlus', 'phone'), 'C0F2FB': ('Apple', 'phone'), 'C0F4E6': ('Huawei', 'router'),
    'C0F6C2': ('Huawei', 'router'), 'C0F6EC': ('Huawei', 'router'), 'C0F853': ('Tuya', 'iot'), 'C0F87F': ('Cisco', 'ap'), 'C0F9B0': ('Huawei', 'router'), 'C0FD84': ('ZTE', 'router'),
    'C0FFA8': ('Huawei', 'router'), 'C0FFD4': ('Netgear', 'router'), 'C403A8': ('Intel', 'pc'), 'C40415': ('Netgear', 'router'), 'C40528': ('Huawei', 'router'), 'C40683': ('Huawei', 'router'),
    'C4072F': ('Huawei', 'router'), 'C40ACB': ('Cisco', 'ap'), 'C40B31': ('Apple', 'phone'), 'C40BCB': ('Xiaomi', 'phone'), 'C40D96': ('Huawei', 'router'), 'C40F08': ('Intel', 'pc'),
    'C41234': ('Apple', 'phone'), 'C412EC': ('Huawei', 'router'), 'C412F5': ('D-Link', 'router'), 'C41411': ('Apple', 'phone'), 'C4143C': ('Cisco', 'ap'), 'C414A2': ('Cisco', 'ap'),
    'C41688': ('Huawei', 'router'), 'C4168F': ('Apple', 'phone'), 'C416C8': ('Huawei', 'router'), 'C4170E': ('Huawei', 'router'), 'C418E9': ('Samsung', 'phone'), 'C418FC': ('Cisco', 'ap'),
    'C41C07': ('Samsung', 'phone'), 'C42155': ('Huawei', 'router'), 'C421B9': ('ZTE', 'router'), 'C42360': ('Intel', 'pc'), 'C42728': ('ZTE', 'router'), 'C4278C': ('Huawei', 'router'),
    'C42AD0': ('Apple', 'phone'), 'C42B44': ('Huawei', 'router'), 'C42C03': ('Apple', 'phone'), 'C42F90': ('Hikvision', 'camera'), 'C4345B': ('Huawei', 'router'), 'C4346B': ('HP', 'pc'),
    'C435D9': ('Apple', 'phone'), 'C43ABE': ('Sony', 'tv'), 'C43D1A': ('Intel', 'pc'), 'C43DC7': ('Netgear', 'router'), 'C43EAB': ('Huawei', 'router'), 'C440F6': ('Oppo', 'phone'),
    'C44202': ('Samsung', 'phone'), 'C4438F': ('LG', 'tv'), 'C4447D': ('Huawei', 'router'), 'C444A0': ('Cisco', 'ap'), 'C44606': ('Cisco', 'ap'), 'C4473F': ('Huawei', 'router'),
    'C4474E': ('Intel', 'pc'), 'C4491B': ('Apple', 'phone'), 'C4493E': ('Motorola', 'phone'), 'C44B31': ('Cisco', 'ap'), 'C44D84': ('Cisco', 'ap'), 'C44F33': ('Espressif', 'iot'),
    'C44F5F': ('Huawei', 'router'), 'C45006': ('Samsung', 'phone'), 'C4524F': ('Apple', 'phone'), 'C4550D': ('Huawei', 'router'), 'C4576E': ('Samsung', 'phone'), 'C457CD': ('Huawei', 'router'),
    'C45A86': ('Huawei', 'router'), 'C45AB1': ('Dell', 'pc'), 'C45BAC': ('Apple', 'phone'), 'C45BBE': ('Espressif', 'iot'), 'C45D83': ('Samsung', 'phone'), 'C45E5C': ('Huawei', 'router'),
    'C4618B': ('Apple', 'phone'), 'C461C7': ('Microsoft', 'pc'), 'C462EA': ('Samsung', 'phone'), 'C463C4': ('Huawei', 'router'), 'C46413': ('Cisco', 'ap'), 'C46516': ('HP', 'pc'),
    'C467D1': ('Huawei', 'router'), 'C46940': ('Xiaomi', 'phone'), 'C469F0': ('Huawei', 'router'), 'C46AB7': ('Xiaomi', 'phone'), 'C46DD1': ('Huawei', 'router'), 'C46E1F': ('TP-Link', 'router'),
    'C4710F': ('Xiaomi', 'phone'), 'C47154': ('TP-Link', 'router'), 'C471FE': ('Cisco', 'ap'), 'C47295': ('Cisco', 'ap'), 'C4731E': ('Samsung', 'phone'), 'C4741E': ('ZTE', 'router'),
    'C475AB': ('Intel', 'pc'), 'C475EA': ('Huawei', 'router'), 'C47764': ('Samsung', 'phone'), 'C478A2': ('Huawei', 'router'), 'C47BE3': ('Huawei', 'router'), 'C47D4F': ('Cisco', 'ap'),
    'C47D9F': ('Samsung', 'phone'), 'C47EE0': ('Cisco', 'ap'), 'C48025': ('Huawei', 'router'), 'C482E1': ('Tuya', 'iot'), 'C48466': ('Apple', 'phone'), 'C484C0': ('Motorola', 'phone'),
    'C484FC': ('Apple', 'phone'), 'C48508': ('Intel', 'pc'), 'C486E9': ('Huawei', 'router'), 'C488E5': ('Samsung', 'phone'), 'C48BA3': ('Cisco', 'ap'), 'C4910C': ('Apple', 'phone'),
    'C492D9': ('ZTE', 'router'), 'C493BB': ('Xiaomi', 'phone'), 'C493D9': ('Samsung', 'phone'), 'C49500': ('Amazon', 'tv'), 'C4969F': ('Amazon', 'tv'), 'C49880': ('Apple', 'phone'),
    'C49A02': ('LG', 'tv'), 'C49A90': ('Espressif', 'iot'), 'C49D08': ('Huawei', 'router'), 'C49DED': ('Microsoft', 'pc'), 'C49E7E': ('Espressif', 'iot'), 'C49F4C': ('Huawei', 'router'),
    'C4A052': ('Motorola', 'phone'), 'C4A1AE': ('Huawei', 'router'), 'C4A366': ('ZTE', 'router'), 'C4A402': ('Huawei', 'router'), 'C4A81D': ('D-Link', 'router'), 'C4AA43': ('Cisco', 'ap'),
    'C4AA99': ('Huawei', 'router'), 'C4AAC4': ('Dahua', 'camera'), 'C4AB4D': ('Cisco', 'ap'), 'C4ACAA': ('Apple', 'phone'), 'C4AE12': ('Samsung', 'phone'), 'C4B1D9': ('Huawei', 'router'),
    'C4B239': ('Cisco', 'ap'), 'C4B301': ('Apple', 'phone'), 'C4B349': ('Apple', 'phone'), 'C4B36A': ('Cisco', 'ap'), 'C4B8B4': ('Huawei', 'router'), 'C4B9CD': ('Cisco', 'ap'),
    'C4BB03': ('Huawei', 'router'), 'C4BDE5': ('Intel', 'pc'), 'C4C00A': ('Microsoft', 'pc'), 'C4C17D': ('Apple', 'phone'), 'C4C36B': ('Apple', 'phone'), 'C4C603': ('Cisco', 'ap'),
    'C4CB76': ('Microsoft', 'pc'), 'C4CBE1': ('Dell', 'pc'), 'C4CCF9': ('ZTE', 'router'), 'C4D0E3': ('Intel', 'pc'), 'C4D438': ('Huawei', 'router'), 'C4D666': ('Cisco', 'ap'),
    'C4D6D3': ('Dell', 'pc'), 'C4D738': ('Huawei', 'router'), 'C4D8D4': ('Huawei', 'router'), 'C4D8D5': ('Espressif', 'iot'), 'C4D987': ('Intel', 'pc'), 'C4DB04': ('Huawei', 'router'),
    'C4DD57': ('Espressif', 'iot'), 'C4DE7B': ('Huawei', 'router'), 'C4DEE2': ('Espressif', 'iot'), 'C4DF39': ('Realme', 'phone'), 'C4E1A1': ('Oppo', 'phone'), 'C4E287': ('Huawei', 'router'),
    'C4E39F': ('Oppo', 'phone'), 'C4E90A': ('D-Link', 'router'), 'C4E984': ('TP-Link', 'router'), 'C4EB81': ('Apple', 'phone'), 'C4EBFF': ('ZTE', 'router'), 'C4EF3D': ('Samsung', 'phone'),
    'C4F081': ('Huawei', 'router'), 'C4F445': ('Apple', 'phone'), 'C4F7C1': ('Apple', 'phone'), 'C4F7D5': ('Cisco', 'ap'), 'C4FBAA': ('Huawei', 'router'), 'C4FE5B': ('Oppo', 'phone'),
    'C4FF1F': ('Huawei', 'router'), 'C4FF22': ('Huawei', 'router'), 'C4FF99': ('Intel', 'pc'), 'C80084': ('Cisco', 'ap'), 'C805A4': ('Motorola', 'phone'), 'C808E9': ('LG', 'tv'),
    'C809A8': ('Intel', 'pc'), 'C80CC8': ('Huawei', 'router'), 'C8102F': ('Netgear', 'router'), 'C8120B': ('Samsung', 'phone'), 'C81451': ('Huawei', 'router'), 'C81479': ('Samsung', 'phone'),
    'C8154E': ('Intel', 'pc'), 'C816DA': ('Realme', 'phone'), 'C819D8': ('Amazon', 'tv'), 'C819F7': ('Samsung', 'phone'), 'C81EE7': ('Apple', 'phone'), 'C81F66': ('Dell', 'pc'),
    'C81FBE': ('Huawei', 'router'), 'C81FE8': ('Apple', 'phone'), 'C82158': ('Intel', 'pc'), 'C82832': ('Xiaomi', 'phone'), 'C828E5': ('Cisco', 'ap'), 'C82A14': ('Apple', 'phone'),
    'C82ADD': ('Google', 'phone'), 'C82B96': ('Espressif', 'iot'), 'C82E18': ('Espressif', 'iot'), 'C83049': ('Huawei', 'router'), 'C8334B': ('Apple', 'phone'), 'C833E5': ('Huawei', 'router'),
    'C8348E': ('Intel', 'pc'), 'C834E5': ('Cisco', 'ap'), 'C83870': ('Samsung', 'phone'), 'C839AC': ('Huawei', 'router'), 'C83A35': ('Tenda', 'router'), 'C83A6B': ('Roku', 'tv'),
    'C83C85': ('Apple', 'phone'), 'C83DDC': ('Xiaomi', 'phone'), 'C83E9E': ('Huawei', 'router'), 'C83F26': ('Microsoft', 'pc'), 'C8418A': ('Samsung', 'phone'), 'C84709': ('Cisco', 'ap'),
    'C84805': ('Nintendo', 'console'), 'C84AA0': ('Sony', 'tv'), 'C84BD6': ('Dell', 'pc'), 'C84C75': ('Cisco', 'ap'), 'C84C78': ('ZTE', 'router'), 'C850CE': ('Huawei', 'router'),
    'C85142': ('Samsung', 'phone'), 'C85195': ('Huawei', 'router'), 'C85895': ('Motorola', 'phone'), 'C858B3': ('Intel', 'pc'), 'C858C0': ('Intel', 'pc'), 'C85A9F': ('ZTE', 'router'),
    'C85CCC': ('Xiaomi', 'phone'), 'C85EA9': ('Intel', 'pc'), 'C86000': ('ASUSTek', 'pc'), 'C8608F': ('Cisco', 'ap'), 'C86340': ('Cisco', 'ap'), 'C863F1': ('Sony', 'tv'),
    'C864C7': ('ZTE', 'router'), 'C868DE': ('Huawei', 'router'), 'C869CD': ('Apple', 'phone'), 'C86C3D': ('Amazon', 'tv'), 'C86E08': ('Intel', 'pc'), 'C86F1D': ('Apple', 'phone'),
    'C875DD': ('LG', 'tv'), 'C8787D': ('D-Link', 'router'), 'C878F7': ('Cisco', 'ap'), 'C87B5B': ('ZTE', 'router'), 'C87E75': ('Samsung', 'phone'), 'C87EA1': ('TCL', 'tv'),
    'C87F54': ('ASUSTek', 'pc'), 'C8806D': ('Apple', 'phone'), 'C88234': ('Cisco', 'ap'), 'C884A1': ('Cisco', 'ap'), 'C884CF': ('Huawei', 'router'), 'C88541': ('Espressif', 'iot'),
    'C88550': ('Apple', 'phone'), 'C889F3': ('Apple', 'phone'), 'C88A7B': ('Espressif', 'iot'), 'C88A9A': ('Intel', 'pc'), 'C88D83': ('Huawei', 'router'), 'C8908A': ('Samsung', 'phone'),
    'C890F7': ('Huawei', 'router'), 'C89143': ('Nintendo', 'console'), 'C8919D': ('Huawei', 'router'), 'C894BB': ('Huawei', 'router'), 'C895CE': ('Intel', 'pc'), 'C89665': ('Microsoft', 'pc'),
    'C89828': ('ZTE', 'router'), 'C89BD7': ('Realme', 'phone'), 'C89C1D': ('Cisco', 'ap'), 'C89D18': ('Huawei', 'router'), 'C89E43': ('Netgear', 'router'), 'C89F0C': ('Motorola', 'phone'),
    'C89F1A': ('Huawei', 'router'), 'C8A1DC': ('Motorola', 'phone'), 'C8A4CD': ('Realme', 'phone'), 'C8A6EF': ('Samsung', 'phone'), 'C8A702': ('Hikvision', 'camera'), 'C8A776': ('Huawei', 'router'),
    'C8A823': ('Samsung', 'phone'), 'C8B0B2': ('ZTE', 'router'), 'C8B1CD': ('Apple', 'phone'), 'C8B29B': ('Intel', 'pc'), 'C8B373': ('Cisco', 'ap'), 'C8B5AD': ('HP', 'pc'),
    'C8B5B7': ('Apple', 'phone'), 'C8B6D3': ('Huawei', 'router'), 'C8B78A': ('Huawei', 'router'), 'C8BA94': ('Samsung', 'phone'), 'C8BB81': ('Huawei', 'router'), 'C8BC9C': ('Huawei', 'router'),
    'C8BCC8': ('Apple', 'phone'), 'C8BD4D': ('Samsung', 'phone'), 'C8BD69': ('Samsung', 'phone'), 'C8BE19': ('D-Link', 'router'), 'C8BF4C': ('Xiaomi', 'phone'), 'C8BFFE': ('Huawei', 'router'),
    'C8C2FA': ('Huawei', 'router'), 'C8C465': ('Huawei', 'router'), 'C8C750': ('Motorola', 'phone'), 'C8C9A3': ('Espressif', 'iot'), 'C8C9B2': ('Amazon', 'tv'), 'C8CA63': ('Huawei', 'router'),
    'C8CB9E': ('Intel', 'pc'), 'C8CBB8': ('HP', 'pc'), 'C8D083': ('Apple', 'phone'), 'C8D15E': ('Huawei', 'router'), 'C8D1A9': ('Huawei', 'router'), 'C8D3A3': ('D-Link', 'router'),
    'C8D3FF': ('HP', 'pc'), 'C8D719': ('Cisco', 'ap'), 'C8D7B0': ('Samsung', 'phone'), 'C8D959': ('Motorola', 'phone'), 'C8D9D2': ('HP', 'pc'), 'C8DA29': ('Espressif', 'iot'),
    'C8DDC9': ('Lenovo', 'pc'), 'C8E0EB': ('Apple', 'phone'), 'C8E265': ('Intel', 'pc'), 'C8E31D': ('Huawei', 'router'), 'C8E5E0': ('Huawei', 'router'), 'C8E600': ('Huawei', 'router'),
    'C8EA71': ('Espressif', 'iot'), 'C8EAF8': ('ZTE', 'router'), 'C8ED8B': ('Espressif', 'iot'), 'C8F09E': ('Espressif', 'iot'), 'C8F230': ('Oppo', 'phone'), 'C8F319': ('LG', 'tv'),
    'C8F650': ('Apple', 'phone'), 'C8F733': ('Intel', 'pc'), 'C8F750': ('Dell', 'pc'), 'C8F9F9': ('Cisco', 'ap'), 'C8FB26': ('Cisco', 'ap'), 'CC033D': ('Xiaomi', 'phone'),
    'CC03D9': ('Cisco', 'ap'), 'CC051B': ('Samsung', 'phone'), 'CC0577': ('Huawei', 'router'), 'CC07AB': ('Samsung', 'phone'), 'CC07E4': ('Lenovo', 'pc'), 'CC087B': ('Huawei', 'router'),
    'CC088D': ('Apple', 'phone'), 'CC08E0': ('Apple', 'phone'), 'CC08FA': ('Apple', 'phone'), 'CC08FB': ('TP-Link', 'router'), 'CC0DCB': ('Microsoft', 'pc'), 'CC0DEC': ('Cisco', 'ap'),
    'CC0DF2': ('Motorola', 'phone'), 'CC115A': ('Apple', 'phone'), 'CC13F3': ('Hikvision', 'camera'), 'CC1531': ('Intel', 'pc'), 'CC167E': ('Cisco', 'ap'), 'CC1AFA': ('ZTE', 'router'),
    'CC1E56': ('Huawei', 'router'), 'CC1E97': ('Huawei', 'router'), 'CC208C': ('Huawei', 'router'), 'CC20AC': ('Samsung', 'phone'), 'CC20E8': ('Apple', 'phone'), 'CC2119': ('Samsung', 'phone'),
    'CC2293': ('Amazon', 'tv'), 'CC22FE': ('Apple', 'phone'), 'CC25EF': ('Apple', 'phone'), 'CC2746': ('Apple', 'phone'), 'CC28AA': ('ASUSTek', 'pc'), 'CC29BD': ('ZTE', 'router'),
    'CC29F5': ('Apple', 'phone'), 'CC2D21': ('Tenda', 'router'), 'CC2D83': ('Oppo', 'phone'), 'CC2D8C': ('LG', 'tv'), 'CC2DB7': ('Apple', 'phone'), 'CC2F71': ('Intel', 'pc'),
    'CC312A': ('TCL', 'tv'), 'CC3296': ('Huawei', 'router'), 'CC32E5': ('TP-Link', 'router'), 'CC3429': ('TP-Link', 'router'), 'CC35D9': ('Ubiquiti', 'ap'), 'CC36CF': ('Cisco', 'ap'),
    'CC38E1': ('Huawei', 'router'), 'CC3A61': ('Samsung', 'phone'), 'CC3D82': ('Intel', 'pc'), 'CC3DD1': ('Huawei', 'router'), 'CC3E5F': ('HP', 'pc'), 'CC3F36': ('Apple', 'phone'),
    'CC40D0': ('Netgear', 'router'), 'CC4210': ('Xiaomi', 'phone'), 'CC4460': ('Huawei', 'router'), 'CC4463': ('Apple', 'phone'), 'CC464E': ('Samsung', 'phone'), 'CC46D6': ('Cisco', 'ap'),
    'CC483A': ('Dell', 'pc'), 'CC4B04': ('Apple', 'phone'), 'CC4D75': ('Xiaomi', 'phone'), 'CC50E3': ('Espressif', 'iot'), 'CC53B5': ('Huawei', 'router'), 'CC5A53': ('Cisco', 'ap'),
    'CC5B31': ('Nintendo', 'console'), 'CC5C61': ('Huawei', 'router'), 'CC6023': ('Apple', 'phone'), 'CC60C8': ('Microsoft', 'pc'), 'CC61E5': ('Motorola', 'phone'), 'CC64A6': ('Huawei', 'router'),
    'CC660A': ('Apple', 'phone'), 'CC68B6': ('TP-Link', 'router'), 'CC68C7': ('Espressif', 'iot'), 'CC68E0': ('Apple', 'phone'), 'CC69FA': ('Apple', 'phone'), 'CC6A33': ('Cisco', 'ap'),
    'CC6DA0': ('Roku', 'tv'), 'CC6E2A': ('Cisco', 'ap'), 'CC6EA4': ('Samsung', 'phone'), 'CC70ED': ('Cisco', 'ap'), 'CC722A': ('Apple', 'phone'), 'CC763A': ('ZTE', 'router'),
    'CC7645': ('Microsoft', 'pc'), 'CC785F': ('Apple', 'phone'), 'CC79D7': ('Cisco', 'ap'), 'CC7B35': ('ZTE', 'router'), 'CC7B5C': ('Espressif', 'iot'), 'CC7E1F': ('Espressif', 'iot'),
    'CC7F75': ('Cisco', 'ap'), 'CC7F76': ('Cisco', 'ap'), 'CC808F': ('Apple', 'phone'), 'CC8130': ('Intelbras', 'router'), 'CC817D': ('Apple', 'phone'), 'CC88C7': ('HP', 'pc'),
    'CC895E': ('Huawei', 'router'), 'CC8A84': ('Huawei', 'router'), 'CC8CBF': ('Tuya', 'iot'), 'CC8DA2': ('Espressif', 'iot'), 'CC8E71': ('Cisco', 'ap'), 'CC9070': ('Cisco', 'ap'),
    'CC9096': ('Huawei', 'router'), 'CC915B': ('Huawei', 'router'), 'CC96A0': ('Huawei', 'router'), 'CC96E5': ('Dell', 'pc'), 'CC988B': ('Sony', 'tv'), 'CC9891': ('Cisco', 'ap'),
    'CC98EF': ('Oppo', 'phone'), 'CC9C3E': ('Cisco', 'ap'), 'CC9E00': ('Nintendo', 'console'), 'CC9EA2': ('Amazon', 'tv'), 'CCA08F': ('ZTE', 'router'), 'CCA12B': ('TCL', 'tv'),
    'CCA223': ('Huawei', 'router'), 'CCA7C1': ('Google', 'phone'), 'CCAA00': ('Microsoft', 'pc'), 'CCAFE3': ('Amazon', 'tv'), 'CCB0A8': ('Huawei', 'router'), 'CCB0B3': ('Microsoft', 'pc'),
    'CCB11A': ('Samsung', 'phone'), 'CCB182': ('Huawei', 'router'), 'CCB255': ('D-Link', 'router'), 'CCB5D1': ('Xiaomi', 'phone'), 'CCB6C8': ('Cisco', 'ap'), 'CCB775': ('Huawei', 'router'),
    'CCB777': ('ZTE', 'router'), 'CCB7C4': ('Huawei', 'router'), 'CCBA6F': ('Huawei', 'router'), 'CCBA97': ('Espressif', 'iot'), 'CCBABD': ('TP-Link', 'router'), 'CCBBFE': ('Huawei', 'router'),
    'CCBC2B': ('Huawei', 'router'), 'CCBCE3': ('Huawei', 'router'), 'CCBE61': ('Apple', 'phone'), 'CCC253': ('ZTE', 'router'), 'CCC3EA': ('Motorola', 'phone'), 'CCC5E5': ('Dell', 'pc'),
    'CCC760': ('Apple', 'phone'), 'CCC95D': ('Apple', 'phone'), 'CCCC81': ('Huawei', 'router'), 'CCD083': ('HP', 'pc'), 'CCD281': ('Apple', 'phone'), 'CCD342': ('Cisco', 'ap'),
    'CCD539': ('Cisco', 'ap'), 'CCD73C': ('Huawei', 'router'), 'CCD843': ('Xiaomi', 'phone'), 'CCD8C1': ('Cisco', 'ap'), 'CCD9AC': ('Intel', 'pc'), 'CCDA20': ('Xiaomi', 'phone'),
    'CCDB93': ('Cisco', 'ap'), 'CCDBA7': ('Espressif', 'iot'), 'CCE686': ('Samsung', 'phone'), 'CCE732': ('Espressif', 'iot'), 'CCE9FA': ('Samsung', 'phone'), 'CCEB5E': ('Xiaomi', 'phone'),
    'CCED4D': ('Cisco', 'ap'), 'CCEF48': ('Cisco', 'ap'), 'CCF411': ('Google', 'phone'), 'CCF735': ('Amazon', 'tv'), 'CCF826': ('Samsung', 'phone'), 'CCF9E4': ('Intel', 'pc'),
    'CCF9E8': ('Samsung', 'phone'), 'CCF9F0': ('Samsung', 'phone'), 'CCFA00': ('LG', 'tv'), 'CCFA66': ('Huawei', 'router'), 'CCFB65': ('Nintendo', 'console'), 'CCFE3C': ('Samsung', 'phone'),
    'CCFF90': ('Huawei', 'router'), 'D0034B': ('Apple', 'phone'), 'D003DF': ('Samsung', 'phone'), 'D00401': ('Motorola', 'phone'), 'D00477': ('Huawei', 'router'), 'D004B0': ('Samsung', 'phone'),
    'D005E4': ('Huawei', 'router'), 'D009C8': ('Cisco', 'ap'), 'D00DF7': ('Huawei', 'router'), 'D011E5': ('Apple', 'phone'), 'D013FD': ('LG', 'tv'), 'D0154A': ('ZTE', 'router'),
    'D015A6': ('HP', 'pc'), 'D016B4': ('Huawei', 'router'), 'D0176A': ('Samsung', 'phone'), 'D017C2': ('ASUSTek', 'pc'), 'D01B49': ('Samsung', 'phone'), 'D020DD': ('Oppo', 'phone'),
    'D021F9': ('Ubiquiti', 'ap'), 'D022BE': ('Samsung', 'phone'), 'D023DB': ('Apple', 'phone'), 'D02544': ('Samsung', 'phone'), 'D02598': ('Apple', 'phone'), 'D02791': ('TP-Link', 'router'),
    'D028BA': ('Realme', 'phone'), 'D02B20': ('Apple', 'phone'), 'D02C39': ('Cisco', 'ap'), 'D02DB3': ('Huawei', 'router'), 'D03169': ('Samsung', 'phone'), 'D032C3': ('D-Link', 'router'),
    'D032E7': ('Tuya', 'iot'), 'D03311': ('Apple', 'phone'), 'D03745': ('TP-Link', 'router'), 'D039FA': ('Samsung', 'phone'), 'D03C1F': ('Intel', 'pc'), 'D03E07': ('Apple', 'phone'),
    'D03E5C': ('Huawei', 'router'), 'D03FAA': ('Apple', 'phone'), 'D0431E': ('Dell', 'pc'), 'D0460C': ('Dell', 'pc'), 'D0497C': ('OnePlus', 'phone'), 'D04D2C': ('Roku', 'tv'),
    'D04D86': ('Apple', 'phone'), 'D04DC6': ('HP', 'pc'), 'D04E99': ('Huawei', 'router'), 'D04F7E': ('Apple', 'phone'), 'D05099': ('ASRock', 'pc'), 'D05162': ('Sony', 'tv'),
    'D05509': ('Nintendo', 'console'), 'D056FB': ('Samsung', 'phone'), 'D0574C': ('Cisco', 'ap'), 'D0577B': ('Intel', 'pc'), 'D0577E': ('Intel', 'pc'), 'D058A5': ('Apple', 'phone'),
    'D058A8': ('ZTE', 'router'), 'D05919': ('ZTE', 'router'), 'D059E4': ('Samsung', 'phone'), 'D05AFD': ('Realme', 'phone'), 'D05BA8': ('ZTE', 'router'), 'D05D01': ('TP-Link', 'router'),
    'D0608C': ('ZTE', 'router'), 'D06158': ('Huawei', 'router'), 'D06544': ('Apple', 'phone'), 'D06578': ('Intel', 'pc'), 'D065B3': ('TCL', 'tv'), 'D065CA': ('Huawei', 'router'),
    'D0667B': ('Samsung', 'phone'), 'D06726': ('HP', 'pc'), 'D067E5': ('Dell', 'pc'), 'D069C1': ('Huawei', 'router'), 'D06B78': ('Apple', 'phone'), 'D06DC8': ('Huawei', 'router'),
    'D06F82': ('Huawei', 'router'), 'D071C4': ('ZTE', 'router'), 'D072DC': ('Cisco', 'ap'), 'D07380': ('Huawei', 'router'), 'D076E7': ('TP-Link', 'router'), 'D07714': ('Motorola', 'phone'),
    'D07AB5': ('Huawei', 'router'), 'D07D33': ('Huawei', 'router'), 'D07E01': ('Huawei', 'router'), 'D07E28': ('HP', 'pc'), 'D07E35': ('Intel', 'pc'), 'D07FA0': ('Samsung', 'phone'),
    'D0817A': ('Apple', 'phone'), 'D082E8': ('Tuya', 'iot'), 'D082EB': ('Tuya', 'iot'), 'D08543': ('Cisco', 'ap'), 'D087E2': ('Samsung', 'phone'), 'D0880C': ('Apple', 'phone'),
    'D08E79': ('Dell', 'pc'), 'D09282': ('Apple', 'phone'), 'D0929E': ('Microsoft', 'pc'), 'D09466': ('Dell', 'pc'), 'D094CF': ('Huawei', 'router'), 'D097FE': ('Realme', 'phone'),
    'D09AAF': ('Espressif', 'iot'), 'D09C7A': ('Xiaomi', 'phone'), 'D0A5A6': ('Cisco', 'ap'), 'D0A637': ('Apple', 'phone'), 'D0ABD5': ('Intel', 'pc'), 'D0AE05': ('Xiaomi', 'phone'),
    'D0B128': ('Samsung', 'phone'), 'D0B324': ('Apple', 'phone'), 'D0B45D': ('Huawei', 'router'), 'D0BB61': ('ZTE', 'router'), 'D0BF9C': ('HP', 'pc'), 'D0C050': ('Apple', 'phone'),
    'D0C1B1': ('Samsung', 'phone'), 'D0C1B5': ('Dell', 'pc'), 'D0C1BF': ('Xiaomi', 'phone'), 'D0C24E': ('Samsung', 'phone'), 'D0C282': ('Cisco', 'ap'), 'D0C5F3': ('Apple', 'phone'),
    'D0C637': ('Intel', 'pc'), 'D0C65B': ('Huawei', 'router'), 'D0C67F': ('Huawei', 'router'), 'D0C730': ('ZTE', 'router'), 'D0C789': ('Cisco', 'ap'), 'D0C7C0': ('TP-Link', 'router'),
    'D0CDBF': ('LG', 'tv'), 'D0CEC0': ('Xiaomi', 'phone'), 'D0CF13': ('Espressif', 'iot'), 'D0D003': ('Samsung', 'phone'), 'D0D04B': ('Huawei', 'router'), 'D0D0FD': ('Cisco', 'ap'),
    'D0D23C': ('Apple', 'phone'), 'D0D2B0': ('Apple', 'phone'), 'D0D3E0': ('HP', 'pc'), 'D0D49F': ('Apple', 'phone'), 'D0D783': ('Huawei', 'router'), 'D0D7BE': ('Huawei', 'router'),
    'D0DAD7': ('Apple', 'phone'), 'D0DC2C': ('Cisco', 'ap'), 'D0DD7C': ('ZTE', 'router'), 'D0DFC7': ('Samsung', 'phone'), 'D0E042': ('Cisco', 'ap'), 'D0E140': ('Apple', 'phone'),
    'D0E581': ('Apple', 'phone'), 'D0E775': ('Huawei', 'router'), 'D0EC35': ('Cisco', 'ap'), 'D0EF76': ('Espressif', 'iot'), 'D0EFC1': ('Huawei', 'router'), 'D0F3F5': ('Huawei', 'router'),
    'D0F4F7': ('Huawei', 'router'), 'D0F815': ('Huawei', 'router'), 'D0F88C': ('Motorola', 'phone'), 'D0F928': ('ZTE', 'router'), 'D0F99B': ('ZTE', 'router'), 'D0FCCC': ('Samsung', 'phone'),
    'D0FF98': ('Huawei', 'router'), 'D4016D': ('TP-Link', 'router'), 'D40511': ('TCL', 'tv'), 'D40592': ('Espressif', 'iot'), 'D40CFD': ('Apple', 'phone'), 'D40F9E': ('Apple', 'phone'),
    'D411A3': ('Samsung', 'phone'), 'D4126E': ('Apple', 'phone'), 'D41761': ('Xiaomi', 'phone'), 'D41972': ('HP', 'pc'), 'D41A3F': ('Oppo', 'phone'), 'D4223F': ('Lenovo', 'pc'),
    'D4258B': ('Intel', 'pc'), 'D42B6F': ('Cisco', 'ap'), 'D42C44': ('Cisco', 'ap'), 'D42CA6': ('Samsung', 'phone'), 'D42DCC': ('Apple', 'phone'), 'D42FCA': ('Apple', 'phone'),
    'D43538': ('Xiaomi', 'phone'), 'D436DB': ('Oppo', 'phone'), 'D437D7': ('ZTE', 'router'), 'D4389C': ('Sony', 'tv'), 'D43A2C': ('Google', 'phone'), 'D43B04': ('Intel', 'pc'),
    'D43D7E': ('MSI', 'pc'), 'D43F38': ('Huawei', 'router'), 'D440CF': ('Apple', 'phone'), 'D440F0': ('Huawei', 'router'), 'D4430E': ('Dahua', 'camera'), 'D4438A': ('Xiaomi', 'phone'),
    'D44649': ('Huawei', 'router'), 'D446E1': ('Apple', 'phone'), 'D44F67': ('Huawei', 'router'), 'D4503F': ('Oppo', 'phone'), 'D4532A': ('Xiaomi', 'phone'), 'D4548B': ('Intel', 'pc'),
    'D45763': ('Apple', 'phone'), 'D45B51': ('Motorola', 'phone'), 'D45D64': ('ASUSTek', 'pc'), 'D45E89': ('Motorola', 'phone'), 'D45EEC': ('Xiaomi', 'phone'), 'D45F2C': ('ZTE', 'router'),
    'D45F7A': ('Huawei', 'router'), 'D4612E': ('Huawei', 'router'), 'D46195': ('ZTE', 'router'), 'D4619D': ('Apple', 'phone'), 'D461DA': ('Apple', 'phone'), 'D462EA': ('Huawei', 'router'),
    'D463C0': ('Apple', 'phone'), 'D463C6': ('Motorola', 'phone'), 'D46624': ('Cisco', 'ap'), 'D467D3': ('Oppo', 'phone'), 'D468AA': ('Apple', 'phone'), 'D46A35': ('Cisco', 'ap'),
    'D46AA8': ('Huawei', 'router'), 'D46BA6': ('Huawei', 'router'), 'D46D50': ('Cisco', 'ap'), 'D46D6D': ('Intel', 'pc'), 'D46E0E': ('TP-Link', 'router'), 'D46E5C': ('Huawei', 'router'),
    'D47226': ('ZTE', 'router'), 'D47327': ('Huawei', 'router'), 'D47415': ('Huawei', 'router'), 'D476EA': ('ZTE', 'router'), 'D47798': ('Cisco', 'ap'), 'D4789B': ('Cisco', 'ap'),
    'D47954': ('Huawei', 'router'), 'D47A97': ('Realme', 'phone'), 'D47AE2': ('Samsung', 'phone'), 'D47F35': ('Cisco', 'ap'), 'D4808B': ('Epson', 'printer'), 'D481D7': ('Dell', 'pc'),
    'D48564': ('HP', 'pc'), 'D487D8': ('Samsung', 'phone'), 'D48866': ('Huawei', 'router'), 'D48890': ('Samsung', 'phone'), 'D489C1': ('Ubiquiti', 'ap'), 'D48A39': ('Samsung', 'phone'),
    'D48AFC': ('Espressif', 'iot'), 'D48C49': ('Espressif', 'iot'), 'D48CB5': ('Cisco', 'ap'), 'D48E83': ('Apple', 'phone'), 'D48F33': ('Microsoft', 'pc'), 'D48FA2': ('Huawei', 'router'),
    'D4909C': ('Apple', 'phone'), 'D4910F': ('Amazon', 'tv'), 'D49400': ('Huawei', 'router'), 'D494A9': ('Intel', 'pc'), 'D494E8': ('Huawei', 'router'), 'D4955D': ('ZTE', 'router'),
    'D4970B': ('Xiaomi', 'phone'), 'D49A20': ('Apple', 'phone'), 'D49B0C': ('Huawei', 'router'), 'D49DC0': ('Samsung', 'phone'), 'D49E05': ('ZTE', 'router'), 'D49FDD': ('Huawei', 'router'),
    'D4A02A': ('Cisco', 'ap'), 'D4A148': ('Huawei', 'router'), 'D4A254': ('Huawei', 'router'), 'D4A2CD': ('Dell', 'pc'), 'D4A33D': ('Apple', 'phone'), 'D4A365': ('Xiaomi', 'phone'),
    'D4A651': ('Tuya', 'iot'), 'D4A923': ('Huawei', 'router'), 'D4AB61': ('Intel', 'pc'), 'D4AD71': ('Cisco', 'ap'), 'D4ADBD': ('Cisco', 'ap'), 'D4AE05': ('Samsung', 'phone'),
    'D4AE52': ('Dell', 'pc'), 'D4B110': ('Huawei', 'router'), 'D4B709': ('ZTE', 'router'), 'D4BAFA': ('Oppo', 'phone'), 'D4BBE6': ('Huawei', 'router'), 'D4BED7': ('Dell', 'pc'),
    'D4BED9': ('Dell', 'pc'), 'D4BEDC': ('Roku', 'tv'), 'D4C1C8': ('ZTE', 'router'), 'D4C93C': ('Cisco', 'ap'), 'D4C94B': ('Motorola', 'phone'), 'D4C9D7': ('Apple', 'phone'),
    'D4C9EF': ('HP', 'pc'), 'D4CE40': ('Apple', 'phone'), 'D4D252': ('Intel', 'pc'), 'D4D4DA': ('Espressif', 'iot'), 'D4D51B': ('Huawei', 'router'), 'D4D6DF': ('TP-Link', 'router'),
    'D4D748': ('Cisco', 'ap'), 'D4D7CF': ('Realme', 'phone'), 'D4D853': ('Intel', 'pc'), 'D4D892': ('Huawei', 'router'), 'D4D96A': ('Xiaomi', 'phone'), 'D4DA21': ('Xiaomi', 'phone'),
    'D4DCCD': ('Apple', 'phone'), 'D4E053': ('HP', 'pc'), 'D4E071': ('HP', 'pc'), 'D4E22F': ('Roku', 'tv'), 'D4E3C5': ('ZTE', 'router'), 'D4E6B7': ('Samsung', 'phone'),
    'D4E853': ('Hikvision', 'camera'), 'D4E880': ('Cisco', 'ap'), 'D4E8B2': ('Samsung', 'phone'), 'D4E98A': ('Intel', 'pc'), 'D4E9F4': ('Espressif', 'iot'), 'D4EB68': ('Cisco', 'ap'),
    'D4F057': ('Nintendo', 'console'), 'D4F0EA': ('Xiaomi', 'phone'), 'D4F242': ('Huawei', 'router'), 'D4F32D': ('Intel', 'pc'), 'D4F46F': ('Apple', 'phone'), 'D4F547': ('Google', 'phone'),
    'D4F5EF': ('HP', 'pc'), 'D4F756': ('ZTE', 'router'), 'D4F7D5': ('Sony', 'tv'), 'D4F98D': ('Espressif', 'iot'), 'D4F9A1': ('Huawei', 'router'), 'D4FB8E': ('Apple', 'phone'),
    'D4FF1A': ('Apple', 'phone'), 'D8004D': ('Apple', 'phone'), 'D801D0': ('Huawei', 'router'), 'D807B6': ('TP-Link', 'router'), 'D80831': ('Samsung', 'phone'), 'D8097F': ('ZTE', 'router'),
    'D80A60': ('Huawei', 'router'), 'D80AE6': ('ZTE', 'router'), 'D80B9A': ('Samsung', 'phone'), 'D80D17': ('TP-Link', 'router'), 'D8109F': ('Huawei', 'router'), 'D8132A': ('Espressif', 'iot'),
    'D814DF': ('TCL', 'tv'), 'D8150D': ('TP-Link', 'router'), 'D81BB5': ('Huawei', 'router'), 'D81C79': ('Apple', 'phone'), 'D81D72': ('Apple', 'phone'), 'D81EA8': ('Huawei', 'router'),
    'D81EDD': ('Oppo', 'phone'), 'D81F12': ('Tuya', 'iot'), 'D820A2': ('Huawei', 'router'), 'D82332': ('Espressif', 'iot'), 'D824BD': ('Cisco', 'ap'), 'D82918': ('Huawei', 'router'),
    'D829F8': ('Huawei', 'router'), 'D83062': ('Apple', 'phone'), 'D8312C': ('ZTE', 'router'), 'D83134': ('Roku', 'tv'), 'D83139': ('ZTE', 'router'), 'D831CF': ('Samsung', 'phone'),
    'D83214': ('Tenda', 'router'), 'D832E3': ('Xiaomi', 'phone'), 'D8365F': ('Intelbras', 'router'), 'D83ADD': ('Raspberry Pi', 'iot'), 'D83BBF': ('Intel', 'pc'), 'D83BDA': ('Espressif', 'iot'),
    'D84008': ('Huawei', 'router'), 'D843AE': ('MSI', 'pc'), 'D84489': ('TP-Link', 'router'), 'D846CE': ('Apple', 'phone'), 'D84732': ('TP-Link', 'router'), 'D847BB': ('Huawei', 'router'),
    'D8490B': ('Huawei', 'router'), 'D8492F': ('Canon', 'printer'), 'D84A2B': ('ZTE', 'router'), 'D84C90': ('Apple', 'phone'), 'D84FB8': ('LG', 'tv'), 'D850E6': ('ASUSTek', 'pc'),
    'D853AD': ('Cisco', 'ap'), 'D853BC': ('Lenovo', 'pc'), 'D85437': ('Huawei', 'router'), 'D854F2': ('Huawei', 'router'), 'D85575': ('Samsung', 'phone'), 'D855A3': ('ZTE', 'router'),
    'D857EF': ('Samsung', 'phone'), 'D85982': ('Huawei', 'router'), 'D85B2A': ('Samsung', 'phone'), 'D85CFE': ('HP', 'pc'), 'D85D4C': ('TP-Link', 'router'), 'D860C5': ('Oppo', 'phone'),
    'D860E6': ('ZTE', 'router'), 'D862CA': ('Cisco', 'ap'), 'D8630D': ('Motorola', 'phone'), 'D86375': ('Xiaomi', 'phone'), 'D867D3': ('Huawei', 'router'), 'D867D9': ('Cisco', 'ap'),
    'D86852': ('Huawei', 'router'), 'D868A0': ('Samsung', 'phone'), 'D868C3': ('Samsung', 'phone'), 'D86B83': ('Nintendo', 'console'), 'D86BF7': ('Nintendo', 'console'), 'D86BFC': ('ZTE', 'router'),
    'D86C63': ('Google', 'phone'), 'D86D17': ('Huawei', 'router'), 'D87154': ('Samsung', 'phone'), 'D87157': ('Lenovo', 'pc'), 'D87475': ('Apple', 'phone'), 'D87495': ('ZTE', 'router'),
    'D874DF': ('Huawei', 'router'), 'D876AE': ('Huawei', 'router'), 'D8778B': ('Intelbras', 'router'), 'D880DC': ('Huawei', 'router'), 'D8855E': ('ZTE', 'router'), 'D885AC': ('Espressif', 'iot'),
    'D88863': ('Huawei', 'router'), 'D88ADC': ('Huawei', 'router'), 'D88C73': ('ZTE', 'router'), 'D88C79': ('Google', 'phone'), 'D88F76': ('Apple', 'phone'), 'D890E8': ('Samsung', 'phone'),
    'D89333': ('Huawei', 'router'), 'D893D4': ('Xiaomi', 'phone'), 'D89403': ('HP', 'pc'), 'D89695': ('Apple', 'phone'), 'D89A0D': ('ZTE', 'router'), 'D89B3B': ('Huawei', 'router'),
    'D89D13': ('Samsung', 'phone'), 'D89D67': ('HP', 'pc'), 'D89E3F': ('Apple', 'phone'), 'D89E61': ('Huawei', 'router'), 'D89EF3': ('Dell', 'pc'), 'D8A01D': ('Espressif', 'iot'),
    'D8A0E8': ('ZTE', 'router'), 'D8A25E': ('Apple', 'phone'), 'D8A35C': ('Samsung', 'phone'), 'D8A491': ('Huawei', 'router'), 'D8A8C8': ('ZTE', 'router'), 'D8B053': ('Xiaomi', 'phone'),
    'D8B190': ('Cisco', 'ap'), 'D8B1DE': ('HP', 'pc'), 'D8B249': ('Huawei', 'router'), 'D8B2AA': ('ZTE', 'router'), 'D8B370': ('Ubiquiti', 'ap'), 'D8BB2C': ('Apple', 'phone'),
    'D8BBC1': ('MSI', 'pc'), 'D8BC38': ('Espressif', 'iot'), 'D8BE1F': ('Apple', 'phone'), 'D8BE65': ('Amazon', 'tv'), 'D8BF42': ('Intel', 'pc'), 'D8BFC0': ('Espressif', 'iot'),
    'D8C262': ('Ubiquiti', 'ap'), 'D8C4E9': ('Samsung', 'phone'), 'D8C771': ('Huawei', 'router'), 'D8C7C8': ('HP', 'pc'), 'D8C80C': ('Tuya', 'iot'), 'D8C960': ('Huawei', 'router'),
    'D8CB8A': ('MSI', 'pc'), 'D8CC98': ('Huawei', 'router'), 'D8CE3A': ('Xiaomi', 'phone'), 'D8CF9C': ('Apple', 'phone'), 'D8CFBF': ('Motorola', 'phone'), 'D8D090': ('Dell', 'pc'),
    'D8D1CB': ('Apple', 'phone'), 'D8D385': ('HP', 'pc'), 'D8D43C': ('Sony', 'tv'), 'D8D668': ('Tuya', 'iot'), 'D8DAF1': ('Huawei', 'router'), 'D8DC40': ('Apple', 'phone'),
    'D8DE3A': ('Apple', 'phone'), 'D8E0E1': ('Samsung', 'phone'), 'D8E2DF': ('Microsoft', 'pc'), 'D8E374': ('Xiaomi', 'phone'), 'D8E593': ('Apple', 'phone'), 'D8E844': ('ZTE', 'router'),
    'D8EB46': ('Google', 'phone'), 'D8EBA7': ('Huawei', 'router'), 'D8EDA8': ('Xiaomi', 'phone'), 'D8EF42': ('Huawei', 'router'), 'D8F12E': ('TP-Link', 'router'), 'D8F15B': ('Espressif', 'iot'),
    'D8F2CA': ('Intel', 'pc'), 'D8F883': ('Intel', 'pc'), 'D8FBD6': ('Amazon', 'tv'), 'D8FC92': ('Tuya', 'iot'), 'D8FC93': ('Intel', 'pc'), 'D8FEE3': ('D-Link', 'router'),
    'DC0077': ('TP-Link', 'router'), 'DC028E': ('ZTE', 'router'), 'DC0539': ('Cisco', 'ap'), 'DC0675': ('Espressif', 'iot'), 'DC07F8': ('Hikvision', 'camera'), 'DC080F': ('Apple', 'phone'),
    'DC094C': ('Huawei', 'router'), 'DC0A69': ('Espressif', 'iot'), 'DC0B09': ('Cisco', 'ap'), 'DC0B34': ('LG', 'tv'), 'DC0C5C': ('Apple', 'phone'), 'DC1057': ('Apple', 'phone'),
    'DC121D': ('Huawei', 'router'), 'DC16B2': ('Huawei', 'router'), 'DC1BA1': ('Intel', 'pc'), 'DC1ED5': ('Espressif', 'iot'), 'DC2148': ('Intel', 'pc'), 'DC215C': ('Intel', 'pc'),
    'DC21E2': ('Huawei', 'router'), 'DC2727': ('Huawei', 'router'), 'DC2B2A': ('Apple', 'phone'), 'DC2B61': ('Apple', 'phone'), 'DC2D3C': ('Huawei', 'router'), 'DC3052': ('ZTE', 'router'),
    'DC3297': ('Xiaomi', 'phone'), 'DC333D': ('Huawei', 'router'), 'DC3642': ('ZTE', 'router'), 'DC3714': ('Apple', 'phone'), 'DC3979': ('Cisco', 'ap'), 'DC3A5E': ('Roku', 'tv'),
    'DC415F': ('Apple', 'phone'), 'DC41A9': ('Intel', 'pc'), 'DC42C8': ('Huawei', 'router'), 'DC44B6': ('Samsung', 'phone'), 'DC4546': ('Intel', 'pc'), 'DC45B8': ('Apple', 'phone'),
    'DC4628': ('Intel', 'pc'), 'DC4A3E': ('HP', 'pc'), 'DC4A9ED': ('Happiest Baby', 'iot'), 'DC4F22': ('Espressif', 'iot'), 'DC5193': ('ZTE', 'router'), 'DC5285': ('Apple', 'phone'),
    'DC5360': ('Intel', 'pc'), 'DC5392': ('Apple', 'phone'), 'DC5475': ('Espressif', 'iot'), 'DC54D7': ('Amazon', 'tv'), 'DC5583': ('Oppo', 'phone'), 'DC55B1': ('Espressif', 'iot'),
    'DC56E7': ('Apple', 'phone'), 'DC5D89': ('Cisco', 'ap'), 'DC6180': ('Huawei', 'router'), 'DC621F': ('Huawei', 'router'), 'DC6279': ('TP-Link', 'router'), 'DC6672': ('Samsung', 'phone'),
    'DC680C': ('HP', 'pc'), 'DC6880': ('ZTE', 'router'), 'DC68EB': ('Nintendo', 'console'), 'DC69E2': ('Samsung', 'phone'), 'DC6AE7': ('Xiaomi', 'phone'), 'DC6B1B': ('Huawei', 'router'),
    'DC6DBC': ('Apple', 'phone'), 'DC6DCD': ('Oppo', 'phone'), 'DC7137': ('ZTE', 'router'), 'DC7144': ('Samsung', 'phone'), 'DC7196': ('Intel', 'pc'), 'DC71D0': ('Apple', 'phone'),
    'DC729B': ('Huawei', 'router'), 'DC7385': ('Huawei', 'router'), 'DC74A8': ('Samsung', 'phone'), 'DC774C': ('Cisco', 'ap'), 'DC7794': ('Huawei', 'router'), 'DC7B94': ('Cisco', 'ap'),
    'DC7E1D': ('Huawei', 'router'), 'DC7EF5': ('Huawei', 'router'), 'DC8084': ('Apple', 'phone'), 'DC83BF': ('Epson', 'printer'), 'DC868D': ('Huawei', 'router'), 'DC86D8': ('Apple', 'phone'),
    'DC87F8': ('Samsung', 'phone'), 'DC8983': ('Samsung', 'phone'), 'DC8B28': ('Intel', 'pc'), 'DC8C37': ('Cisco', 'ap'), 'DC8E6D': ('Huawei', 'router'), 'DC9009': ('Intel', 'pc'),
    'DC9088': ('Huawei', 'router'), 'DC9166': ('Huawei', 'router'), 'DC91BF': ('Amazon', 'tv'), 'DC9396': ('Apple', 'phone'), 'DC9566': ('Apple', 'phone'), 'DC97BA': ('Intel', 'pc'),
    'DC9840': ('Microsoft', 'pc'), 'DC9914': ('Huawei', 'router'), 'DC9B9C': ('Apple', 'phone'), 'DC9C99': ('Huawei', 'router'), 'DC9DED': ('Samsung', 'phone'), 'DC9E8F': ('Apple', 'phone'),
    'DC9FDB': ('Ubiquiti', 'ap'), 'DCA0D0': ('Amazon', 'tv'), 'DCA4CA': ('Apple', 'phone'), 'DCA5F4': ('Cisco', 'ap'), 'DCA632': ('Raspberry Pi', 'iot'), 'DCA782': ('Huawei', 'router'),
    'DCA904': ('Apple', 'phone'), 'DCA956': ('Oppo', 'phone'), 'DCA971': ('Intel', 'pc'), 'DCAB39': ('Cisco', 'ap'), 'DCB4C4': ('Microsoft', 'pc'), 'DCB4CA': ('Oppo', 'phone'),
    'DCB4D9': ('Espressif', 'iot'), 'DCB54F': ('Apple', 'phone'), 'DCB72E': ('Xiaomi', 'phone'), 'DCB7AC': ('HP', 'pc'), 'DCB87D': ('HP', 'pc'), 'DCBBFA': ('Cisco', 'ap'),
    'DCBFE9': ('Motorola', 'phone'), 'DCC2C9': ('Canon', 'printer'), 'DCC49C': ('Samsung', 'phone'), 'DCC64B': ('Huawei', 'router'), 'DCCCE6': ('Samsung', 'phone'), 'DCCD18': ('Nintendo', 'console'),
    'DCCD2F': ('Epson', 'printer'), 'DCCEC1': ('Cisco', 'ap'), 'DCCF96': ('Samsung', 'phone'), 'DCD26A': ('Hikvision', 'camera'), 'DCD2FC': ('Huawei', 'router'), 'DCD2FD': ('Huawei', 'router'),
    'DCD3A2': ('Apple', 'phone'), 'DCD444': ('Huawei', 'router'), 'DCD7A0': ('Huawei', 'router'), 'DCD83B': ('Cisco', 'ap'), 'DCD916': ('Huawei', 'router'), 'DCDA0C': ('Espressif', 'iot'),
    'DCDB27': ('Huawei', 'router'), 'DCDCE2': ('Samsung', 'phone'), 'DCDFD6': ('ZTE', 'router'), 'DCE541': ('Apple', 'phone'), 'DCE55B': ('Google', 'phone'), 'DCE5D8': ('ZTE', 'router'),
    'DCEAD8': ('Cisco', 'ap'), 'DCEAE7': ('D-Link', 'router'), 'DCEB4D': ('Motorola', 'phone'), 'DCEB94': ('Cisco', 'ap'), 'DCED83': ('Xiaomi', 'phone'), 'DCEE06': ('Huawei', 'router'),
    'DCEF09': ('Netgear', 'router'), 'DCEF80': ('Huawei', 'router'), 'DCF401': ('Dell', 'pc'), 'DCF4CA': ('Apple', 'phone'), 'DCF719': ('Cisco', 'ap'), 'DCF756': ('Samsung', 'phone'),
    'DCF8B9': ('ZTE', 'router'), 'DCFB48': ('Intel', 'pc'), 'DCFE18': ('TP-Link', 'router'), 'E00084': ('Huawei', 'router'), 'E0036B': ('Samsung', 'phone'), 'E005C5': ('TP-Link', 'router'),
    'E00630': ('Huawei', 'router'), 'E0071B': ('HP', 'pc'), 'E00C7F': ('Nintendo', 'console'), 'E00CE5': ('Huawei', 'router'), 'E00DEE': ('Huawei', 'router'), 'E00EDA': ('Cisco', 'ap'),
    'E0150B': ('Huawei', 'router'), 'E0191D': ('Huawei', 'router'), 'E01954': ('ZTE', 'router'), 'E01ADF': ('Google', 'phone'), 'E01CFC': ('D-Link', 'router'), 'E01F6A': ('Huawei', 'router'),
    'E01F88': ('Xiaomi', 'phone'), 'E01FFC': ('Motorola', 'phone'), 'E0247F': ('Huawei', 'router'), 'E02481': ('Huawei', 'router'), 'E02611': ('Apple', 'phone'), 'E0280A': ('TP-Link', 'router'),
    'E02861': ('Huawei', 'router'), 'E02A66': ('Cisco', 'ap'), 'E02B96': ('Apple', 'phone'), 'E02BE9': ('Intel', 'pc'), 'E02CB2': ('Lenovo', 'pc'), 'E02E0B': ('Intel', 'pc'),
    'E02E3F': ('Huawei', 'router'), 'E02EFE': ('Dahua', 'camera'), 'E02F6D': ('Cisco', 'ap'), 'E0338E': ('Apple', 'phone'), 'E03676': ('Huawei', 'router'), 'E0383F': ('ZTE', 'router'),
    'E038B0': ('Cisco', 'ap'), 'E03AAA': ('Intel', 'pc'), 'E03F49': ('ASUSTek', 'pc'), 'E04007': ('Huawei', 'router'), 'E04027': ('Huawei', 'router'), 'E04102': ('ZTE', 'router'),
    'E04123': ('Huawei', 'router'), 'E0426D': ('Oppo', 'phone'), 'E0469A': ('Netgear', 'router'), 'E046EE': ('Netgear', 'router'), 'E04BA6': ('Huawei', 'router'), 'E04C12': ('Realme', 'phone'),
    'E04E5D': ('Huawei', 'router'), 'E0508B': ('Dahua', 'camera'), 'E0553D': ('Cisco', 'ap'), 'E05A1B': ('Espressif', 'iot'), 'E05F45': ('Apple', 'phone'), 'E05FB9': ('Cisco', 'ap'),
    'E06267': ('Xiaomi', 'phone'), 'E063DA': ('Ubiquiti', 'ap'), 'E063E5': ('Sony', 'tv'), 'E06678': ('Apple', 'phone'), 'E069BA': ('Cisco', 'ap'), 'E06CC5': ('Huawei', 'router'),
    'E06D17': ('Apple', 'phone'), 'E07256': ('Intel', 'pc'), 'E072A1': ('Espressif', 'iot'), 'E0757D': ('Motorola', 'phone'), 'E07726': ('Huawei', 'router'), 'E07C13': ('ZTE', 'router'),
    'E0806B': ('Xiaomi', 'phone'), 'E0897E': ('Apple', 'phone'), 'E0899D': ('Cisco', 'ap'), 'E08C3C': ('Cisco', 'ap'), 'E08CFE': ('Espressif', 'iot'), 'E08E3C': ('ZTE', 'router'),
    'E08F4C': ('Intel', 'pc'), 'E091F5': ('Netgear', 'router'), 'E0925C': ('Apple', 'phone'), 'E09467': ('Intel', 'pc'), 'E09796': ('Huawei', 'router'), 'E09806': ('Espressif', 'iot'),
    'E09861': ('Motorola', 'phone'), 'E09971': ('Samsung', 'phone'), 'E09D13': ('Samsung', 'phone'), 'E09D1E': ('ZTE', 'router'), 'E09D31': ('Intel', 'pc'), 'E0A1CE': ('ZTE', 'router'),
    'E0A366': ('Motorola', 'phone'), 'E0A3AC': ('Huawei', 'router'), 'E0A447': ('ZTE', 'router'), 'E0AA96': ('Samsung', 'phone'), 'E0ACCB': ('Apple', 'phone'), 'E0ACF1': ('Cisco', 'ap'),
    'E0AD9B': ('Huawei', 'router'), 'E0AEA2': ('Huawei', 'router'), 'E0B52D': ('Apple', 'phone'), 'E0B55F': ('Apple', 'phone'), 'E0B655': ('Xiaomi', 'phone'), 'E0B668': ('ZTE', 'router'),
    'E0B9BA': ('Apple', 'phone'), 'E0BA78': ('Apple', 'phone'), 'E0BAAD': ('Hikvision', 'camera'), 'E0BB9E': ('Epson', 'printer'), 'E0BDA0': ('Apple', 'phone'), 'E0BFB2': ('Apple', 'phone'),
    'E0C0B4': ('Huawei', 'router'), 'E0C250': ('Netgear', 'router'), 'E0C264': ('Intel', 'pc'), 'E0C29E': ('ZTE', 'router'), 'E0C377': ('Samsung', 'phone'), 'E0C3EA': ('Apple', 'phone'),
    'E0C3F3': ('ZTE', 'router'), 'E0C767': ('Apple', 'phone'), 'E0C7DB': ('Espressif', 'iot'), 'E0C932': ('Intel', 'pc'), 'E0C97A': ('Apple', 'phone'), 'E0CA3C': ('Hikvision', 'camera'),
    'E0CB1D': ('Amazon', 'tv'), 'E0CB4E': ('ASUSTek', 'pc'), 'E0CBBC': ('Cisco', 'ap'), 'E0CBEE': ('Samsung', 'phone'), 'E0CC7A': ('Huawei', 'router'), 'E0CCF8': ('Xiaomi', 'phone'),
    'E0CDB8': ('Huawei', 'router'), 'E0D045': ('Intel', 'pc'), 'E0D083': ('Samsung', 'phone'), 'E0D173': ('Cisco', 'ap'), 'E0D362': ('TP-Link', 'router'), 'E0D3B4': ('Cisco', 'ap'),
    'E0D462': ('Huawei', 'router'), 'E0D464': ('Intel', 'pc'), 'E0D491': ('Cisco', 'ap'), 'E0D4E8': ('Intel', 'pc'), 'E0D55D': ('Intel', 'pc'), 'E0D848': ('Dell', 'pc'),
    'E0DA90': ('Huawei', 'router'), 'E0DAD7': ('ZTE', 'router'), 'E0DB10': ('Samsung', 'phone'), 'E0DB55': ('Dell', 'pc'), 'E0DCFF': ('Xiaomi', 'phone'), 'E0DD4B': ('Microsoft', 'pc'),
    'E0DF13': ('Hikvision', 'camera'), 'E0E0FC': ('Huawei', 'router'), 'E0E258': ('Intel', 'pc'), 'E0E2E6': ('Espressif', 'iot'), 'E0E37C': ('Huawei', 'router'), 'E0E751': ('Nintendo', 'console'),
    'E0EB40': ('Apple', 'phone'), 'E0EFBF': ('Nintendo', 'console'), 'E0F330': ('Huawei', 'router'), 'E0F442': ('Huawei', 'router'), 'E0F5C6': ('Apple', 'phone'), 'E0F6B5': ('Nintendo', 'console'),
    'E0F728': ('Amazon', 'tv'), 'E0F847': ('Apple', 'phone'), 'E4013B': ('Apple', 'phone'), 'E4029B': ('Intel', 'pc'), 'E406E0': ('Huawei', 'router'), 'E4072B': ('Huawei', 'router'),
    'E407B4': ('Huawei', 'router'), 'E40A16': ('Huawei', 'router'), 'E40CFD': ('Oppo', 'phone'), 'E40D36': ('Intel', 'pc'), 'E40EEE': ('Huawei', 'router'), 'E41088': ('Samsung', 'phone'),
    'E4115B': ('HP', 'pc'), 'E4121D': ('Samsung', 'phone'), 'E4135C': ('Cisco', 'ap'), 'E419C1': ('Huawei', 'router'), 'E41B43': ('Xiaomi', 'phone'), 'E41F7B': ('Cisco', 'ap'),
    'E41FD5': ('Intel', 'pc'), 'E42224': ('Motorola', 'phone'), 'E4246C': ('Dahua', 'camera'), 'E425E7': ('Apple', 'phone'), 'E4268B': ('Huawei', 'router'), 'E426D5': ('Motorola', 'phone'),
    'E42AAC': ('Microsoft', 'pc'), 'E42B34': ('Apple', 'phone'), 'E42F37': ('Apple', 'phone'), 'E432CB': ('Samsung', 'phone'), 'E433AE': ('Oppo', 'phone'), 'E43493': ('Huawei', 'router'),
    'E435C8': ('Huawei', 'router'), 'E4379F': ('Cisco', 'ap'), 'E4387E': ('Cisco', 'ap'), 'E43883': ('Ubiquiti', 'ap'), 'E43A85': ('Cisco', 'ap'), 'E43EC6': ('Huawei', 'router'),
    'E44097': ('Oppo', 'phone'), 'E440E2': ('Samsung', 'phone'), 'E44122': ('OnePlus', 'phone'), 'E442A6': ('Intel', 'pc'), 'E4434B': ('Dell', 'pc'), 'E44389': ('Apple', 'phone'),
    'E443CF': ('TP-Link', 'router'), 'E44519': ('Xiaomi', 'phone'), 'E446DA': ('Xiaomi', 'phone'), 'E44790': ('Oppo', 'phone'), 'E447B3': ('ZTE', 'router'), 'E448C7': ('Cisco', 'ap'),
    'E44AE0': ('Intel', 'pc'), 'E44E12': ('ZTE', 'router'), 'E44E2D': ('Cisco', 'ap'), 'E450EB': ('Apple', 'phone'), 'E45341': ('Apple', 'phone'), 'E454E5': ('Huawei', 'router'),
    'E454E8': ('Dell', 'pc'), 'E455A8': ('Cisco', 'ap'), 'E458B8': ('Samsung', 'phone'), 'E458E7': ('Samsung', 'phone'), 'E45BB3': ('ZTE', 'router'), 'E45D75': ('Samsung', 'phone'),
    'E45E1B': ('Google', 'phone'), 'E45E37': ('Intel', 'pc'), 'E45F01': ('Raspberry Pi', 'iot'), 'E46017': ('Intel', 'pc'), 'E4604D': ('ZTE', 'router'), 'E462C4': ('Cisco', 'ap'),
    'E465B8': ('Espressif', 'iot'), 'E466AB': ('ZTE', 'router'), 'E468A3': ('Huawei', 'router'), 'E46A35': ('Realme', 'phone'), 'E46F13': ('D-Link', 'router'), 'E47010': ('Apple', 'phone'),
    'E470B8': ('Intel', 'pc'), 'E472E2': ('Huawei', 'router'), 'E47319': ('Huawei', 'router'), 'E47684': ('Apple', 'phone'), 'E47723': ('ZTE', 'router'), 'E47727': ('Huawei', 'router'),
    'E47CF9': ('Samsung', 'phone'), 'E47DBD': ('Samsung', 'phone'), 'E47E66': ('Huawei', 'router'), 'E47E9A': ('ZTE', 'router'), 'E47F3C': ('ZTE', 'router'), 'E48210': ('Huawei', 'router'),
    'E48326': ('Huawei', 'router'), 'E484D3': ('Xiaomi', 'phone'), 'E489CA': ('Cisco', 'ap'), 'E48B7F': ('Apple', 'phone'), 'E48C73': ('Realme', 'phone'), 'E48EC5': ('Huawei', 'router'),
    'E48F1D': ('Huawei', 'router'), 'E4902A': ('Huawei', 'router'), 'E4907E': ('Motorola', 'phone'), 'E490FD': ('Apple', 'phone'), 'E49282': ('Samsung', 'phone'), 'E492FB': ('Samsung', 'phone'),
    'E4936A': ('Oppo', 'phone'), 'E498D1': ('Microsoft', 'pc'), 'E498D6': ('Apple', 'phone'), 'E4995F': ('Huawei', 'router'), 'E49A79': ('Apple', 'phone'), 'E49ADC': ('Apple', 'phone'),
    'E49C67': ('Apple', 'phone'), 'E49F7D': ('Samsung', 'phone'), 'E4A41C': ('Cisco', 'ap'), 'E4A430': ('Samsung', 'phone'), 'E4A471': ('Intel', 'pc'), 'E4A7A0': ('Intel', 'pc'),
    'E4A7C5': ('Huawei', 'router'), 'E4A7D0': ('Huawei', 'router'), 'E4A8B6': ('Huawei', 'router'), 'E4AA5D': ('Cisco', 'ap'), 'E4AAE4': ('Xiaomi', 'phone'), 'E4AEE4': ('Tuya', 'iot'),
    'E4B021': ('Samsung', 'phone'), 'E4B063': ('Espressif', 'iot'), 'E4B107': ('Huawei', 'router'), 'E4B16C': ('Apple', 'phone'), 'E4B224': ('Huawei', 'router'), 'E4B2FB': ('Apple', 'phone'),
    'E4B318': ('Intel', 'pc'), 'E4B323': ('Espressif', 'iot'), 'E4B503': ('Realme', 'phone'), 'E4B555': ('Huawei', 'router'), 'E4B97A': ('Dell', 'pc'), 'E4BCAA': ('Xiaomi', 'phone'),
    'E4BD4B': ('ZTE', 'router'), 'E4BEFB': ('Huawei', 'router'), 'E4C0FE': ('Apple', 'phone'), 'E4C1D8': ('Huawei', 'router'), 'E4C2D1': ('Huawei', 'router'), 'E4C32A': ('TP-Link', 'router'),
    'E4C483': ('Oppo', 'phone'), 'E4C63D': ('Apple', 'phone'), 'E4C722': ('Cisco', 'ap'), 'E4C767': ('Intel', 'pc'), 'E4CA12': ('ZTE', 'router'), 'E4CDA7': ('ZTE', 'router'),
    'E4CE8F': ('Apple', 'phone'), 'E4D332': ('TP-Link', 'router'), 'E4D373': ('Huawei', 'router'), 'E4D398': ('Xiaomi', 'phone'), 'E4D3F1': ('Cisco', 'ap'), 'E4D58B': ('Hikvision', 'camera'),
    'E4DB52': ('Huawei', 'router'), 'E4DB6D': ('Xiaomi', 'phone'), 'E4DC43': ('Huawei', 'router'), 'E4DCCC': ('Huawei', 'router'), 'E4DE40': ('HP', 'pc'), 'E4E0A6': ('Apple', 'phone'),
    'E4E0C5': ('Samsung', 'phone'), 'E4E26C': ('Oppo', 'phone'), 'E4E4AB': ('Apple', 'phone'), 'E4E749': ('HP', 'pc'), 'E4ECE8': ('Samsung', 'phone'), 'E4F004': ('Dell', 'pc'),
    'E4F042': ('Google', 'phone'), 'E4F3C4': ('Samsung', 'phone'), 'E4F4C6': ('Netgear', 'router'), 'E4F89C': ('Intel', 'pc'), 'E4F8EF': ('Samsung', 'phone'), 'E4FAC4': ('TP-Link', 'router'),
    'E4FADE': ('Microsoft', 'pc'), 'E4FAED': ('Samsung', 'phone'), 'E4FAFD': ('Intel', 'pc'), 'E4FB1E': ('Microsoft', 'pc'), 'E4FB5D': ('Huawei', 'router'), 'E4FD45': ('Intel', 'pc'),
    'E4FDA1': ('Huawei', 'router'), 'E4FE43': ('Xiaomi', 'phone'), 'E4FED4': ('Microsoft', 'pc'), 'E8039A': ('Samsung', 'phone'), 'E8040B': ('Apple', 'phone'), 'E80462': ('Cisco', 'ap'),
    'E80688': ('Apple', 'phone'), 'E80690': ('Espressif', 'iot'), 'E8088B': ('Huawei', 'router'), 'E808AF': ('ZTE', 'router'), 'E80AB9': ('Cisco', 'ap'), 'E81098': ('HP', 'pc'),
    'E81132': ('Samsung', 'phone'), 'E8136E': ('Huawei', 'router'), 'E81CA5': ('HP', 'pc'), 'E81CD8': ('Apple', 'phone'), 'E81E92': ('Huawei', 'router'), 'E82689': ('HP', 'pc'),
    'E8288D': ('Huawei', 'router'), 'E82AEA': ('Intel', 'pc'), 'E82BC5': ('Huawei', 'router'), 'E831CD': ('Espressif', 'iot'), 'E83617': ('Apple', 'phone'), 'E83935': ('HP', 'pc'),
    'E83A12': ('Samsung', 'phone'), 'E83DC1': ('Espressif', 'iot'), 'E83F67': ('Huawei', 'router'), 'E84040': ('Cisco', 'ap'), 'E84368': ('ZTE', 'router'), 'E848B8': ('TP-Link', 'router'),
    'E84A54': ('Xiaomi', 'phone'), 'E84A78': ('Apple', 'phone'), 'E84C4A': ('Amazon', 'tv'), 'E84D74': ('Huawei', 'router'), 'E84DD0': ('Huawei', 'router'), 'E84E84': ('Samsung', 'phone'),
    'E84EBA': ('Google', 'phone'), 'E84ECE': ('Nintendo', 'console'), 'E84FA7': ('Huawei', 'router'), 'E8508B': ('Samsung', 'phone'), 'E85497': ('Samsung', 'phone'), 'E8567A': ('ZTE', 'router'),
    'E85A8B': ('Xiaomi', 'phone'), 'E85B5B': ('LG', 'tv'), 'E85C0A': ('Cisco', 'ap'), 'E85F02': ('Apple', 'phone'), 'E85FB4': ('Xiaomi', 'phone'), 'E862BE': ('Intel', 'pc'),
    'E86301': ('Tenda', 'router'), 'E86549': ('Cisco', 'ap'), 'E8655F': ('Dell', 'pc'), 'E865D4': ('Tenda', 'router'), 'E86819': ('Huawei', 'router'), 'E868B1': ('Oppo', 'phone'),
    'E868E7': ('Espressif', 'iot'), 'E86BEA': ('Espressif', 'iot'), 'E86DCB': ('Samsung', 'phone'), 'E86DE9': ('Huawei', 'router'), 'E86E3A': ('Sony', 'tv'), 'E86E44': ('ZTE', 'router'),
    'E87865': ('Apple', 'phone'), 'E879A3': ('Cisco', 'ap'), 'E87E1C': ('Huawei', 'router'), 'E87EEF': ('Xiaomi', 'phone'), 'E87F6B': ('Samsung', 'phone'), 'E87F95': ('Apple', 'phone'),
    'E8802E': ('Apple', 'phone'), 'E880E7': ('Huawei', 'router'), 'E88152': ('Apple', 'phone'), 'E88175': ('ZTE', 'router'), 'E884A5': ('Intel', 'pc'), 'E884C6': ('Huawei', 'router'),
    'E8854B': ('Apple', 'phone'), 'E88843': ('Xiaomi', 'phone'), 'E88D28': ('Apple', 'phone'), 'E89120': ('Motorola', 'phone'), 'E892A4': ('LG', 'tv'), 'E89309': ('Samsung', 'phone'),
    'E894F6': ('TP-Link', 'router'), 'E89847': ('Xiaomi', 'phone'), 'E898EE': ('Apple', 'phone'), 'E89C25': ('ASUSTek', 'pc'), 'E89F6D': ('Espressif', 'iot'), 'E8A0CD': ('Nintendo', 'console'),
    'E8A0ED': ('Hikvision', 'camera'), 'E8A1F8': ('ZTE', 'router'), 'E8A34E': ('Huawei', 'router'), 'E8A660': ('Huawei', 'router'), 'E8A6CA': ('Huawei', 'router'), 'E8A72F': ('Microsoft', 'pc'),
    'E8A730': ('Apple', 'phone'), 'E8AACB': ('Samsung', 'phone'), 'E8ABF3': ('Huawei', 'router'), 'E8AC23': ('Huawei', 'router'), 'E8ACAD': ('ZTE', 'router'), 'E8B0C5': ('Intel', 'pc'),
    'E8B1FC': ('Intel', 'pc'), 'E8B265': ('Dell', 'pc'), 'E8B2AC': ('Apple', 'phone'), 'E8B4C8': ('Samsung', 'phone'), 'E8B541': ('ZTE', 'router'), 'E8B5D0': ('Dell', 'pc'),
    'E8B748': ('Cisco', 'ap'), 'E8BA17': ('Xiaomi', 'phone'), 'E8BA70': ('Cisco', 'ap'), 'E8BBA8': ('Oppo', 'phone'), 'E8BCE4': ('Cisco', 'ap'), 'E8BDD1': ('Huawei', 'router'),
    'E8BFB8': ('Intel', 'pc'), 'E8BFE1': ('Intel', 'pc'), 'E8C1D7': ('Philips', 'tv'), 'E8C386': ('Apple', 'phone'), 'E8C3C5': ('Huawei', 'router'), 'E8C829': ('Intel', 'pc'),
    'E8C913': ('Samsung', 'phone'), 'E8CC18': ('D-Link', 'router'), 'E8CD2D': ('Huawei', 'router'), 'E8CF83': ('Dell', 'pc'), 'E8D322': ('Cisco', 'ap'), 'E8D52B': ('Google', 'phone'),
    'E8D765': ('Huawei', 'router'), 'E8D775': ('Huawei', 'router'), 'E8D87E': ('Amazon', 'tv'), 'E8DA20': ('Nintendo', 'console'), 'E8DA3E': ('Huawei', 'router'), 'E8DB84': ('Espressif', 'iot'),
    'E8DC6C': ('Cisco', 'ap'), 'E8DE27': ('TP-Link', 'router'), 'E8E5D6': ('Samsung', 'phone'), 'E8E7C3': ('ZTE', 'router'), 'E8EA34': ('Huawei', 'router'), 'E8EA4D': ('Huawei', 'router'),
    'E8EB34': ('Cisco', 'ap'), 'E8EDBD': ('Espressif', 'iot'), 'E8EDF3': ('Cisco', 'ap'), 'E8F085': ('Huawei', 'router'), 'E8F408': ('Intel', 'pc'), 'E8F60A': ('Espressif', 'iot'),
    'E8F654': ('Huawei', 'router'), 'E8F673': ('Microsoft', 'pc'), 'E8F724': ('HP', 'pc'), 'E8F72F': ('Huawei', 'router'), 'E8F791': ('Xiaomi', 'phone'), 'E8F9D4': ('Huawei', 'router'),
    'E8FA23': ('Huawei', 'router'), 'E8FB99': ('Espressif', 'iot'), 'E8FBE9': ('Apple', 'phone'), 'E8FCAF': ('Netgear', 'router'), 'E8FD35': ('Huawei', 'router'), 'E8FEBE': ('Apple', 'phone'),
    'E8FF98': ('Huawei', 'router'), 'E8FFF4': ('Apple', 'phone'), 'EC01D5': ('Cisco', 'ap'), 'EC01EE': ('Oppo', 'phone'), 'EC0273': ('HP', 'pc'), 'EC086B': ('TP-Link', 'router'),
    'EC08E5': ('Motorola', 'phone'), 'EC0D51': ('Apple', 'phone'), 'EC0DE4': ('Amazon', 'tv'), 'EC1055': ('Xiaomi', 'phone'), 'EC107B': ('Samsung', 'phone'), 'EC172F': ('TP-Link', 'router'),
    'EC192E': ('Cisco', 'ap'), 'EC1A02': ('Huawei', 'router'), 'EC1B5F': ('HP', 'pc'), 'EC1D53': ('Huawei', 'router'), 'EC1D7F': ('ZTE', 'router'), 'EC1D8B': ('Cisco', 'ap'),
    'EC1F72': ('Samsung', 'phone'), 'EC2280': ('D-Link', 'router'), 'EC233D': ('Huawei', 'router'), 'EC237B': ('ZTE', 'router'), 'EC2651': ('Apple', 'phone'), 'EC26CA': ('TP-Link', 'router'),
    'EC28D3': ('Apple', 'phone'), 'EC2A72': ('Dell', 'pc'), 'EC2BEB': ('Amazon', 'tv'), 'EC2C0D': ('Apple', 'phone'), 'EC2C73': ('Apple', 'phone'), 'EC2CE2': ('Apple', 'phone'),
    'EC2F90': ('Oppo', 'phone'), 'EC3091': ('Cisco', 'ap'), 'EC30B3': ('Xiaomi', 'phone'), 'EC315F': ('Amazon', 'tv'), 'EC33CC': ('HP', 'pc'), 'EC3586': ('Apple', 'phone'),
    'EC388F': ('Huawei', 'router'), 'EC3A52': ('Huawei', 'router'), 'EC3CBB': ('Huawei', 'router'), 'EC4118': ('Xiaomi', 'phone'), 'EC42CC': ('Apple', 'phone'), 'EC4476': ('Cisco', 'ap'),
    'EC4654': ('Apple', 'phone'), 'EC4684': ('Microsoft', 'pc'), 'EC4C8C': ('Intel', 'pc'), 'EC4D3E': ('Xiaomi', 'phone'), 'EC4D47': ('Huawei', 'router'), 'EC50AA': ('HP', 'pc'),
    'EC51BC': ('Oppo', 'phone'), 'EC536F': ('Huawei', 'router'), 'EC551C': ('Huawei', 'router'), 'EC5623': ('Huawei', 'router'), 'EC59E7': ('Microsoft', 'pc'), 'EC5AA3': ('Huawei', 'router'),
    'EC6073': ('TP-Link', 'router'), 'EC6260': ('Espressif', 'iot'), 'EC63D7': ('Intel', 'pc'), 'EC64C9': ('Espressif', 'iot'), 'EC6794': ('HP', 'pc'), 'EC6CB5': ('ZTE', 'router'),
    'EC725B': ('ZTE', 'router'), 'EC7379': ('Apple', 'phone'), 'EC748C': ('Sony', 'tv'), 'EC750C': ('TP-Link', 'router'), 'EC753E': ('Huawei', 'router'), 'EC79C0': ('ZTE', 'router'),
    'EC7C2C': ('Huawei', 'router'), 'EC7CB6': ('Samsung', 'phone'), 'EC7CBA': ('HP', 'pc'), 'EC8150': ('Apple', 'phone'), 'EC8152': ('Huawei', 'router'), 'EC819C': ('Huawei', 'router'),
    'EC8263': ('ZTE', 'router'), 'EC8350': ('Microsoft', 'pc'), 'EC852F': ('Apple', 'phone'), 'EC877C': ('Huawei', 'router'), 'EC888F': ('TP-Link', 'router'), 'EC8892': ('Motorola', 'phone'),
    'EC8914': ('Huawei', 'router'), 'EC89F5': ('Lenovo', 'pc'), 'EC8A4C': ('ZTE', 'router'), 'EC8AC4': ('Amazon', 'tv'), 'EC8C9A': ('Huawei', 'router'), 'EC8E77': ('Intel', 'pc'),
    'EC8EB5': ('HP', 'pc'), 'EC90C1': ('Samsung', 'phone'), 'EC94CB': ('Espressif', 'iot'), 'EC97A2': ('Apple', 'phone'), 'EC97E0': ('Ezviz', 'camera'), 'EC9A74': ('HP', 'pc'),
    'EC9B75': ('Roku', 'tv'), 'EC9B8B': ('HP', 'pc'), 'EC9BF3': ('Samsung', 'phone'), 'ECA138': ('Amazon', 'tv'), 'ECA1CC': ('Cisco', 'ap'), 'ECA1D1': ('Huawei', 'router'),
    'ECA62F': ('Huawei', 'router'), 'ECA78D': ('Cisco', 'ap'), 'ECA907': ('Apple', 'phone'), 'ECA971': ('Hikvision', 'camera'), 'ECAA25': ('Samsung', 'phone'), 'ECAA8F': ('Huawei', 'router'),
    'ECADB8': ('Apple', 'phone'), 'ECADE0': ('D-Link', 'router'), 'ECB1D7': ('HP', 'pc'), 'ECB293': ('HP', 'pc'), 'ECB550': ('Samsung', 'phone'), 'ECB5FA': ('Philips', 'tv'),
    'ECB878': ('Huawei', 'router'), 'ECB931': ('TP-Link', 'router'), 'ECB9A5': ('Huawei', 'router'), 'ECBB78': ('Cisco', 'ap'), 'ECBD1D': ('Cisco', 'ap'), 'ECC018': ('Cisco', 'ap'),
    'ECC01B': ('Huawei', 'router'), 'ECC342': ('ZTE', 'router'), 'ECC3B0': ('ZTE', 'router'), 'ECC40D': ('Nintendo', 'console'), 'ECC5D2': ('Huawei', 'router'), 'ECC882': ('Cisco', 'ap'),
    'ECC89C': ('Hikvision', 'camera'), 'ECC9FF': ('Espressif', 'iot'), 'ECCB30': ('Huawei', 'router'), 'ECCE13': ('Cisco', 'ap'), 'ECCED7': ('Apple', 'phone'), 'ECD09F': ('Xiaomi', 'phone'),
    'ECD508': ('Apple', 'phone'), 'ECD61B': ('Espressif', 'iot'), 'ECDA3B': ('Espressif', 'iot'), 'ECDCAA': ('Apple', 'phone'), 'ECDD24': ('Cisco', 'ap'), 'ECE09B': ('Samsung', 'phone'),
    'ECE1A9': ('Cisco', 'ap'), 'ECE334': ('Espressif', 'iot'), 'ECE60E': ('Apple', 'phone'), 'ECE61D': ('Huawei', 'router'), 'ECE7A7': ('Intel', 'pc'), 'ECE9D2': ('Apple', 'phone'),
    'ECE9F5': ('Huawei', 'router'), 'ECEBB8': ('HP', 'pc'), 'ECED04': ('Intel', 'pc'), 'ECED73': ('Motorola', 'phone'), 'ECF0FE': ('ZTE', 'router'), 'ECF33C': ('Intel', 'pc'),
    'ECF342': ('Oppo', 'phone'), 'ECF40C': ('Cisco', 'ap'), 'ECF4BB': ('Dell', 'pc'), 'ECF8D0': ('Huawei', 'router'), 'ECFA5C': ('Xiaomi', 'phone'), 'ECFABC': ('Espressif', 'iot'),
    'ECFCC6': ('HP', 'pc'), 'ECFF3A': ('Apple', 'phone'), 'F003BC': ('Cisco', 'ap'), 'F004E1': ('Apple', 'phone'), 'F0051B': ('Samsung', 'phone'), 'F008D1': ('Espressif', 'iot'),
    'F008F1': ('Samsung', 'phone'), 'F0090D': ('TP-Link', 'router'), 'F00C51': ('ZTE', 'router'), 'F00FEC': ('Huawei', 'router'), 'F0161D': ('Espressif', 'iot'), 'F01898': ('Apple', 'phone'),
    'F01AA0': ('HP', 'pc'), 'F01B24': ('ZTE', 'router'), 'F01C13': ('LG', 'tv'), 'F01D2D': ('Cisco', 'ap'), 'F01DBC': ('Microsoft', 'pc'), 'F01FAF': ('Dell', 'pc'),
    'F01FC7': ('Apple', 'phone'), 'F020FF': ('Intel', 'pc'), 'F0210E': ('Huawei', 'router'), 'F02475': ('Apple', 'phone'), 'F024F9': ('Espressif', 'iot'), 'F02572': ('Cisco', 'ap'),
    'F0258E': ('Huawei', 'router'), 'F025B7': ('Samsung', 'phone'), 'F0272D': ('Amazon', 'tv'), 'F027A0': ('Apple', 'phone'), 'F02929': ('Cisco', 'ap'), 'F02E7A': ('Motorola', 'phone'),
    'F02F4B': ('Apple', 'phone'), 'F02F74': ('ASUSTek', 'pc'), 'F02F9E': ('Amazon', 'tv'), 'F02FA7': ('Huawei', 'router'), 'F02FBA': ('Apple', 'phone'), 'F033E5': ('Huawei', 'router'),
    'F037CF': ('Huawei', 'router'), 'F03965': ('Samsung', 'phone'), 'F03F95': ('Huawei', 'router'), 'F040D9': ('Apple', 'phone'), 'F0421C': ('Intel', 'pc'), 'F042F5': ('Huawei', 'router'),
    'F04347': ('Huawei', 'router'), 'F04A02': ('Cisco', 'ap'), 'F04DA2': ('Dell', 'pc'), 'F04F7C': ('Amazon', 'tv'), 'F0524D': ('Samsung', 'phone'), 'F05501': ('Huawei', 'router'),
    'F057A6': ('Intel', 'pc'), 'F05A09': ('Samsung', 'phone'), 'F05B7B': ('Samsung', 'phone'), 'F05C0E': ('Huawei', 'router'), 'F05C19': ('HP', 'pc'), 'F05C77': ('Google', 'phone'),
    'F05CD5': ('Apple', 'phone'), 'F05D88': ('Huawei', 'router'), 'F061C0': ('HP', 'pc'), 'F0625A': ('Realme', 'phone'), 'F063F9': ('Huawei', 'router'), 'F065AE': ('Samsung', 'phone'),
    'F06728': ('Oppo', 'phone'), 'F067B1': ('Samsung', 'phone'), 'F06BCA': ('Samsung', 'phone'), 'F06C5D': ('Xiaomi', 'phone'), 'F06D78': ('Oppo', 'phone'), 'F06E0B': ('Microsoft', 'pc'),
    'F0704F': ('Samsung', 'phone'), 'F0728C': ('Samsung', 'phone'), 'F072EA': ('Google', 'phone'), 'F074C1': ('Amazon', 'tv'), 'F0766F': ('Apple', 'phone'), 'F077C3': ('Intel', 'pc'),
    'F07807': ('Apple', 'phone'), 'F07816': ('Cisco', 'ap'), 'F07959': ('ASUSTek', 'pc'), 'F07960': ('Apple', 'phone'), 'F079E8': ('Oppo', 'phone'), 'F07A55': ('ZTE', 'router'),
    'F07D68': ('D-Link', 'router'), 'F07F06': ('Cisco', 'ap'), 'F08173': ('Amazon', 'tv'), 'F084C9': ('ZTE', 'router'), 'F08A76': ('Samsung', 'phone'), 'F0921C': ('HP', 'pc'),
    'F09838': ('Huawei', 'router'), 'F0989D': ('Apple', 'phone'), 'F099B6': ('Apple', 'phone'), 'F099BF': ('Apple', 'phone'), 'F09BB8': ('Huawei', 'router'), 'F09E4A': ('Intel', 'pc'),
    'F09E63': ('Cisco', 'ap'), 'F09E9E': ('Espressif', 'iot'), 'F09FC2': ('Ubiquiti', 'ap'), 'F0A0B1': ('Huawei', 'router'), 'F0A225': ('Amazon', 'tv'), 'F0A35A': ('Apple', 'phone'),
    'F0A4EA': ('Huawei', 'router'), 'F0A731': ('TP-Link', 'router'), 'F0A951': ('Huawei', 'router'), 'F0AB1F': ('ZTE', 'router'), 'F0B0E7': ('Apple', 'phone'), 'F0B13F': ('Huawei', 'router'),
    'F0B2B9': ('Intel', 'pc'), 'F0B2E5': ('Cisco', 'ap'), 'F0B3EC': ('Apple', 'phone'), 'F0B429': ('Xiaomi', 'phone'), 'F0B479': ('Apple', 'phone'), 'F0B4D2': ('D-Link', 'router'),
    'F0B61E': ('Intel', 'pc'), 'F0B715': ('Huawei', 'router'), 'F0B8F7': ('Cisco', 'ap'), 'F0BDEE': ('Huawei', 'router'), 'F0BF97': ('Sony', 'tv'), 'F0C1F1': ('Apple', 'phone'),
    'F0C371': ('Apple', 'phone'), 'F0C42F': ('Huawei', 'router'), 'F0C478': ('Huawei', 'router'), 'F0C725': ('Apple', 'phone'), 'F0C850': ('Huawei', 'router'), 'F0C8B5': ('Huawei', 'router'),
    'F0CBA1': ('Apple', 'phone'), 'F0CD31': ('Samsung', 'phone'), 'F0D018': ('HP', 'pc'), 'F0D1A9': ('Apple', 'phone'), 'F0D2F1': ('Amazon', 'tv'), 'F0D31F': ('Apple', 'phone'),
    'F0D415': ('Intel', 'pc'), 'F0D4E2': ('Dell', 'pc'), 'F0D5BF': ('Intel', 'pc'), 'F0D635': ('Apple', 'phone'), 'F0D793': ('Apple', 'phone'), 'F0D7AA': ('Motorola', 'phone'),
    'F0D7EE': ('Huawei', 'router'), 'F0D805': ('Cisco', 'ap'), 'F0DBE2': ('Apple', 'phone'), 'F0DBF8': ('Apple', 'phone'), 'F0DCE2': ('Apple', 'phone'), 'F0E426': ('Samsung', 'phone'),
    'F0E4A2': ('Huawei', 'router'), 'F0E77E': ('Samsung', 'phone'), 'F0ED19': ('ZTE', 'router'), 'F0EE10': ('Samsung', 'phone'), 'F0EE7A': ('Apple', 'phone'), 'F0EF86': ('Google', 'phone'),
    'F0F0A4': ('Amazon', 'tv'), 'F0F336': ('TP-Link', 'router'), 'F0F564': ('Samsung', 'phone'), 'F0F5BD': ('Espressif', 'iot'), 'F0F61C': ('Apple', 'phone'), 'F0F755': ('Cisco', 'ap'),
    'F0F7E7': ('Huawei', 'router'), 'F0F7FC': ('Huawei', 'router'), 'F0F832': ('Google', 'phone'), 'F0FAC7': ('Huawei', 'router'), 'F0FEE7': ('Huawei', 'router'), 'F400A2': ('Samsung', 'phone'),
    'F40228': ('Samsung', 'phone'), 'F40270': ('Dell', 'pc'), 'F40304': ('Google', 'phone'), 'F4032A': ('Amazon', 'tv'), 'F40343': ('HP', 'pc'), 'F40616': ('Apple', 'phone'),
    'F40669': ('Intel', 'pc'), 'F406A3': ('Huawei', 'router'), 'F409D8': ('Samsung', 'phone'), 'F40E01': ('Apple', 'phone'), 'F40E22': ('Samsung', 'phone'), 'F40F1B': ('Cisco', 'ap'),
    'F40F24': ('Apple', 'phone'), 'F412DA': ('ZTE', 'router'), 'F412FA': ('Espressif', 'iot'), 'F41A9C': ('Xiaomi', 'phone'), 'F41AF7': ('ZTE', 'router'), 'F41BA1': ('Apple', 'phone'),
    'F41D6B': ('Huawei', 'router'), 'F41F88': ('ZTE', 'router'), 'F41FC2': ('Cisco', 'ap'), 'F421CA': ('Apple', 'phone'), 'F4248B': ('Huawei', 'router'), 'F425FE': ('Huawei', 'router'),
    'F42679': ('Intel', 'pc'), 'F42A7D': ('TP-Link', 'router'), 'F42ADC': ('TP-Link', 'router'), 'F42B8C': ('Samsung', 'phone'), 'F42D06': ('ZTE', 'router'), 'F42DC9': ('Espressif', 'iot'),
    'F42E48': ('ZTE', 'router'), 'F42E7F': ('HP', 'pc'), 'F4308B': ('Xiaomi', 'phone'), 'F430B9': ('HP', 'pc'), 'F431C3': ('Apple', 'phone'), 'F43392': ('Cisco', 'ap'),
    'F433B7': ('Apple', 'phone'), 'F434F0': ('Apple', 'phone'), 'F437B7': ('Apple', 'phone'), 'F438C1': ('Huawei', 'router'), 'F43909': ('HP', 'pc'), 'F439A6': ('Apple', 'phone'),
    'F43A7B': ('ZTE', 'router'), 'F43BD8': ('Intel', 'pc'), 'F4419E': ('Huawei', 'router'), 'F4428F': ('Samsung', 'phone'), 'F44588': ('Huawei', 'router'), 'F44637': ('Intel', 'pc'),
    'F44B2A': ('Cisco', 'ap'), 'F44C7F': ('Huawei', 'router'), 'F44E05': ('Cisco', 'ap'), 'F44EE3': ('Intel', 'pc'), 'F45293': ('Apple', 'phone'), 'F453E4': ('Huawei', 'router'),
    'F4559C': ('Huawei', 'router'), 'F45B29': ('Huawei', 'router'), 'F45BB4': ('Cisco', 'ap'), 'F45C42': ('Huawei', 'router'), 'F45C89': ('Apple', 'phone'), 'F45FD4': ('Cisco', 'ap'),
    'F460E2': ('Xiaomi', 'phone'), 'F462DC': ('Huawei', 'router'), 'F4631F': ('Huawei', 'router'), 'F46412': ('Sony', 'tv'), 'F4650B': ('Espressif', 'iot'), 'F465A6': ('Apple', 'phone'),
    'F46802': ('Huawei', 'router'), 'F46AD7': ('Microsoft', 'pc'), 'F46D04': ('ASUSTek', 'pc'), 'F46D2F': ('TP-Link', 'router'), 'F46D3F': ('Intel', 'pc'), 'F46DE2': ('ZTE', 'router'),
    'F47018': ('Ezviz', 'camera'), 'F47190': ('Samsung', 'phone'), 'F47470': ('Cisco', 'ap'), 'F478AC': ('Apple', 'phone'), 'F47946': ('Huawei', 'router'), 'F47960': ('Huawei', 'router'),
    'F47B09': ('Intel', 'pc'), 'F47B5E': ('Samsung', 'phone'), 'F47D8F': ('Google', 'phone'), 'F47DEF': ('Samsung', 'phone'), 'F47F35': ('Cisco', 'ap'), 'F48139': ('Canon', 'printer'),
    'F481C4': ('Apple', 'phone'), 'F483CD': ('TP-Link', 'router'), 'F4848D': ('TP-Link', 'router'), 'F487C5': ('Huawei', 'router'), 'F48918': ('Huawei', 'router'), 'F48974': ('Cisco', 'ap'),
    'F48B32': ('Xiaomi', 'phone'), 'F48C50': ('Intel', 'pc'), 'F48CEB': ('D-Link', 'router'), 'F48E38': ('Dell', 'pc'), 'F48E92': ('Huawei', 'router'), 'F492BF': ('Ubiquiti', 'ap'),
    'F49634': ('Intel', 'pc'), 'F49AB1': ('HP', 'pc'), 'F49F54': ('Samsung', 'phone'), 'F49FF3': ('Huawei', 'router'), 'F4A157': ('Huawei', 'router'), 'F4A1A6': ('Apple', 'phone'),
    'F4A310': ('Apple', 'phone'), 'F4A475': ('Intel', 'pc'), 'F4A4D6': ('Huawei', 'router'), 'F4A59D': ('Huawei', 'router'), 'F4A997': ('Canon', 'printer'), 'F4ACC1': ('Cisco', 'ap'),
    'F4AFE7': ('Apple', 'phone'), 'F4B1C2': ('Dahua', 'camera'), 'F4B24E': ('Huawei', 'router'), 'F4B301': ('Intel', 'pc'), 'F4B599': ('Apple', 'phone'), 'F4B5AA': ('ZTE', 'router'),
    'F4B78D': ('Huawei', 'router'), 'F4B821': ('Cisco', 'ap'), 'F4B8A7': ('ZTE', 'router'), 'F4BD9E': ('Cisco', 'ap'), 'F4BEEC': ('Apple', 'phone'), 'F4BF80': ('Huawei', 'router'),
    'F4C248': ('Samsung', 'phone'), 'F4C714': ('Huawei', 'router'), 'F4C88A': ('Intel', 'pc'), 'F4CB52': ('Huawei', 'router'), 'F4CBE7': ('Apple', 'phone'), 'F4CE23': ('Intel', 'pc'),
    'F4CE46': ('HP', 'pc'), 'F4CFA2': ('Espressif', 'iot'), 'F4CFE2': ('Cisco', 'ap'), 'F4D108': ('Intel', 'pc'), 'F4D488': ('Apple', 'phone'), 'F4D620': ('Oppo', 'phone'),
    'F4D7E4': ('Realme', 'phone'), 'F4D9FB': ('Samsung', 'phone'), 'F4DBE3': ('Apple', 'phone'), 'F4DBE6': ('Cisco', 'ap'), 'F4DCF9': ('Huawei', 'router'), 'F4DD06': ('Samsung', 'phone'),
    'F4DEAF': ('Huawei', 'router'), 'F4E1FC': ('HP', 'pc'), 'F4E2C6': ('Ubiquiti', 'ap'), 'F4E3FB': ('Huawei', 'router'), 'F4E451': ('Huawei', 'router'), 'F4E4AD': ('ZTE', 'router'),
    'F4E5F2': ('Huawei', 'router'), 'F4E84F': ('ZTE', 'router'), 'F4E8C7': ('Apple', 'phone'), 'F4EA67': ('Cisco', 'ap'), 'F4EC38': ('TP-Link', 'router'), 'F4EE08': ('Dell', 'pc'),
    'F4EE31': ('Cisco', 'ap'), 'F4F15A': ('Apple', 'phone'), 'F4F1E1': ('Motorola', 'phone'), 'F4F26D': ('TP-Link', 'router'), 'F4F28A': ('Huawei', 'router'), 'F4F309': ('Samsung', 'phone'),
    'F4F50B': ('TP-Link', 'router'), 'F4F524': ('Motorola', 'phone'), 'F4F5D8': ('Google', 'phone'), 'F4F5DB': ('Xiaomi', 'phone'), 'F4F5E8': ('Google', 'phone'), 'F4F647': ('ZTE', 'router'),
    'F4F951': ('Apple', 'phone'), 'F4FBB8': ('Huawei', 'router'), 'F4FC49': ('ZTE', 'router'), 'F4FE3E': ('Apple', 'phone'), 'F4FEFB': ('Samsung', 'phone'), 'F800A1': ('Huawei', 'router'),
    'F80113': ('Huawei', 'router'), 'F801B4': ('LG', 'tv'), 'F80377': ('Apple', 'phone'), 'F8042E': ('Samsung', 'phone'), 'F8075D': ('Huawei', 'router'), 'F80BCB': ('Cisco', 'ap'),
    'F80C4E': ('Espressif', 'iot'), 'F80C9A': ('Oppo', 'phone'), 'F80CF3': ('LG', 'tv'), 'F80D60': ('Canon', 'printer'), 'F80DF0': ('ZTE', 'router'), 'F80F6F': ('Cisco', 'ap'),
    'F80FF9': ('Google', 'phone'), 'F81093': ('Apple', 'phone'), 'F814DD': ('Cisco', 'ap'), 'F81654': ('Intel', 'pc'), 'F8172D': ('Tuya', 'iot'), 'F81A2B': ('Google', 'phone'),
    'F81A67': ('TP-Link', 'router'), 'F81E49': ('Apple', 'phone'), 'F81EDF': ('Apple', 'phone'), 'F81F32': ('Motorola', 'phone'), 'F820A9': ('Huawei', 'router'), 'F823B2': ('Huawei', 'router'),
    'F82551': ('Epson', 'printer'), 'F82793': ('Apple', 'phone'), 'F828C9': ('Huawei', 'router'), 'F8293A': ('Huawei', 'router'), 'F82AE2': ('Apple', 'phone'), 'F82B7F': ('Huawei', 'router'),
    'F82D7C': ('Apple', 'phone'), 'F82E3F': ('Huawei', 'router'), 'F82F65': ('Huawei', 'router'), 'F832E4': ('ASUSTek', 'pc'), 'F83441': ('Intel', 'pc'), 'F83869': ('LG', 'tv'),
    'F83880': ('Apple', 'phone'), 'F83918': ('Cisco', 'ap'), 'F83B7E': ('Huawei', 'router'), 'F83DFF': ('Huawei', 'router'), 'F83E95': ('Huawei', 'router'), 'F83F51': ('Samsung', 'phone'),
    'F8424A': ('Espressif', 'iot'), 'F84288': ('Apple', 'phone'), 'F843EE': ('Espressif', 'iot'), 'F843EF': ('Xiaomi', 'phone'), 'F8461C': ('Sony', 'tv'), 'F84ABF': ('Huawei', 'router'),
    'F84CDA': ('Huawei', 'router'), 'F84D89': ('Apple', 'phone'), 'F84DFC': ('Hikvision', 'camera'), 'F84E17': ('Sony', 'tv'), 'F84E58': ('Samsung', 'phone'), 'F84E73': ('Apple', 'phone'),
    'F84F57': ('Cisco', 'ap'), 'F85329': ('Huawei', 'router'), 'F854B8': ('Amazon', 'tv'), 'F856C3': ('ZTE', 'router'), 'F85971': ('Intel', 'pc'), 'F85B1B': ('Espressif', 'iot'),
    'F85B6E': ('Samsung', 'phone'), 'F85E0B': ('Realme', 'phone'), 'F85EA0': ('Intel', 'pc'), 'F860F0': ('HP', 'pc'), 'F86214': ('Apple', 'phone'), 'F8633F': ('Intel', 'pc'),
    'F864B8': ('ZTE', 'router'), 'F8665A': ('Apple', 'phone'), 'F866F2': ('Cisco', 'ap'), 'F868FF': ('Cisco', 'ap'), 'F86BD9': ('Cisco', 'ap'), 'F86EEE': ('Huawei', 'router'),
    'F86FB0': ('TP-Link', 'router'), 'F86FC1': ('Apple', 'phone'), 'F8710C': ('Xiaomi', 'phone'), 'F871A6': ('Apple', 'phone'), 'F872EA': ('Cisco', 'ap'), 'F8731A': ('ZTE', 'router'),
    'F87394': ('Netgear', 'router'), 'F873DF': ('Apple', 'phone'), 'F87588': ('Huawei', 'router'), 'F877B8': ('Samsung', 'phone'), 'F87907': ('Huawei', 'router'), 'F87928': ('ZTE', 'router'),
    'F87A41': ('Cisco', 'ap'), 'F87B20': ('Cisco', 'ap'), 'F87D3F': ('Huawei', 'router'), 'F87D76': ('Apple', 'phone'), 'F88306': ('Xiaomi', 'phone'), 'F884D0': ('Dell', 'pc'),
    'F884F2': ('Samsung', 'phone'), 'F887F1': ('Apple', 'phone'), 'F88C21': ('TP-Link', 'router'), 'F88F07': ('Samsung', 'phone'), 'F88FCA': ('Google', 'phone'), 'F894C2': ('Intel', 'pc'),
    'F89522': ('Huawei', 'router'), 'F895C7': ('LG', 'tv'), 'F895EA': ('Apple', 'phone'), 'F89753': ('Huawei', 'router'), 'F898B9': ('Huawei', 'router'), 'F898EF': ('Huawei', 'router'),
    'F89A25': ('Huawei', 'router'), 'F89A78': ('Huawei', 'router'), 'F89E28': ('Cisco', 'ap'), 'F89E94': ('Intel', 'pc'), 'F8A26D': ('Canon', 'printer'), 'F8A34F': ('ZTE', 'router'),
    'F8A45F': ('Xiaomi', 'phone'), 'F8A5C5': ('Cisco', 'ap'), 'F8A73A': ('Cisco', 'ap'), 'F8A986': ('Microsoft', 'pc'), 'F8A9D0': ('LG', 'tv'), 'F8AB82': ('Xiaomi', 'phone'),
    'F8AC65': ('Intel', 'pc'), 'F8AD24': ('Realme', 'phone'), 'F8AF05': ('Huawei', 'router'), 'F8B132': ('Huawei', 'router'), 'F8B156': ('Dell', 'pc'), 'F8B1DD': ('Apple', 'phone'),
    'F8B22C': ('Roku', 'tv'), 'F8B3B7': ('Espressif', 'iot'), 'F8B46A': ('HP', 'pc'), 'F8B54D': ('Intel', 'pc'), 'F8B7E2': ('Cisco', 'ap'), 'F8BC12': ('Dell', 'pc'),
    'F8BF09': ('Huawei', 'router'), 'F8C288': ('Cisco', 'ap'), 'F8C39E': ('Huawei', 'router'), 'F8C3CC': ('Apple', 'phone'), 'F8C4AE': ('Oppo', 'phone'), 'F8C4FA': ('Oppo', 'phone'),
    'F8C650': ('Cisco', 'ap'), 'F8C903': ('TP-Link', 'router'), 'F8CAB8': ('Dell', 'pc'), 'F8CB15': ('Apple', 'phone'), 'F8CE07': ('Dahua', 'camera'), 'F8CE21': ('TP-Link', 'router'),
    'F8CF52': ('Intel', 'pc'), 'F8CFC5': ('Motorola', 'phone'), 'F8D027': ('Epson', 'printer'), 'F8D0AC': ('Sony', 'tv'), 'F8D0BD': ('Samsung', 'phone'), 'F8D111': ('TP-Link', 'router'),
    'F8D3F0': ('Apple', 'phone'), 'F8DB88': ('Dell', 'pc'), 'F8DE73': ('Huawei', 'router'), 'F8DFA8': ('ZTE', 'router'), 'F8E079': ('Motorola', 'phone'), 'F8E252': ('Apple', 'phone'),
    'F8E4E3': ('Intel', 'pc'), 'F8E57E': ('Cisco', 'ap'), 'F8E5CE': ('Apple', 'phone'), 'F8E61A': ('Samsung', 'phone'), 'F8E811': ('Huawei', 'router'), 'F8E903': ('D-Link', 'router'),
    'F8E94E': ('Apple', 'phone'), 'F8E94F': ('Cisco', 'ap'), 'F8EF5D': ('Motorola', 'phone'), 'F8F1B6': ('Motorola', 'phone'), 'F8F1E6': ('Samsung', 'phone'), 'F8F21E': ('Intel', 'pc'),
    'F8F58C': ('Apple', 'phone'), 'F8F7B9': ('Huawei', 'router'), 'F8FCE1': ('Amazon', 'tv'), 'F8FE5E': ('Intel', 'pc'), 'F8FFC2': ('Apple', 'phone'), 'FC0012': ('Samsung', 'phone'),
    'FC012C': ('Espressif', 'iot'), 'FC0296': ('Xiaomi', 'phone'), 'FC039F': ('Samsung', 'phone'), 'FC041C': ('Oppo', 'phone'), 'FC0736': ('Huawei', 'router'), 'FC07CD': ('Realme', 'phone'),
    'FC0F76': ('Amazon', 'tv'), 'FC0FE6': ('Sony', 'tv'), 'FC1193': ('Huawei', 'router'), 'FC122C': ('Huawei', 'router'), 'FC15B4': ('HP', 'pc'), 'FC1803': ('Huawei', 'router'),
    'FC183C': ('Apple', 'phone'), 'FC1910': ('Samsung', 'phone'), 'FC1999': ('Xiaomi', 'phone'), 'FC1A46': ('Samsung', 'phone'), 'FC1BD1': ('Huawei', 'router'), 'FC1D3A': ('Huawei', 'router'),
    'FC1D43': ('Apple', 'phone'), 'FC1F19': ('Samsung', 'phone'), 'FC2120': ('Cisco', 'ap'), 'FC2422': ('Ezviz', 'camera'), 'FC253F': ('Apple', 'phone'), 'FC2640': ('Huawei', 'router'),
    'FC2A46': ('Realme', 'phone'), 'FC2A9C': ('Apple', 'phone'), 'FC2D5E': ('ZTE', 'router'), 'FC315D': ('Apple', 'phone'), 'FC3497': ('ASUSTek', 'pc'), 'FC3CD7': ('Tuya', 'iot'),
    'FC3F7C': ('Huawei', 'router'), 'FC3FDB': ('HP', 'pc'), 'FC4009': ('ZTE', 'router'), 'FC4116': ('Google', 'phone'), 'FC4203': ('Samsung', 'phone'), 'FC4345': ('Xiaomi', 'phone'),
    'FC4482': ('Intel', 'pc'), 'FC449F': ('ZTE', 'router'), 'FC47D8': ('Apple', 'phone'), 'FC48EF': ('Huawei', 'router'), 'FC492D': ('Amazon', 'tv'), 'FC4CEA': ('Dell', 'pc'),
    'FC4CEF': ('Huawei', 'router'), 'FC4DA6': ('Huawei', 'router'), 'FC4E6D': ('Huawei', 'router'), 'FC4EA4': ('Apple', 'phone'), 'FC50D6': ('Huawei', 'router'), 'FC51B5': ('Huawei', 'router'),
    'FC5557': ('Apple', 'phone'), 'FC589A': ('Cisco', 'ap'), 'FC5B39': ('Cisco', 'ap'), 'FC5B8C': ('Xiaomi', 'phone'), 'FC5F49': ('Dahua', 'camera'), 'FC643A': ('Samsung', 'phone'),
    'FC64BA': ('Xiaomi', 'phone'), 'FC65B3': ('Huawei', 'router'), 'FC65DE': ('Amazon', 'tv'), 'FC66CF': ('Apple', 'phone'), 'FC671F': ('Tuya', 'iot'), 'FC6D77': ('Intel', 'pc'),
    'FC6E83': ('Samsung', 'phone'), 'FC7288': ('Cisco', 'ap'), 'FC73FB': ('Huawei', 'router'), 'FC7516': ('D-Link', 'router'), 'FC7774': ('Intel', 'pc'), 'FC79DD': ('Huawei', 'router'),
    'FC7FF1': ('HP', 'pc'), 'FC862A': ('Huawei', 'router'), 'FC8743': ('Huawei', 'router'), 'FC8827': ('Apple', 'phone'), 'FC8A3D': ('ZTE', 'router'), 'FC8AF7': ('ZTE', 'router'),
    'FC8C11': ('Microsoft', 'pc'), 'FC8F90': ('Samsung', 'phone'), 'FC915D': ('Google', 'phone'), 'FC931D': ('Huawei', 'router'), 'FC934E': ('Realtek', 'pc'), 'FC936B': ('Samsung', 'phone'),
    'FC942E': ('Cisco', 'ap'), 'FC9435': ('Huawei', 'router'), 'FC94CE': ('ZTE', 'router'), 'FC9947': ('Cisco', 'ap'), 'FC9CA7': ('Apple', 'phone'), 'FC9D05': ('MSI', 'pc'),
    'FC9DD2': ('Apple', 'phone'), 'FC9E53': ('Intel', 'pc'), 'FC9FFD': ('Hikvision', 'camera'), 'FCA0F3': ('Huawei', 'router'), 'FCA13E': ('Samsung', 'phone'), 'FCA183': ('Amazon', 'tv'),
    'FCA27E': ('Huawei', 'router'), 'FCA5C8': ('Apple', 'phone'), 'FCA5D0': ('Oppo', 'phone'), 'FCA621': ('Samsung', 'phone'), 'FCA667': ('Amazon', 'tv'), 'FCA9F5': ('Xiaomi', 'phone'),
    'FCAA81': ('Apple', 'phone'), 'FCAAB6': ('Samsung', 'phone'), 'FCAB90': ('Huawei', 'router'), 'FCABF5': ('ZTE', 'router'), 'FCB214': ('Apple', 'phone'), 'FCB3AA': ('Intel', 'pc'),
    'FCB3BC': ('Intel', 'pc'), 'FCB467': ('Espressif', 'iot'), 'FCB69D': ('Dahua', 'camera'), 'FCB6D8': ('Apple', 'phone'), 'FCB9DF': ('Motorola', 'phone'), 'FCBCD1': ('Huawei', 'router'),
    'FCC17D': ('Xiaomi', 'phone'), 'FCC233': ('ASUSTek', 'pc'), 'FCC734': ('Samsung', 'phone'), 'FCC766': ('Huawei', 'router'), 'FCC897': ('ZTE', 'router'), 'FCCA10': ('Mercusys', 'router'),
    'FCCA40': ('Sony', 'tv'), 'FCD202': ('Realme', 'phone'), 'FCD436': ('Motorola', 'phone'), 'FCD733': ('TP-Link', 'router'), 'FCD749': ('Amazon', 'tv'), 'FCD848': ('Apple', 'phone'),
    'FCD908': ('Xiaomi', 'phone'), 'FCD96B': ('Realme', 'phone'), 'FCDC55': ('Espressif', 'iot'), 'FCDE90': ('Samsung', 'phone'), 'FCE1A6': ('Huawei', 'router'), 'FCE26C': ('Apple', 'phone'),
    'FCE33C': ('Huawei', 'router'), 'FCE5F0': ('Samsung', 'phone'), 'FCE8C0': ('Espressif', 'iot'), 'FCE998': ('Apple', 'phone'), 'FCE9D8': ('Amazon', 'tv'), 'FCEB7B': ('Huawei', 'router'),
    'FCECDA': ('Ubiquiti', 'ap'), 'FCEFD7': ('Huawei', 'router'), 'FCF136': ('Samsung', 'phone'), 'FCF152': ('Sony', 'tv'), 'FCF5C4': ('Espressif', 'iot'), 'FCF738': ('Huawei', 'router'),
    'FCF77B': ('Huawei', 'router'), 'FCF8AE': ('Intel', 'pc'), 'FCFA21': ('ZTE', 'router'), 'FCFBFB': ('Cisco', 'ap'), 'FCFC48': ('Apple', 'phone'),
}


DEVICE_LABELS = {
    "router": "Roteador", "ap": "Ponto de acesso", "pc": "PC", "phone": "Celular", "tv": "TV",
    "printer": "Impressora", "camera": "Câmera", "iot": "IoT", "console": "Console", "unknown": "Dispositivo",
}


def _mac_hex(mac):
    h = re.sub(r"[^0-9A-Fa-f]", "", str(mac or "")).upper()
    return h if len(h) >= 6 else ""


def oui_lookup(mac):
    h = _mac_hex(mac)
    if not h:
        return None
    extra = lan_devices.oui_extra_lookup(mac)
    if extra:
        return extra
    for n in (9, 7, 6):
        if len(h) >= n and h[:n] in OUI_VENDORS:
            return OUI_VENDORS[h[:n]]
    return None


def mac_is_random(mac):
    return lan_devices.mac_is_private(mac)


def classify_device(h):
    ip = str(h.get("ip") or "")
    mac = h.get("mac")
    ports = set()
    for p in h.get("ports") or []:
        try:
            ports.add(int(p.get("port")))
        except Exception:
            pass
    last = ip_key(ip)[3] if len(ip_key(ip)) == 4 else None
    vend = oui_lookup(mac)
    vendor = vend[0] if vend else None
    vcat = vend[1] if vend else None
    rnd = mac_is_random(mac)
    if rnd and not vendor:
        vendor = "MAC privado"
    reasons = []
    dtype = None

    smb = bool(ports & {137, 138, 139, 445})
    router_ports = (53 in ports and 80 in ports) or (23 in ports and (53 in ports or 80 in ports))
    if last in (1, 254) and (router_ports or 53 in ports or 80 in ports or not ports):
        dtype = "router"; reasons.append("gateway da rede (.%s)" % last)
    elif 9100 in ports or 631 in ports:
        dtype = "printer"; reasons.append("porta de impressora (9100/631)")
    elif 554 in ports:
        dtype = "camera"; reasons.append("porta RTSP (554)")
    elif ports & {8008, 8009}:
        dtype = "tv"; reasons.append("porta Chromecast/mídia (8008/8009)")
    elif smb or 3389 in ports:
        dtype = "pc"; reasons.append("SMB/Windows" if smb else "Área de trabalho remota (RDP)")
    elif 62078 in ports:
        dtype = "phone"; reasons.append("porta de sincronização iPhone/iPad (62078)")
    elif 5555 in ports:
        dtype = "phone"; reasons.append("depuração Android (5555)")
    elif router_ports:
        dtype = "router"; reasons.append("DNS/Telnet + HTTP (administração de roteador)")
    elif 22 in ports and vendor == "Raspberry Pi":
        dtype = "iot"; reasons.append("SSH em Raspberry Pi")
    elif rnd and vcat not in ("router", "ap"):
        dtype = "phone"; reasons.append("MAC privado (típico de celular)")
    elif vcat:
        dtype = vcat; reasons.append("fabricante %s" % vendor)
    else:
        dtype = "unknown"

    if vendor and not any(vendor in r for r in reasons):
        reasons.insert(0, "fabricante %s" % vendor)
    label = DEVICE_LABELS.get(dtype, "Dispositivo")
    if dtype == "iot" and vendor == "Raspberry Pi":
        label = "Raspberry Pi"
    return {
        "device_type": dtype,
        "device_label": label,
        "device_vendor": vendor or "Desconhecido",
        "device_hint": " · ".join(reasons) if reasons else "Sem pistas suficientes (fabricante/portas)",
        "mac_private": bool(rnd),
    }


def build_state(authenticated=False):
    cfg = load_config()
    ranges = {ip: (cfg.get("ip_ranges") or {}).get(ip) or [] for ip in dedicated_ips_of(cfg)}
    with _lock:
        st = json.loads(json.dumps(_state))
    ha = cfg.get("host_aliases") or {}
    pl = cfg.get("port_labels") or {}
    scanned = bool(st.get("last_scan_at"))
    by_ip = {h["ip"]: h for h in st["hosts"]}
    for ip in ranges:
        if ip not in by_ip:
            o = ip_key(ip)
            h = {"ip": ip, "final": o[3], "mac": None, "hostname": None, "online": False,
                 "is_local": ip == LOCAL_IP, "ports": []}
            st["hosts"].append(h)
            by_ip[ip] = h
    for ip, alias in ha.items():
        if ip not in by_ip and scanned:
            o = ip_key(ip)
            h = {"ip": ip, "final": o[3] if len(o) == 4 else None, "mac": None, "hostname": None,
                 "online": False, "is_local": ip == LOCAL_IP, "ports": []}
            st["hosts"].append(h)
            by_ip[ip] = h

    server_order = []
    for s in (cfg.get("servers") or []):
        if isinstance(s, dict) and s.get("ip") and s.get("ip") not in server_order:
            server_order.append(s.get("ip"))
    ded_order = [ip for ip in server_order if ip in ranges]
    for ip in ranges:
        if ip not in ded_order:
            ded_order.append(ip)
    for h in st["hosts"]:
        ip = h["ip"]
        srv_name = next((s.get("name") for s in (cfg.get("servers") or []) if isinstance(s, dict) and s.get("ip") == ip), None)
        h["alias"] = ha.get(ip) or srv_name or None
        h["server_name"] = srv_name or h["alias"]
        h["dedicated"] = ip in ranges
        h["range"] = ranges.get(ip)
        h["pinned"] = ded_order.index(ip) if ip in ranges else None
        if ip in ranges:
            h["origin"] = "local"
            h["added_via"] = "LOCAL"
        used = set()
        for p in h["ports"]:
            p.setdefault("tcp", True)
            p.setdefault("udp", False)
            p["proto"] = proto_label(p["tcp"], p["udp"])
            key = "%s:%d" % (ip, p["port"])
            p["label"] = pl.get(key) or None
            d = p.get("docker")
            if p["label"]:
                p["name"], p["source"] = p["label"], "manual"
            elif d:
                p["name"], p["source"] = d.get("container"), "docker"
            elif p.get("title"):
                p["name"], p["source"] = p["title"], "titulo"
            elif p.get("banner"):
                p["name"], p["source"] = p["banner"], "banner"
            elif p.get("well_known"):
                p["name"], p["source"] = p["well_known"], "padrao"
            elif p.get("server"):
                p["name"], p["source"] = p["server"], "servidor"
            elif p.get("process"):
                p["name"], p["source"] = p["process"], "processo"
            else:
                p["name"] = ("UDP %d" % p["port"]) if (p["udp"] and not p["tcp"]) else ("Porta %d" % p["port"])
                p["source"] = "desconhecido"
            docker_name = (d.get("container") if isinstance(d, dict) else None) or None
            p["service"] = p.get("label") or docker_name or p.get("process") or p.get("app_name") or p.get("name") or ""
            used.add(p["port"])
        spec_ports = ports_for_ip(cfg, ip) if ip in ranges else []
        if ip in ranges:
            h["ports_spec"] = next((s.get("ports") for s in (cfg.get("servers") or []) if s.get("ip") == ip), "")
        if ip in ranges and scanned and spec_ports:
            a, b = min(spec_ports), max(spec_ports)
            free = [p for p in spec_ports if p not in used]
            h["free"] = {"start": a, "end": b, "total": len(spec_ports), "free_count": len(free),
                         "used_count": len(spec_ports) - len(free), "free": free,
                         "used": sorted(p for p in used if p in set(spec_ports)),
                         "reliable": bool(h.get("online")) or ip == LOCAL_IP}
        else:
            h["free"] = None

    try:
        annotate_app_upgrades(st, cfg)
    except Exception:
        pass
    for h in st["hosts"]:
        if h["ip"] not in ranges:
            try:
                h.update(classify_device(h))
            except Exception:
                pass
        else:
            try:
                vend = oui_lookup(h.get("mac"))
                h["mac_private"] = mac_is_random(h.get("mac"))
                if vend:
                    h["device_vendor"] = vend[0]
                elif h["mac_private"]:
                    h["device_vendor"] = "MAC privado"
            except Exception:
                pass
    try:
        lan_devices.annotate_device_links(st["hosts"], cfg.get("device_links") or {})
    except Exception:
        pass
    st["device_links"] = lan_devices.sanitize_device_links(cfg.get("device_links")) if authenticated else {}
    monitored = set(runtime_cfg.sanitize_monitored_devices(cfg.get("monitored_devices")))
    filtered = []
    for h in st["hosts"]:
        ip = h.get("ip")
        if h.get("dedicated") or ip in monitored:
            h["monitored"] = (not h.get("dedicated")) and ip in monitored
            filtered.append(h)
    st["hosts"] = filtered
    st["monitored_devices"] = sorted(monitored, key=ip_key) if authenticated else []
    st["hosts"].sort(key=lambda h: ((0, h["pinned"]) if h["pinned"] is not None else (1, 0)) + ip_key(h["ip"]))
    st["local_ip"] = LOCAL_IP
    st["interval_sec"] = current_scan_interval_sec()
    st["scan_interval_min"] = runtime_cfg.clamp_scan_interval_min(cfg.get("scan_interval_min"))
    st["max_plugin_tabs"] = runtime_cfg.MAX_PLUGIN_TABS
    st["servers_per_row"] = runtime_cfg.clamp_servers_per_row(cfg.get("servers_per_row"))
    st["devices_per_row"] = runtime_cfg.clamp_devices_per_row(cfg.get("devices_per_row"))
    st["servers"] = runtime_cfg.public_servers(cfg.get("servers") or []) if authenticated else []
    st["subnets_config"] = (cfg.get("subnets") or []) if authenticated else []
    st["subnets_effective"] = [str(n) for n in effective_subnets(cfg)]
    st["extra_ports"] = (cfg.get("extra_ports") or []) if authenticated else []
    st["ip_ranges"] = {ip: ranges[ip] for ip in ded_order}
    st["truenas_keys"] = truenas_public(cfg) if authenticated else {}
    try:
        st["nas_colors"] = __import__("nas_colors").public_payload(cfg)
    except Exception:
        st["nas_colors"] = None
    now = time.time()
    st["server_time"] = fmt(now_local())
    st["server_epoch"] = now
    if st.get("next_scan_epoch"):
        st["next_scan_in_sec"] = max(0, int(st["next_scan_epoch"] - now))
        st["next_scan_at"] = fmt(datetime.fromtimestamp(st["next_scan_epoch"], TZ))
    lm = st.get("last_manual_epoch")
    st["manual_cooldown_sec"] = max(0, int(MANUAL_MIN_GAP_SEC - (now - lm))) if lm else 0
    st["progress"] = prog_snapshot()
    st["has_last_scan"] = scanned
    st.update(_scan_diag_freshness(st))
    try:
        st["remote_nas"] = remote_list(include_metrics=True)
        if not authenticated:
            for _r in st["remote_nas"]:
                _r.pop("remote_ip", None)
    except Exception as e:
        log("erro remote_nas:", repr(e))
        st["remote_nas"] = []
    try:
        st["monitor_version"] = MONITOR_VERSION  # BSL-43
        st["latest_agent_versions"] = latest_agent_versions()
        annotate_versions_remote(st["remote_nas"])
    except Exception as e:
        log("erro versões:", type(e).__name__)
    for h in st["hosts"]:
        if h.get("ip"):
            h_mn, h_mx = get_temp_daily(h["ip"])
            if h_mn is not None and h_mx is not None:
                h["temp_min_day"] = h_mn
                h["temp_max_day"] = h_mx
    if authenticated:
        for h in st["hosts"]:
            if h.get("dedicated"):
                try:
                    lc = local_cmd_view(h["ip"])  # v1.0.1: inclui lote "todos"
                except Exception:
                    lc = None
                if lc:
                    h["last_command"] = lc
    st["totals"] = {"hosts": sum(1 for h in st["hosts"] if h.get("online")),
                    "ports": sum(len(h["ports"]) for h in st["hosts"])}
    return st


def parse_ip_ranges(val):
    """Accepts dict {ip:[a,b]}, legacy text, or mixed Ports / Ranges per IP."""
    servers = parse_servers_payload(val)
    ranges, _ = runtime_cfg.derive_ip_maps(servers)
    return {ip: span for ip, span in ranges.items() if span}


def parse_servers_payload(val):
    """Normalize servers from list, dict of ranges, or legacy line text."""
    if isinstance(val, list):
        out = []
        seen = set()
        for item in val:
            if not isinstance(item, dict):
                raise ValueError("Each server must be an object with name, IP and Ports / Ranges.")
            ip = runtime_cfg.sanitize_ipv4(item.get("ip"))
            if not ip:
                raise ValueError("Invalid IP: %s" % (item.get("ip"),))
            try:
                spec, ports = runtime_cfg.parse_ports_spec(item.get("ports"), allow_empty=True)
            except ValueError as e:
                raise ValueError(str(e))
            name = str(item.get("name") or "").strip()[:80] or (runtime_cfg.DEFAULT_SERVER_NAME if item.get("local") else ip)
            if ip in seen:
                raise ValueError("Duplicate server IP: %s" % ip)
            seen.add(ip)
            out.append({
                "name": name,
                "ip": ip,
                "ports": spec,
                "port_list": ports,
                "local": bool(item.get("local")) or ip == LOCAL_IP,
            })
        return out
    if isinstance(val, dict):
        return runtime_cfg.servers_from_legacy_ranges(val)
    servers = []
    text = str(val or "").strip()
    if not text:
        return servers
    for ln in re.split(r"[\n]+", text):
        ln = ln.strip()
        if not ln:
            continue
        m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s*[:\s=]+\s*(.+)$", ln)
        if not m:
            raise ValueError("Invalid line: %s (use IP and Ports / Ranges)" % ln)
        ip = runtime_cfg.sanitize_ipv4(m.group(1))
        if not ip:
            raise ValueError("Invalid IP: %s" % m.group(1))
        spec, ports = runtime_cfg.parse_ports_spec(m.group(2), allow_empty=True)
        servers.append({
            "name": ip,
            "ip": ip,
            "ports": spec,
            "port_list": ports,
            "local": ip == LOCAL_IP,
        })
    return servers



# ---------------------------------------------------------------------------
# Agentes remotos (modo push) — NAS fora da rede local enviam métricas do "infos"
# ---------------------------------------------------------------------------
REMOTE_ONLINE_SEC = float(os.environ.get("REMOTE_ONLINE_SEC", "180"))
REMOTE_MAX_BODY = 512 * 1024
REMOTE_MAX_AGENTS = 64
REMOTE_PUSH_URL = os.environ.get("REMOTE_PUSH_URL") or os.environ.get("PUSH_URL") or ""
_remote_lock = threading.RLock()
_remote_snaps = {}      # nas_id -> metrics (somente memória)
_remote_extras = {}     # nas_id -> {ports, docker_ports, docker_summary, docker_containers, zfs_pools, truenas_apps} (memória)
_remote_meta = {}       # nas_id -> {nas_id, nas_name, site, last_seen, remote_ip, first_seen}
_remote_token = {"value": None, "path": None, "mtime": None}
_remote_loaded = {"meta": False}


def _remote_agents_path():
    return os.path.join(CONFIG_DIR, "remote_agents.json")


def _remote_meta_path():
    os.makedirs(CONFIG_DIR, exist_ok=True)
    return os.path.join(CONFIG_DIR, "remote_nas.json")


def _remote_write_json(path, obj, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except Exception:
        pass


def _remote_load_token(create=False):
    with _remote_lock:
        path = _remote_agents_path()
        try:
            mt = os.stat(path).st_mtime
        except Exception:
            mt = None
        if mt is not None and _remote_token["value"] and _remote_token["path"] == path and _remote_token["mtime"] == mt:
            return _remote_token["value"]
        tok = None
        if mt is not None:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict) and isinstance(d.get("token"), str) and len(d["token"]) >= 20:
                    tok = d["token"]
            except Exception:
                tok = None
        if not tok and create:
            tok = secrets.token_urlsafe(32)
            try:
                _remote_write_json(path, {"token": tok, "created_at": fmt(now_local())})
                mt = os.stat(path).st_mtime
                log("agentes remotos: token gerado e salvo em %s" % os.path.basename(path))
            except Exception as e:
                log("agentes remotos: não foi possível salvar o token:", repr(e))
        _remote_token.update({"value": tok, "path": path, "mtime": mt})
        return tok


def _remote_rotate_token():
    with _remote_lock:
        path = _remote_agents_path()
        tok = secrets.token_urlsafe(32)
        _remote_write_json(path, {"token": tok, "created_at": fmt(now_local()), "rotated": True})
        _remote_token.update({"value": tok, "path": path, "mtime": os.stat(path).st_mtime})
        return tok


_REMOTE_CANON_RE = re.compile(r"[^a-z0-9]+")


def remote_canon_id(nas_id):
    """Chave canônica de um ID remoto: 'nas7', 'NAS-7', 'NAS 7', 'nas_7' -> 'nas7'."""
    return _REMOTE_CANON_RE.sub("", str(nas_id or "").lower())


def _remote_canon_name(name):
    return _REMOTE_CANON_RE.sub("", str(name or "").lower())


def _remote_is_ip_id(v):
    try:
        ipaddress.ip_address(str(v or "").strip())
        return True
    except Exception:
        return False


def _remote_same_agent(k1, m1, k2, m2):
    """Dois registros são o mesmo NAS remoto se o ID canônico coincide, ou se têm o mesmo nome
    canônico e pelo menos um dos IDs é um endereço IP (agente que passou a se identificar pelo IP,
    ex.: 'nas-ext' antigo + IP atual, ambos com o mesmo nome)."""
    m1 = m1 if isinstance(m1, dict) else {}
    m2 = m2 if isinstance(m2, dict) else {}
    id1 = m1.get("nas_id") or k1
    id2 = m2.get("nas_id") or k2
    c1, c2 = remote_canon_id(id1), remote_canon_id(id2)
    if c1 and c1 == c2:
        return True
    n1 = _remote_canon_name(m1.get("nas_name"))
    n2 = _remote_canon_name(m2.get("nas_name"))
    if n1 and n1 == n2 and (_remote_is_ip_id(id1) or _remote_is_ip_id(id2) or _remote_is_ip_id(k1) or _remote_is_ip_id(k2)):
        return True
    return False


def _remote_ls(m):
    try:
        return float((m or {}).get("last_seen") or 0)
    except Exception:
        return 0.0


def _remote_dedupe_locked():
    """Une registros duplicados do mesmo NAS remoto (chamar com _remote_lock). Mantém sempre o
    registro com last_seen mais recente. Retorna True se removeu algo."""
    keys = list(_remote_meta.keys())
    parent = {k: k for k in keys}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            a, b = keys[i], keys[j]
            if _remote_same_agent(a, _remote_meta.get(a), b, _remote_meta.get(b)):
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[rb] = ra
    groups = {}
    for k in keys:
        groups.setdefault(find(k), []).append(k)
    removed = []
    for members in groups.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda k: (_remote_ls(_remote_meta.get(k)), k in _remote_snaps), reverse=True)
        win = members[0]
        wm = dict(_remote_meta.get(win) or {})
        firsts = []
        for k in members:
            try:
                fs = float((_remote_meta.get(k) or {}).get("first_seen") or 0)
                if fs:
                    firsts.append(fs)
            except Exception:
                pass
        if firsts:
            wm["first_seen"] = min(firsts)
        for k in members[1:]:
            if win not in _remote_extras and k in _remote_extras:
                _remote_extras[win] = _remote_extras[k]
            _remote_meta.pop(k, None)
            _remote_snaps.pop(k, None)
            _remote_extras.pop(k, None)
            removed.append("%s->%s" % (k, win))
        _remote_meta[win] = wm
    if removed:
        log("agentes remotos: duplicados unificados: " + ", ".join(removed))
    return bool(removed)


def _remote_load_meta():
    with _remote_lock:
        if _remote_loaded["meta"]:
            return
        _remote_loaded["meta"] = True
        for p in (os.path.join(CONFIG_DIR, "remote_nas.json"),):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    d = json.load(f)
            except Exception:
                continue
            items = d.get("agents") if isinstance(d, dict) else None
            if isinstance(items, dict):
                for k, v in items.items():
                    if isinstance(v, dict) and k not in _remote_meta:
                        _remote_meta[k] = v
            break
        if _remote_dedupe_locked():
            try:
                _remote_write_json(_remote_meta_path(), {"agents": _remote_meta}, 0o644)
            except Exception as e:
                log("agentes remotos: falha ao salvar metadados deduplicados:", repr(e))


def _remote_save_meta():
    with _remote_lock:
        try:
            _remote_write_json(_remote_meta_path(), {"agents": _remote_meta}, 0o644)
        except Exception as e:
            log("agentes remotos: falha ao salvar metadados:", repr(e))


_REMOTE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$")


def _remote_clean_str(v, n):
    if v is None:
        return ""
    s = str(v).replace("\r", " ").replace("\n", " ").strip()
    return s[:n]


def _remote_int(v, lo=0, hi=10 ** 15):
    try:
        i = int(float(v))
    except Exception:
        return None
    return i if lo <= i <= hi else None


def _remote_num(v):
    try:
        f = float(v)
        return f if f == f else None
    except Exception:
        return None


def _remote_clean_port(p):
    if not isinstance(p, dict):
        return None
    port = _remote_int(p.get("port"), 1, 65535)
    if not port:
        return None
    proto = _remote_clean_str(p.get("proto"), 8).upper() or "TCP"
    if proto not in ("TCP", "UDP", "TCP/UDP"):
        proto = "TCP"
    out = {"port": port, "proto": proto, "tcp": bool(p.get("tcp", proto != "UDP")), "udp": bool(p.get("udp", proto != "TCP"))}
    name = _remote_clean_str(p.get("name"), 80)
    out["name"] = name or (("UDP %d" % port) if proto == "UDP" else ("Porta %d %s" % (port, proto)))
    out["source"] = _remote_clean_str(p.get("source"), 20)
    d = p.get("docker")
    if isinstance(d, dict) and d.get("container"):
        out["docker"] = {"container": _remote_clean_str(d.get("container"), 120),
                         "image": _tg_image_short(_remote_clean_str(d.get("image"), 200)),
                         "state": _remote_clean_str(d.get("state"), 20).lower(),
                         "internal": _remote_int(d.get("internal"), 1, 65535)}
    if p.get("process"):
        out["process"] = _remote_clean_str(p.get("process"), 80)
    if p.get("service"):
        out["service"] = _remote_clean_str(p.get("service"), 80)
    elif out.get("docker") and out["docker"].get("container"):
        out["service"] = out["docker"]["container"]
    elif out.get("process"):
        out["service"] = out["process"]
    elif name:
        out["service"] = name
    if p.get("app_name"):
        out["app_name"] = _remote_clean_str(p.get("app_name"), 80)
        out["upgrade_available"] = bool(p.get("upgrade_available"))
        if p.get("app_version"):
            out["app_version"] = _remote_clean_str(p.get("app_version"), 60)
        if p.get("app_latest_version"):
            out["app_latest_version"] = _remote_clean_str(p.get("app_latest_version"), 60)
    return out


def _remote_clean_hex(value):
    s = str(value or "").strip()
    if re.fullmatch(r"[0-9a-fA-F]{6}", s):
        s = "#" + s
    if re.fullmatch(r"#[0-9a-fA-F]{6}", s):
        return s.lower()
    return None


def _remote_clean_colors(raw):
    if not isinstance(raw, dict):
        return None
    bg = _remote_clean_hex(raw.get("bg") or raw.get("primary"))
    accent = _remote_clean_hex(raw.get("accent") or raw.get("secondary"))
    if not bg or not accent:
        return None
    out = {"bg": bg, "accent": accent, "primary": bg, "secondary": accent}
    try:
        idx = int(raw.get("index"))
        if 0 <= idx <= 9:
            out["index"] = idx
    except (TypeError, ValueError):
        pass
    return out


def _remote_clean_free(raw):
    if not isinstance(raw, dict):
        return None
    start = _remote_int(raw.get("start"), 1, 65535)
    end = _remote_int(raw.get("end"), 1, 65535)
    if not start or not end or start > end:
        return None
    used = []
    for p in (raw.get("used") or [])[:4000]:
        n = _remote_int(p, 1, 65535)
        if n:
            used.append(n)
    free = []
    for p in (raw.get("free") or [])[:4000]:
        n = _remote_int(p, 1, 65535)
        if n:
            free.append(n)
    total = _remote_int(raw.get("total"), 0, 65535) or (end - start + 1)
    return {
        "start": start,
        "end": end,
        "total": total,
        "free_count": _remote_int(raw.get("free_count"), 0, 65535) or len(free),
        "used_count": _remote_int(raw.get("used_count"), 0, 65535) or len(used),
        "free": free,
        "used": sorted(set(used)),
        "reliable": bool(raw.get("reliable", True)),
    }


def _remote_clean_extra(body):
    """Sanitiza os campos opcionais enviados pelo agente remoto (portas, Docker, ZFS, apps)."""
    ex = {}
    has = False
    for key in ("ports", "docker_ports"):
        v = body.get(key)
        if isinstance(v, list):
            has = True
            lst = [x for x in (_remote_clean_port(p) for p in v[:600]) if x]
            lst.sort(key=lambda x: (x["port"], x["proto"]))
            ex[key] = lst
    spec = body.get("ports_spec")
    if spec not in (None, ""):
        has = True
        ex["ports_spec"] = _remote_clean_str(spec, 400)
    cfg_ports = body.get("configured_ports")
    if isinstance(cfg_ports, list):
        has = True
        clean_ports = []
        for p in cfg_ports[:4000]:
            n = _remote_int(p, 1, 65535)
            if n and n not in clean_ports:
                clean_ports.append(n)
        ex["configured_ports"] = clean_ports
    free = _remote_clean_free(body.get("free"))
    if free:
        has = True
        ex["free"] = free
    colors = _remote_clean_colors(body.get("colors") or body.get("palette"))
    if colors:
        has = True
        ex["colors"] = colors
        ex["palette"] = {"bg": colors["bg"], "accent": colors["accent"],
                         "primary": colors["bg"], "secondary": colors["accent"]}
    br = body.get("ports_breakdown")
    if isinstance(br, dict):
        has = True
        ex["ports_breakdown"] = {
            "total": _remote_int(br.get("total"), 0, 100000) or 0,
            "system": _remote_int(br.get("system"), 0, 100000) or 0,
            "scanned": _remote_int(br.get("scanned"), 0, 100000) or 0,
        }
    v = body.get("docker_summary")
    if isinstance(v, dict):
        has = True
        ex["docker_summary"] = {k: _remote_int(v.get(k), 0, 100000) for k in ("total", "running", "stopped")}
    v = body.get("docker_containers")
    if isinstance(v, list):
        has = True
        lst = []
        for c in v[:600]:
            if not isinstance(c, dict) or not c.get("name"):
                continue
            ports = []
            for x in (c.get("ports") or [])[:50] if isinstance(c.get("ports"), list) else []:
                i = _remote_int(x, 1, 65535)
                if i:
                    ports.append(i)
            lst.append({"name": _remote_clean_str(c.get("name"), 120),
                        "image": _tg_image_short(_remote_clean_str(c.get("image"), 200)),
                        "state": _remote_clean_str(c.get("state"), 20).lower(),
                        "status": _remote_clean_str(c.get("status"), 80),
                        "ports": sorted(set(ports))})
        ex["docker_containers"] = lst
    v = body.get("zfs_pools")
    if isinstance(v, list):
        has = True
        lst = []
        for p in v[:64]:
            if isinstance(p, dict) and p.get("name"):
                lst.append({"name": _remote_clean_str(p.get("name"), 80), "status": _remote_clean_str(p.get("status"), 20).upper(),
                            "healthy": p.get("healthy") if isinstance(p.get("healthy"), bool) else None,
                            "size": _remote_num(p.get("size")), "allocated": _remote_num(p.get("allocated")), "free": _remote_num(p.get("free"))})
        ex["zfs_pools"] = lst
    v = body.get("truenas_apps")
    if isinstance(v, list):
        has = True
        lst = []
        for a in v[:300]:
            if isinstance(a, dict) and a.get("name"):
                ports = []
                for x in (a.get("ports") or [])[:50] if isinstance(a.get("ports"), list) else []:
                    i = _remote_int(x, 1, 65535)
                    if i:
                        ports.append(i)
                lst.append({"name": _remote_clean_str(a.get("name"), 80), "state": _remote_clean_str(a.get("state"), 20),
                            "upgrade_available": bool(a.get("upgrade_available") or a.get("image_updates_available")),
                "image_updates_available": bool(a.get("image_updates_available")),
                "custom_app": bool(a.get("custom_app")),
                            "version": _remote_clean_str(a.get("version"), 60) or None,
                            "latest_version": _remote_clean_str(a.get("latest_version"), 60) or None,
                            "ports": sorted(set(ports))})
        ex["truenas_apps"] = lst
    return ex if has else None


def remote_record_push(body, remote_ip):
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "JSON inválido"}
    nas_id = _remote_clean_str(body.get("nas_id"), 40).lower()
    if not nas_id or not _REMOTE_ID_RE.match(nas_id):
        return 400, {"ok": False, "error": "nas_id inválido (use letras, números, '-', '_' ou '.')"}
    metrics = body.get("metrics")
    if not isinstance(metrics, dict):
        return 400, {"ok": False, "error": "campo 'metrics' ausente ou inválido"}
    metrics = apply_core_average(dict(metrics))  # BSL-42: média dos cores mesmo com agente antigo
    if body.get("agent_version") is not None and metrics.get("agent_version") is None:
        metrics["agent_version"] = body.get("agent_version")  # BSL-43
    if isinstance(metrics.get("errors"), list):
        # BSL-31: agentes remotos antigos ainda podem enviar "Memória RAM crítica: ..."
        metrics = dict(metrics)
        metrics["errors"] = drop_ram_errors(metrics["errors"])
        if "error_count" in metrics:
            metrics["error_count"] = len(metrics["errors"])
    name = _remote_clean_str(body.get("nas_name"), 60) or nas_id.upper()
    site = _remote_clean_str(body.get("site"), 60)
    _remote_load_meta()
    now = time.time()
    fresh = bool(body.get("reconnected") or body.get("fresh"))
    with _remote_lock:
        _remote_dedupe_locked()
        # registros antigos do mesmo NAS remoto sob outro ID (ex.: 'nas7' / 'NAS-7' / IP antigo)
        alias = {"nas_id": nas_id, "nas_name": name}
        equiv = [k for k in _remote_meta.keys()
                 if k != nas_id and _remote_same_agent(k, _remote_meta.get(k), nas_id, alias)]
        if nas_id not in _remote_meta and not equiv and len(_remote_meta) >= REMOTE_MAX_AGENTS:
            return 429, {"ok": False, "error": "limite de NAS remotos atingido"}
        cands = ([nas_id] if nas_id in _remote_meta else []) + equiv
        src = max(cands, key=lambda k: _remote_ls(_remote_meta.get(k))) if cands else None
        prev = dict(_remote_meta.get(src) or {}) if src is not None else {}
        firsts = [float(_remote_meta[k].get("first_seen") or 0) for k in cands
                  if isinstance(_remote_meta.get(k), dict) and _remote_meta[k].get("first_seen")]
        if firsts:
            prev["first_seen"] = min(firsts)
        if src is not None and src != nas_id:
            if src in _remote_snaps and nas_id not in _remote_snaps:
                _remote_snaps[nas_id] = _remote_snaps[src]
            if src in _remote_extras and nas_id not in _remote_extras:
                _remote_extras[nas_id] = _remote_extras[src]
        for k in cands:
            if k != nas_id:
                _remote_meta.pop(k, None)
                _remote_snaps.pop(k, None)
                _remote_extras.pop(k, None)
                log("remoto %s: registro duplicado antigo '%s' removido (mesmo NAS)" % (nas_id, k))
        prev_ls = float(prev.get("last_seen") or 0)
        was_offline = bool(prev_ls and (now - prev_ls) > REMOTE_ONLINE_SEC)
        had_snapshot = nas_id in _remote_snaps
        prev_errs = set()
        ps = _remote_snaps.get(nas_id)
        if isinstance(ps, dict):
            prev_errs = set(str(e) for e in (ps.get("errors") or []) if e)
        prev_extra_errs = _remote_extra_problem_count(_remote_extras.get(nas_id))
        meta = {
            "nas_id": nas_id, "nas_name": name, "site": site,
            "last_seen": now, "remote_ip": remote_ip,
            "first_seen": prev.get("first_seen") or now,
            "nas_ip": _remote_clean_str(body.get("nas_ip") or body.get("local_ip") or (metrics.get("local_ip") if isinstance(metrics, dict) else "") or (metrics.get("ip") if isinstance(metrics, dict) else ""), 45) or prev.get("nas_ip") or "",
        }
        for k in ("last_reconnect_at", "last_reconnect_epoch", "reconnects"):
            if k in prev:
                meta[k] = prev[k]
        # snapshot sempre substituído por inteiro pelo envio mais recente (sem herdar erros antigos)
        _remote_snaps[nas_id] = metrics
        ex = _remote_clean_extra(body)
        if ex is not None:
            old_ex = _remote_extras.get(nas_id) or {}
            merged = dict(ex)
            if not fresh:
                # envio normal sem algum bloco (coleta parcial): mantém o anterior só desse bloco
                for k, v in old_ex.items():
                    merged.setdefault(k, v)
            _remote_extras[nas_id] = merged
        elif fresh or was_offline:
            # reconexão com coleta limpa que não trouxe portas/Docker/ZFS: descarta dados antigos
            _remote_extras.pop(nas_id, None)
        reconnected = was_offline or (fresh and had_snapshot) or (fresh and bool(prev_ls))
        if reconnected:
            meta["last_reconnect_at"] = fmt(now_local())
            meta["last_reconnect_epoch"] = now
            meta["reconnects"] = int(prev.get("reconnects") or 0) + 1
        _remote_meta[nas_id] = meta
        new_errs = set(str(e) for e in (metrics.get("errors") or []) if e)
        cleared = sorted(prev_errs - new_errs)
        new_extra_errs = _remote_extra_problem_count(_remote_extras.get(nas_id))
    _remote_save_meta()
    if metrics.get("temp_c") is not None:
        record_temp_daily("remote:" + nas_id, metrics.get("temp_c"))
    try:
        tgc_r = _load_telegram()
        if tgc_r and tgc_r.get("enabled", True):
            _tg_eval_useful(_tg_useful_remote_servers())
    except Exception:
        pass
    if reconnected:
        log("remoto %s: reconectado%s — estado online e snapshot substituído pelo envio atual%s" % (
            nas_id, " após ficar offline" if was_offline else " (coleta completa nova)",
            ("; %d erro(s) antigo(s) removido(s)" % len(cleared)) if cleared else ""))
    elif (cleared or new_extra_errs < prev_extra_errs) and not new_errs:
        log("remoto %s: erros resolvidos removidos do snapshot (%d)" % (nas_id, len(cleared)))
    return 200, {"ok": True, "nas_id": nas_id, "next_push_hint_sec": None, "server_time": fmt(now_local()),
                 "reconnected": bool(reconnected)}


def _remote_extra_problem_count(ex):
    if not isinstance(ex, dict):
        return 0
    n = 0
    for c in ex.get("docker_containers") or []:
        if isinstance(c, dict) and c.get("state") and c.get("state") not in ("running",):
            n += 1
    for p in ex.get("zfs_pools") or []:
        if isinstance(p, dict) and p.get("status") and p.get("status") != "ONLINE":
            n += 1
    for p in ex.get("docker_ports") or []:
        d = p.get("docker") if isinstance(p, dict) else None
        if isinstance(d, dict) and d.get("state") and d.get("state") != "running":
            n += 1
    return n


def remote_list(include_metrics=True):
    _remote_load_meta()
    now = time.time()
    out = []
    with _remote_lock:
        _dedup_changed = _remote_dedupe_locked()
        for k in sorted(_remote_meta.keys(), key=lambda x: (float((_remote_meta[x] or {}).get("first_seen") or 0), x)):
            m = _remote_meta[k]
            ls = float(m.get("last_seen") or 0)
            age = max(0, int(now - ls)) if ls else None
            item = {
                "nas_id": k,
                "nas_name": m.get("nas_name") or k.upper(),
                "site": m.get("site") or "",
                "online": bool(ls and (now - ls) <= REMOTE_ONLINE_SEC),
                "last_seen_sec": age,
                "last_seen_brt": fmt(datetime.fromtimestamp(ls, TZ)) if ls else None,
                "last_seen_epoch": ls or None,
                "remote_ip": m.get("remote_ip"),
                "nas_ip": m.get("nas_ip") or "",
                "local_ip": m.get("nas_ip") or "",
                "origin": "api",
                "added_via": "API",
                "first_seen": m.get("first_seen"),
                "has_metrics": k in _remote_snaps,
                "last_reconnect_at": m.get("last_reconnect_at"),
            }
            last_cmd, pend_cnt = remote_cmd_view(k)  # v1.0.1: inclui lote "todos"
            item["last_command"] = last_cmd
            item["pending_commands_count"] = pend_cnt
            r_mn, r_mx = get_temp_daily("remote:" + k)
            if r_mn is not None and r_mx is not None:
                item["temp_min_day"] = r_mn
                item["temp_max_day"] = r_mx
            if include_metrics:
                snap = _remote_snaps.get(k)
                item["metrics"] = json.loads(json.dumps(snap)) if isinstance(snap, dict) else None
                if isinstance(item["metrics"], dict) and r_mn is not None and r_mx is not None:
                    item["metrics"]["temp_min_day"] = r_mn
                    item["metrics"]["temp_max_day"] = r_mx
                if isinstance(item["metrics"], dict) and isinstance(item["metrics"].get("errors"), list):
                    item["metrics"]["errors"] = drop_ram_errors(item["metrics"]["errors"])
                    if "error_count" in item["metrics"]:
                        item["metrics"]["error_count"] = len(item["metrics"]["errors"])
                ex = _remote_extras.get(k)
                if isinstance(ex, dict):
                    item.update(json.loads(json.dumps(ex)))
            out.append(item)
    if _dedup_changed:
        _remote_save_meta()
    return out


def remote_delete(nas_id):
    nas_id = _remote_clean_str(nas_id, 40).lower()
    _remote_load_meta()
    with _remote_lock:
        targets = [k for k in list(_remote_meta.keys())
                   if k == nas_id or (remote_canon_id(k) and remote_canon_id(k) == remote_canon_id(nas_id))
                   or (nas_id in _remote_meta and _remote_same_agent(k, _remote_meta.get(k), nas_id, _remote_meta.get(nas_id)))]
        if not targets:
            return False
        for k in targets:
            _remote_meta.pop(k, None)
            _remote_snaps.pop(k, None)
            _remote_extras.pop(k, None)
            with _remote_cmd_lock:
                _remote_cmds.pop(remote_canon_id(k) or k, None)
    _remote_save_meta()
    return True


# ---------------------------------------------------------------------------
# Fila segura de comandos para NAS remotos (somente em memória, TTL curto)
# ---------------------------------------------------------------------------
REMOTE_CMD_TTL_SEC = float(os.environ.get("REMOTE_CMD_TTL_SEC", "300"))
REMOTE_CMD_HIST_TTL_SEC = 1800.0
REMOTE_CMD_ACTIONS = ("reboot", "app_upgrade", "rescan")
REMOTE_CMD_RUNNING_MAX_SEC = 1200.0
REMOTE_CMD_ACTIVE = ("queued", "dispatched", "running")


def _cmd_clamp_progress(v, default=None):
    """Converte progresso para inteiro 0..100 (ou default se inválido)."""
    if v is None or isinstance(v, bool):
        return default
    try:
        n = int(round(float(v)))
    except Exception:
        return default
    return max(0, min(100, n))


def _cmd_default_progress(c):
    st = c.get("status")
    if st in ("done", "ok"):
        return 100
    if st == "queued":
        return 15 if c.get("action") == "reboot" else 10
    if st == "dispatched":
        return 25
    return 0
_remote_cmd_lock = threading.RLock()
_remote_cmds = {}        # canon_nas_id -> [cmd_dict, ...]


def _remote_resolve_agent(nas_id):
    """Resolve nas_id (exato ou canônico) em _remote_meta. Retorna (real_key, meta_copy, online)."""
    raw = _remote_clean_str(nas_id, 40).lower()
    if not raw:
        return None, None, False
    _remote_load_meta()
    canon = remote_canon_id(raw)
    now = time.time()
    with _remote_lock:
        key = None
        if raw in _remote_meta:
            key = raw
        elif canon:
            for k in _remote_meta:
                if remote_canon_id(k) == canon:
                    key = k
                    break
        if not key:
            return None, None, False
        meta = dict(_remote_meta[key])
        ls = float(meta.get("last_seen") or 0)
        online = bool(ls and (now - ls) <= REMOTE_ONLINE_SEC)
        return key, meta, online


def _remote_cmd_prune_locked(now=None):
    now = time.time() if now is None else float(now)
    for ck in list(_remote_cmds.keys()):
        lst = _remote_cmds.get(ck) or []
        kept = []
        for c in lst:
            if c.get("status") in ("queued", "dispatched") and now > float(c.get("expires_at") or 0):
                c["status"] = "expired"
                c["message"] = "Comando expirou sem resposta do agente remoto."
                c["message_key"] = "cmd.expired"
                c["message_vars"] = {}
                c["updated_at"] = now
            elif c.get("status") == "running" and now - float(c.get("updated_at") or 0) > REMOTE_CMD_RUNNING_MAX_SEC:
                c["status"] = "expired"
                c["message"] = "Comando em execução sem atualização do agente remoto há muito tempo."
                c["message_key"] = "cmd.runningStale"
                c["message_vars"] = {}
                c["updated_at"] = now
            upd = float(c.get("updated_at") or c.get("created_at") or 0)
            if now - upd <= REMOTE_CMD_HIST_TTL_SEC:
                kept.append(c)
        if kept:
            _remote_cmds[ck] = kept[-20:]
        else:
            _remote_cmds.pop(ck, None)


def _cmd_i18n_fields(c):
    """Chaves estruturadas para o banner traduzir em tempo real."""
    if not isinstance(c, dict):
        return {}
    st = str(c.get("status") or "")
    action = str(c.get("action") or "")
    key = c.get("message_key")
    vars_ = dict(c.get("message_vars") or {})
    if not key:
        if st == "queued":
            key = "cmd.queued"
        elif st == "dispatched":
            key = "cmd.dispatched"
        elif st == "expired":
            key = "cmd.expired"
        elif st in ("ok", "done"):
            key = "cmd.done"
        elif st == "error":
            key = "cmd.error"
        elif st == "running":
            key = "cmd.running"
        else:
            key = "cmd.status"
    if action and "action" not in vars_:
        vars_["action"] = action
    if c.get("target") and "target" not in vars_:
        vars_["target"] = c.get("target")
    return {"message_key": key, "message_vars": vars_}


def _remote_cmd_public(c):
    if not isinstance(c, dict):
        return None
    ts = float(c.get("updated_at") or c.get("created_at") or 0)
    out = {
        "id": c.get("id"),
        "action": c.get("action"),
        "target": c.get("target"),
        "status": c.get("status"),
        "message": c.get("message") or "",
        "progress": _cmd_clamp_progress(c.get("progress"), _cmd_default_progress(c)),
        "ts": ts or None,
        "ts_brt": fmt(datetime.fromtimestamp(ts, TZ)) if ts else None,
    }
    out.update(_cmd_i18n_fields(c))
    if c.get("batch"):
        out["batch"] = True
        out["batch_scope"] = c.get("batch_scope")
        out["batch_total"] = c.get("batch_total")
    return out


def remote_cmd_summary(nas_id):
    """Retorna (last_command_dict_or_None, pending_count) para um NAS remoto."""
    ck = remote_canon_id(nas_id) or str(nas_id or "").lower()
    if not ck:
        return None, 0
    now = time.time()
    with _remote_cmd_lock:
        _remote_cmd_prune_locked(now)
        lst = _remote_cmds.get(ck) or []
        if not lst:
            return None, 0
        pending = sum(1 for c in lst if c.get("status") in REMOTE_CMD_ACTIVE)
        last = max(lst, key=lambda c: float(c.get("updated_at") or c.get("created_at") or 0))
        return _remote_cmd_public(last), pending


def remote_enqueue_command(nas_id, action, params=None, requested_by=None):
    """Enfileira um comando permitido (whitelist) em memória para um NAS remoto online."""
    action = str(action or "").strip().lower()
    if action not in REMOTE_CMD_ACTIONS:
        return 400, {"ok": False, "error": "Ação remota não permitida."}
    real_key, meta, online = _remote_resolve_agent(nas_id)
    if not real_key or not meta:
        return 404, {"ok": False, "error": "NAS remoto não encontrado."}
    if not online:
        return 409, {"ok": False, "error": "Este NAS remoto está offline no momento."}
    nas_name = meta.get("nas_name") or real_key.upper()
    params = params if isinstance(params, dict) else {}
    clean_params = {}
    target_label = None
    if action == "app_upgrade":
        app_name = str(params.get("app_name") or params.get("app") or "").strip()
        if not APP_NAME_RE.match(app_name):
            return 400, {"ok": False, "error": "Nome de app inválido."}
        is_custom = bool(params.get("custom_app"))
        img_up = bool(params.get("image_updates_available"))
        with _remote_lock:
            ex = _remote_extras.get(real_key) or {}
            for a in ex.get("truenas_apps") or []:
                if isinstance(a, dict) and str(a.get("name") or "") == app_name:
                    is_custom = is_custom or bool(a.get("custom_app"))
                    img_up = img_up or bool(a.get("image_updates_available"))
                    break
        clean_params = {
            "app_name": app_name,
            "custom_app": is_custom,
            "image_updates_available": img_up,
        }
        target_label = app_name
    elif action == "reboot":
        clean_params = {"delay": 3}
    elif action == "rescan":
        clean_params = {}

    ck = remote_canon_id(real_key) or real_key
    now = time.time()
    with _remote_cmd_lock:
        _remote_cmd_prune_locked(now)
        lst = _remote_cmds.setdefault(ck, [])
        for existing in lst:
            if existing.get("status") in REMOTE_CMD_ACTIVE and existing.get("action") == action and existing.get("target") == target_label:
                if action == "rescan":
                    return 200, {
                        "ok": True, "queued": True, "cmd_id": existing["id"],
                        "nas_id": real_key, "nas_name": nas_name, "action": action,
                        "message": "Atualização de %s já está na fila para o agente remoto." % nas_name,
                    }
                return 409, {"ok": False, "error": "Já existe um comando igual pendente para %s." % nas_name}
        cmd = {
            "id": secrets.token_hex(8),
            "nas_id": real_key,
            "action": action,
            "params": clean_params,
            "target": target_label,
            "status": "queued",
            "progress": 15 if action == "reboot" else 10,
            "message": "Comando enfileirado; aguardando o agente remoto buscar…",
            "message_key": "cmd.queued",
            "message_vars": {"action": action},
            "requested_by": _remote_clean_str(requested_by, 40),
            "created_at": now,
            "updated_at": now,
            "expires_at": now + REMOTE_CMD_TTL_SEC,
        }
        lst.append(cmd)
        if len(lst) > 20:
            del lst[:-20]

    if action == "reboot":
        msg = "Reinício de %s enfileirado para o agente remoto (executa em até ~15 s)." % nas_name
    elif action == "app_upgrade":
        msg = "Upgrade de %s em %s enfileirado para o agente remoto (executa em até ~15 s)." % (target_label, nas_name)
    else:
        msg = "Atualização imediata de %s solicitada ao agente remoto." % nas_name
    return 200, {
        "ok": True,
        "queued": True,
        "cmd_id": cmd["id"],
        "nas_id": real_key,
        "nas_name": nas_name,
        "action": action,
        "target": target_label,
        "message": msg,
    }


def remote_dispatch_commands(nas_id):
    """Entrega comandos pendentes (queued) e reenvia dispatched sem progresso."""
    raw = str(nas_id or "").strip()
    real_key, meta, _online = _remote_resolve_agent(raw)
    ck = remote_canon_id(real_key or raw) or raw.lower()
    if not ck:
        return []
    now = time.time()
    out = []
    with _remote_cmd_lock:
        _remote_cmd_prune_locked(now)
        keys = [ck]
        if real_key:
            keys.append(remote_canon_id(real_key) or real_key)
            keys.append(str(real_key).lower())
        seen_keys = []
        for key in keys:
            if key and key not in seen_keys:
                seen_keys.append(key)
        cmds = []
        for key in seen_keys:
            for c in _remote_cmds.get(key) or []:
                if c not in cmds:
                    cmds.append(c)
        if not cmds:
            # fallback: procura a fila pelo ID canônico em qualquer chave
            for key, lst in list(_remote_cmds.items()):
                if remote_canon_id(key) == ck or key == ck:
                    cmds.extend(lst or [])
        for c in cmds:
            st = c.get("status")
            if now > float(c.get("expires_at") or 0):
                continue
            deliver = False
            if st == "queued":
                deliver = True
            elif st == "dispatched":
                last = float(c.get("dispatched_at") or c.get("updated_at") or 0)
                n = int(c.get("dispatch_count") or 1)
                if n < 12 and (now - last) >= 3.0:
                    deliver = True
            if not deliver:
                continue
            c["status"] = "dispatched"
            c["progress"] = max(_cmd_clamp_progress(c.get("progress"), 0), 25)
            c["dispatched_at"] = now
            c["updated_at"] = now
            c["dispatch_count"] = int(c.get("dispatch_count") or 0) + 1
            c["message"] = "Comando entregue ao agente remoto; executando…"
            c["message_key"] = "cmd.dispatched"
            c["message_vars"] = {"action": c.get("action") or ""}
            out.append({
                "id": c["id"],
                "action": c["action"],
                "params": dict(c.get("params") or {}),
                "created_at": c["created_at"],
            })
    return out


def remote_record_command_result(nas_id, cmd_id, ok, message="", details=None, status=None, progress=None):
    """Registra o resultado (ou progresso parcial) de um comando executado pelo agente remoto.

    status: "running" (parcial, mantém o comando ativo), "done"/"ok" ou "error".
    Sem status explícito, usa o booleano ok (compatível com agentes antigos)."""
    ck = remote_canon_id(nas_id) or str(nas_id or "").strip().lower()
    cid = _remote_clean_str(cmd_id, 40)
    if not ck or not cid:
        return 400, {"ok": False, "error": "id e cmd_id são obrigatórios."}
    st = str(status or "").strip().lower()
    if st in ("ok", "success", "done", "completed"):
        st = "done"
    elif st in ("error", "failed", "fail"):
        st = "error"
    elif st in ("running", "progress", "in_progress"):
        st = "running"
    else:
        st = "done" if ok else "error"
    pr = _cmd_clamp_progress(progress, None)
    now = time.time()
    msg = _remote_clean_str(message, 300)
    with _remote_cmd_lock:
        _remote_cmd_prune_locked(now)
        for c in _remote_cmds.get(ck) or []:
            if c.get("id") == cid:
                cur = c.get("status")
                if st == "running":
                    if cur in ("done", "ok", "error", "expired"):
                        # já finalizado (ex.: snapshot do rescan já chegou): ignora progresso atrasado
                        return 200, {"ok": True, "cmd_id": cid, "status": cur, "ignored": True}
                    c["status"] = "running"
                    if pr is not None:
                        c["progress"] = max(_cmd_clamp_progress(c.get("progress"), 0), min(pr, 99))
                    else:
                        c["progress"] = _cmd_clamp_progress(c.get("progress"), 25)
                    if msg:
                        c["message"] = msg
                        c["message_key"] = "cmd.running"
                        c["message_vars"] = {"detail": msg}
                    c["updated_at"] = now
                    return 200, {"ok": True, "cmd_id": cid, "status": "running", "progress": c.get("progress")}
                c["status"] = "ok" if st == "done" else "error"
                if st == "done":
                    c["progress"] = 100
                elif pr is not None:
                    c["progress"] = pr
                else:
                    c["progress"] = _cmd_clamp_progress(c.get("progress"), 0)
                c["message"] = msg or ("Comando concluído com sucesso." if st == "done" else "Falha ao executar o comando no NAS remoto.")
                c["message_key"] = "cmd.done" if st == "done" else "cmd.error"
                c["message_vars"] = {"detail": c["message"]}
                c["updated_at"] = now
                log("remoto %s: comando %s (%s) -> %s: %s" % (
                    c.get("nas_id") or ck, c.get("action"), cid[:8], c["status"], c["message"][:160]))
                return 200, {"ok": True, "cmd_id": cid, "status": c["status"]}
    return 404, {"ok": False, "error": "Comando não encontrado ou expirado."}


def remote_finish_rescan_on_push(nas_id):
    """Um push do agente remoto finaliza um rescan que estava aguardando o novo snapshot."""
    ck = remote_canon_id(nas_id) or str(nas_id or "").strip().lower()
    if not ck:
        return 0
    now = time.time()
    n = 0
    with _remote_cmd_lock:
        for c in _remote_cmds.get(ck) or []:
            if c.get("action") != "rescan":
                continue
            st = c.get("status")
            # running = agente novo já sinalizou a coleta; dispatched há >3s = agente antigo sem progresso
            if st == "running" or (st == "dispatched" and now - float(c.get("dispatched_at") or now) > 3.0):
                c["status"] = "ok"
                c["progress"] = 100
                c["message"] = "Snapshot atualizado enviado ao Monitor NAS."
                c["message_key"] = "cmd.rescanDone"
                c["message_vars"] = {}
                c["updated_at"] = now
                n += 1
    return n


# ---------------------------------------------------------------------------
# Progresso de comandos nos NAS locais (NAS-1, NAS-3...): upgrade de app / reinício
# ---------------------------------------------------------------------------
LOCAL_CMD_HIST_TTL_SEC = 1800.0
LOCAL_JOB_POLL_SEC = 3.0
LOCAL_JOB_MAX_SEC = 900.0
_local_cmd_lock = threading.Lock()
_local_cmds = {}   # ip -> cmd dict


def _local_cmd_set(ip, **kw):
    now = time.time()
    with _local_cmd_lock:
        if kw.pop("_new", False) or ip not in _local_cmds:
            c = {"id": secrets.token_hex(8), "created_at": now}
            _local_cmds[ip] = c
        else:
            c = _local_cmds[ip]
        c.update(kw)
        c["updated_at"] = now
        return c.get("id")


def _local_cmd_update_if(ip, cid, **kw):
    with _local_cmd_lock:
        c = _local_cmds.get(ip)
        if not c or c.get("id") != cid:
            return False
        c.update(kw)
        c["updated_at"] = time.time()
        return True


def local_cmd_public(ip):
    now = time.time()
    with _local_cmd_lock:
        c = _local_cmds.get(ip)
        if not c:
            return None
        ts = float(c.get("updated_at") or 0)
        if now - ts > LOCAL_CMD_HIST_TTL_SEC:
            _local_cmds.pop(ip, None)
            return None
        out = {
            "id": c.get("id"), "action": c.get("action"), "target": c.get("target"),
            "status": c.get("status"), "message": c.get("message") or "",
            "progress": _cmd_clamp_progress(c.get("progress"), 0),
            "ts": ts or None,
            "ts_brt": fmt(datetime.fromtimestamp(ts, TZ)) if ts else None,
        }
        out.update(_cmd_i18n_fields(c))
        return out


def _tn_job_info(ip, cfg_tn, job_id):
    """Consulta core/get_jobs. Retorna (state, percent, description, error) ou None."""
    data, st = _tn_request(ip, cfg_tn, "GET", "/api/v2.0/core/get_jobs?id=%d" % int(job_id))
    if st != 200:
        return None
    jobs = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    for j in jobs:
        if isinstance(j, dict) and (j.get("id") == job_id or len(jobs) == 1):
            pr = j.get("progress") if isinstance(j.get("progress"), dict) else {}
            key = (cfg_tn or {}).get("key") or ""
            desc = _remote_clean_str(pr.get("description") or "", 200)
            err = _remote_clean_str(j.get("error") or "", 200)
            if key:
                desc = desc.replace(key, "***")
                err = err.replace(key, "***")
            return str(j.get("state") or "").upper(), _cmd_clamp_progress(pr.get("percent"), None), desc, err
    return None


def _local_upgrade_watch(ip, cfg_tn, app_name, job_id, cid):
    t0 = time.time()
    fails = 0
    try:
        while time.time() - t0 < LOCAL_JOB_MAX_SEC:
            time.sleep(LOCAL_JOB_POLL_SEC)
            info = _tn_job_info(ip, cfg_tn, job_id)
            if info is None:
                fails += 1
                if fails >= 20:
                    break
                continue
            fails = 0
            state, pct, desc, err = info
            if state == "SUCCESS":
                _local_cmd_update_if(ip, cid, status="ok", progress=100,
                                     message="Upgrade de %s concluído no TrueNAS." % app_name)
                return
            if state in ("FAILED", "ABORTED"):
                _local_cmd_update_if(ip, cid, status="error",
                                     message=("Upgrade de %s falhou no TrueNAS%s" % (app_name, (": " + err) if err else "."))[:300])
                return
            kw = {"status": "running"}
            if pct is not None:
                kw["progress"] = max(10, min(99, pct))
            kw["message"] = ("Atualizando %s: %s" % (app_name, desc)) if desc else ("Atualizando %s no TrueNAS…" % app_name)
            if not _local_cmd_update_if(ip, cid, **kw):
                return
        _local_cmd_update_if(ip, cid, status="ok", progress=100,
                             message="Upgrade de %s enviado; acompanhamento do job encerrado. Confira o app no TrueNAS." % app_name)
    except Exception as e:
        _local_cmd_update_if(ip, cid, status="error", message="Falha ao acompanhar o upgrade (%s)." % type(e).__name__)
    finally:
        try:
            invalidate_apps(ip)
        except Exception:
            pass


def local_track_upgrade(ip, cfg_tn, app_name, job_id):
    if isinstance(job_id, int) and not isinstance(job_id, bool):
        cid = _local_cmd_set(ip, _new=True, action="app_upgrade", target=app_name, status="running", progress=10,
                             message="Upgrade de %s iniciado no TrueNAS; acompanhando o progresso…" % app_name, job_id=job_id)
        threading.Thread(target=_local_upgrade_watch, args=(ip, dict(cfg_tn), app_name, job_id, cid), daemon=True).start()
        return cid
    return _local_cmd_set(ip, _new=True, action="app_upgrade", target=app_name, status="ok", progress=100,
                          message="Upgrade de %s iniciado no TrueNAS (sem job para acompanhar)." % app_name, job_id=None)


def local_track_reboot(ip, name):
    return _local_cmd_set(ip, _new=True, action="reboot", target=None, status="ok", progress=100,
                          message="Reinício de %s aceito pelo TrueNAS." % name)


# ---------------------------------------------------------------------------
# v1.0.1: atualizar TODOS os apps com atualização disponível de um NAS (botão "↑ Atualizar (N)")
# Os apps são atualizados um de cada vez (fila sequencial), no servidor para NAS locais e
# enfileirando um comando por vez para o agente remoto (funciona com agentes 1.0.0).
# ---------------------------------------------------------------------------
UPG_BATCH_ITEM_MAX_SEC = 1200.0
_upg_batch_lock = threading.RLock()
_upg_batches = {}   # ("local", ip) | ("remote", ck) -> batch


def _upg_batch_public(b):
    total = len(b["apps"])
    ts = float(b.get("updated_at") or 0)
    return {
        "id": b["id"], "action": "app_upgrade", "target": b.get("target"),
        "status": b["status"], "message": b.get("message") or "",
        "progress": int(max(0, min(100, b.get("progress") or 0))),
        "batch": True, "batch_scope": b.get("scope") or "all", "batch_total": total, "batch_index": min(b.get("index", 0) + 1, total),
        "batch_apps": [a["name"] for a in b["apps"]],
        "batch_failed": list(b.get("failed") or []),
        "message_key": "cmd.batchRunning" if b.get("status") == "running" else ("cmd.done" if b.get("status") in ("ok", "done") else "cmd.error"),
        "message_vars": {"index": min(b.get("index", 0) + 1, total), "total": total, "app": (b["apps"][min(b.get("index", 0), total - 1)]["name"] if b.get("apps") else "")},
        "ts": ts or None,
        "ts_brt": fmt(datetime.fromtimestamp(ts, TZ)) if ts else None,
    }


def _upg_batch_get(key):
    with _upg_batch_lock:
        return _upg_batches.get(key)


def _upg_batch_active(key):
    b = _upg_batch_get(key)
    return bool(b and b.get("status") == "running")


def _upg_batch_new(key, kind, apps, requested_by, scope="all"):
    now = time.time()
    b = {"id": secrets.token_hex(8), "kind": kind, "apps": apps, "index": 0, "done": 0, "failed": [],
         "status": "running", "progress": 2, "current_cmd": None, "item_started": now,
         "requested_by": requested_by, "created_at": now, "updated_at": now, "target": None}
    b["scope"] = scope
    if scope == "all":
        b["target"] = "todos (%d apps)" % len(apps)
    elif len(apps) == 1:
        b["target"] = apps[0]["name"]
    else:
        b["target"] = "selecionados (%d apps)" % len(apps)
    b["message"] = "Atualizando 1/%d: %s… aguardando início" % (len(apps), apps[0]["name"])
    with _upg_batch_lock:
        _upg_batches[key] = b
    return b


def _upg_batch_progress(b, item_pct):
    total = max(1, len(b["apps"]))
    item_pct = max(0, min(100, float(item_pct or 0)))
    return int(max(1, min(99, round((b["index"] * 100 + item_pct) / total))))


def _local_cmd_active(ip):
    lc = local_cmd_public(ip)
    return bool(lc and lc.get("status") in ("queued", "dispatched", "running"))


def local_cmd_view(ip):
    """last_command do NAS local: lote 'todos' em andamento (ou mais recente) tem prioridade."""
    lc = local_cmd_public(ip)
    b = _upg_batch_get(("local", ip))
    if b:
        if b["status"] == "running" or not lc or float(b.get("updated_at") or 0) >= float(lc.get("ts") or 0):
            if b["status"] != "running" and time.time() - float(b.get("updated_at") or 0) > LOCAL_CMD_HIST_TTL_SEC:
                return lc
            return _upg_batch_public(b)
    return lc


def _local_wait_job(ip, cfg_tn, job_id, on_pct):
    t0 = time.time()
    fails = 0
    while time.time() - t0 < LOCAL_JOB_MAX_SEC:
        time.sleep(LOCAL_JOB_POLL_SEC)
        info = _tn_job_info(ip, cfg_tn, job_id)
        if info is None:
            fails += 1
            if fails >= 20:
                return True, "acompanhamento do job encerrado"
            continue
        fails = 0
        state, pct, desc, err = info
        if state == "SUCCESS":
            return True, ""
        if state in ("FAILED", "ABORTED"):
            return False, err or state.lower()
        if pct is not None:
            on_pct(pct, desc)
    return True, "tempo máximo de acompanhamento atingido"


def _local_batch_worker(ip, cfg_tn, b):
    key = ("local", ip)
    total = len(b["apps"])
    try:
        for i, app in enumerate(b["apps"]):
            name = app["name"]
            with _upg_batch_lock:
                b["index"] = i
                b["progress"] = _upg_batch_progress(b, 5)
                b["message"] = "Atualizando %d/%d: %s… enviando ao TrueNAS" % (i + 1, total, name)
                b["updated_at"] = time.time()
            ok, detail, job = _tn_app_upgrade(ip, cfg_tn, name)
            if ok and isinstance(job, int) and not isinstance(job, bool):
                def on_pct(pct, desc, i=i, name=name):
                    with _upg_batch_lock:
                        if b["status"] != "running" or b["index"] != i:
                            return
                        b["progress"] = _upg_batch_progress(b, max(10, pct))
                        b["message"] = ("Atualizando %d/%d: %s… %d%%" % (i + 1, total, name, int(pct))) + ((" · " + desc) if desc else "")
                        b["updated_at"] = time.time()
                ok, detail = _local_wait_job(ip, cfg_tn, job, on_pct)
            with _upg_batch_lock:
                if ok:
                    b["done"] += 1
                else:
                    b["failed"].append(name)
                    log("lote upgrade %s: %s falhou (%s)" % (ip, name, str(detail)[:120]))
                b["updated_at"] = time.time()
        try:
            invalidate_apps(ip)
        except Exception:
            pass
        with _upg_batch_lock:
            names = ", ".join(a["name"] for a in b["apps"])
            if not b["failed"]:
                b["status"] = "ok"
                b["progress"] = 100
                if b.get("scope") != "all" and total == 1:
                    b["message"] = "Upgrade de %s concluído no TrueNAS." % names
                elif b.get("scope") != "all":
                    b["message"] = "Os %d apps selecionados foram atualizados: %s." % (total, names)
                else:
                    b["message"] = "Todos os %d apps foram atualizados: %s." % (total, names)
            else:
                b["status"] = "error"
                b["message"] = "Atualização em lote terminou: %d de %d OK; falhou: %s." % (b["done"], total, ", ".join(b["failed"]))
            b["updated_at"] = time.time()
    except Exception as e:
        with _upg_batch_lock:
            b["status"] = "error"
            b["message"] = "Falha ao atualizar em lote (%s)." % type(e).__name__
            b["updated_at"] = time.time()


def local_start_batch(ip, cfg_tn, apps, requested_by=None, scope="all"):
    if _upg_batch_active(("local", ip)) or _local_cmd_active(ip):
        return 409, {"ok": False, "error": "Já existe uma atualização em andamento neste NAS. Aguarde terminar."}
    b = _upg_batch_new(("local", ip), "local", apps, requested_by, scope)
    threading.Thread(target=_local_batch_worker, args=(ip, dict(cfg_tn), b), daemon=True).start()
    names = ", ".join(a["name"] for a in apps)
    if scope == "all":
        msg = "Atualização de todos os %d apps iniciada no TrueNAS, um de cada vez: %s." % (len(apps), names)
    elif len(apps) == 1:
        msg = "Atualização de %s iniciada no TrueNAS." % names
    else:
        msg = "Atualização dos %d apps selecionados iniciada no TrueNAS, um de cada vez: %s." % (len(apps), names)
    return 200, {"ok": True, "batch": True, "total": len(apps), "apps": [a["name"] for a in apps], "message": msg}


def _remote_batch_enqueue_current(ck, b):
    app = b["apps"][b["index"]]
    code, resp = remote_enqueue_command(b["nas_id"], "app_upgrade", {
        "app_name": app["name"], "custom_app": app.get("custom_app"),
        "image_updates_available": app.get("image_updates_available")}, requested_by=b.get("requested_by"))
    with _upg_batch_lock:
        b["item_started"] = time.time()
        if code == 200:
            b["current_cmd"] = resp.get("cmd_id")
        else:
            b["current_cmd"] = None
            b["_enqueue_error"] = resp.get("error") or ("HTTP %d" % code)
        b["updated_at"] = time.time()
    return code


def remote_start_batch(nas_id, apps, requested_by=None, scope="all"):
    real_key, meta, online = _remote_resolve_agent(nas_id)
    if not real_key or not meta:
        return 404, {"ok": False, "error": "NAS remoto não encontrado."}
    if not online:
        return 409, {"ok": False, "error": "Este NAS remoto está offline no momento."}
    ck = remote_canon_id(real_key) or real_key
    nas_name = meta.get("nas_name") or real_key.upper()
    if _upg_batch_active(("remote", ck)):
        return 409, {"ok": False, "error": "Já existe uma atualização em lote em andamento em %s." % nas_name}
    with _remote_cmd_lock:
        busy = any(c.get("status") in REMOTE_CMD_ACTIVE and c.get("action") == "app_upgrade" for c in (_remote_cmds.get(ck) or []))
    if busy:
        return 409, {"ok": False, "error": "Já existe um upgrade em andamento em %s. Aguarde terminar." % nas_name}
    b = _upg_batch_new(("remote", ck), "remote", apps, requested_by, scope)
    b["nas_id"] = real_key
    b["message"] = "Atualizando 1/%d: %s… aguardando o agente remoto" % (len(apps), apps[0]["name"])
    code = _remote_batch_enqueue_current(ck, b)
    if code != 200:
        with _upg_batch_lock:
            _upg_batches.pop(("remote", ck), None)
        return code, {"ok": False, "error": b.get("_enqueue_error") or "Não foi possível enfileirar o upgrade."}
    names = ", ".join(a["name"] for a in apps)
    if scope == "all":
        msg = "Atualização de todos os %d apps de %s enfileirada, um de cada vez: %s." % (len(apps), nas_name, names)
    elif len(apps) == 1:
        msg = "Upgrade de %s em %s enfileirado para o agente remoto (executa em até ~15 s)." % (names, nas_name)
    else:
        msg = "Atualização dos %d apps selecionados de %s enfileirada, um de cada vez: %s." % (len(apps), nas_name, names)
    return 200, {"ok": True, "queued": True, "batch": True, "total": len(apps), "apps": [a["name"] for a in apps],
                 "nas_id": real_key, "nas_name": nas_name, "message": msg}


def _remote_batch_advance(ck):
    """Chamado ao consultar o resumo: passa para o próximo app quando o atual termina."""
    key = ("remote", ck)
    b = _upg_batch_get(key)
    if not b or b["status"] != "running":
        return
    with _upg_batch_lock:
        if b["status"] != "running":
            return
        total = len(b["apps"])
        cur = None
        cid = b.get("current_cmd")
        if cid:
            with _remote_cmd_lock:
                _remote_cmd_prune_locked()
                for c in _remote_cmds.get(ck) or []:
                    if c.get("id") == cid:
                        cur = dict(c)
                        break
        now = time.time()
        finished = False
        ok = False
        if cur is None:
            if now - float(b.get("item_started") or now) > 60:
                finished, ok = True, False
        else:
            st = cur.get("status")
            if st in ("ok", "done"):
                finished, ok = True, True
            elif st in ("error", "expired"):
                finished, ok = True, False
            elif now - float(b.get("item_started") or now) > UPG_BATCH_ITEM_MAX_SEC:
                finished, ok = True, False
            else:
                pct = _cmd_clamp_progress(cur.get("progress"), 10)
                name = b["apps"][b["index"]]["name"]
                b["progress"] = _upg_batch_progress(b, pct)
                if st in ("queued", "dispatched"):
                    b["message"] = "Atualizando %d/%d: %s… aguardando o agente remoto" % (b["index"] + 1, total, name)
                else:
                    b["message"] = "Atualizando %d/%d: %s… %d%%" % (b["index"] + 1, total, name, int(pct))
                b["updated_at"] = now
        if not finished:
            return
        name = b["apps"][b["index"]]["name"]
        if ok:
            b["done"] += 1
        else:
            b["failed"].append(name)
        if b["index"] + 1 < total:
            b["index"] += 1
            nxt = b["apps"][b["index"]]["name"]
            b["progress"] = _upg_batch_progress(b, 0)
            b["message"] = "Atualizando %d/%d: %s… aguardando o agente remoto" % (b["index"] + 1, total, nxt)
            b["updated_at"] = now
            start_next = True
        else:
            start_next = False
            names = ", ".join(a["name"] for a in b["apps"])
            if not b["failed"]:
                b["status"] = "ok"
                b["progress"] = 100
                if b.get("scope") != "all" and total == 1:
                    b["message"] = "Upgrade de %s concluído no TrueNAS." % names
                elif b.get("scope") != "all":
                    b["message"] = "Os %d apps selecionados foram atualizados: %s." % (total, names)
                else:
                    b["message"] = "Todos os %d apps foram atualizados: %s." % (total, names)
            else:
                b["status"] = "error"
                b["message"] = "Atualização em lote terminou: %d de %d OK; falhou: %s." % (b["done"], total, ", ".join(b["failed"]))
            b["updated_at"] = now
    if start_next:
        code = _remote_batch_enqueue_current(ck, b)
        if code != 200:
            # não conseguiu enfileirar: marca este como falho e tenta seguir na próxima consulta
            with _upg_batch_lock:
                b["current_cmd"] = None
                b["item_started"] = time.time() - 61


def remote_cmd_view(nas_id):
    ck = remote_canon_id(nas_id) or str(nas_id or "").lower()
    _remote_batch_advance(ck)
    last, pending = remote_cmd_summary(nas_id)
    b = _upg_batch_get(("remote", ck))
    if b:
        if b["status"] == "running":
            return _upg_batch_public(b), max(1, pending)
        if (not last or float(b.get("updated_at") or 0) >= float(last.get("ts") or 0)) and \
                time.time() - float(b.get("updated_at") or 0) <= REMOTE_CMD_HIST_TTL_SEC:
            return _upg_batch_public(b), pending
    return last, pending


def _local_available_upgrades(ip, cfg):
    tn = (cfg.get("truenas_keys") or {}).get(ip)
    if not isinstance(tn, dict) or not tn.get("key"):
        return None, tn
    out = []
    for a in get_apps(ip, tn) or []:
        if isinstance(a, dict) and a.get("upgrade_available") and a.get("name") and APP_NAME_RE.match(str(a["name"])):
            out.append({"name": str(a["name"])})
    return out, tn


def _upg_select(available, requested):
    """v1.0.2: filtra os apps disponíveis pelos nomes pedidos (ignora inexistentes/duplicados/ inválidos).
    Retorna (selecionados, todos?) preservando a ordem dos disponíveis."""
    if not isinstance(requested, list):
        return [], False
    want = []
    for x in requested[:300]:
        if isinstance(x, dict):
            x = x.get("name") or x.get("app_name")
        if not isinstance(x, str):
            continue
        x = x.strip()
        if x and x not in want:
            want.append(x)
    sel = [a for a in available if a["name"] in want]
    return sel, bool(sel) and len(sel) == len(available)


def _remote_available_upgrades(nas_id):
    real_key, meta, online = _remote_resolve_agent(nas_id)
    if not real_key:
        return []
    with _remote_lock:
        ex = _remote_extras.get(real_key) or {}
        apps = list(ex.get("truenas_apps") or [])
    out = []
    for a in apps:
        if isinstance(a, dict) and (a.get("upgrade_available") or a.get("image_updates_available")) and a.get("name") \
                and APP_NAME_RE.match(str(a["name"])):
            out.append({"name": str(a["name"]), "custom_app": bool(a.get("custom_app")),
                        "image_updates_available": bool(a.get("image_updates_available"))})
    return out


# ---------------------------------------------------------------------------
# BSL-33: NAS-1 como host central dos agentes "infos" (peers se auto-atualizam)
# Os scripts ficam em <APP_DIR>/agents/ e são lidos do disco a cada requisição,
# então basta substituir o .py em DATA_DIR/agents/.
# ---------------------------------------------------------------------------
AGENTS_DIR = os.path.join(APP_DIR, "agents")
_AGENT_FILES = {"local": "infos_local.py", "remoto": "infos_remoto.py"}


# ==== BSL-43: versões dos agentes publicados em agents/ ====
_AGENT_VERSION_RE = re.compile(r'''^\s*AGENT_VERSION\s*=\s*["']([^"']{1,32})["']''', re.M)
_agent_ver_cache = {}


def latest_agent_version(kind):
    """Versão (AGENT_VERSION) do agente publicado em agents/, ou None se o arquivo não tiver versão."""
    name = _AGENT_FILES.get(kind)
    if not name:
        return None
    path = os.path.join(AGENTS_DIR, name)
    try:
        stt = os.stat(path)
        key = (stt.st_mtime_ns, stt.st_size)
    except Exception:
        return None
    c = _agent_ver_cache.get(kind)
    if c and c[0] == key:
        return c[1]
    ver = None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            m = _AGENT_VERSION_RE.search(f.read())
        if m:
            ver = _clean_version(m.group(1))
    except Exception:
        ver = None
    _agent_ver_cache[kind] = (key, ver)
    return ver


def latest_agent_versions():
    return {"local": latest_agent_version("local") or MONITOR_VERSION,
            "remote": latest_agent_version("remoto") or MONITOR_VERSION}


def _clean_version(v):
    if v is None or isinstance(v, bool):
        return None
    v = str(v).strip()
    if v[:1] in ("v", "V"):
        v = v[1:]
    return v[:32] if v and re.match(r"^[0-9A-Za-z._+-]+$", v) else None


def version_state(reported, latest, legacy_if_missing=True):
    """(version, outdated, legacy). legacy = agente respondeu mas sem campo de versão (script antigo)."""
    v = _clean_version(reported)
    if v is None:
        return None, bool(legacy_if_missing and latest), bool(legacy_if_missing)
    return v, bool(latest and v != latest), False


def annotate_versions_metrics(out):
    """BSL-43: versão do Monitor + versão de cada NAS local em /api/metrics."""
    latest = latest_agent_versions()
    out["monitor_version"] = MONITOR_VERSION
    out["latest_agent_versions"] = latest
    servers = out.get("servers") or {}
    for ip, r in servers.items():
        if not isinstance(r, dict):
            continue
        if ip == LOCAL_IP:
            r["agent_version"] = MONITOR_VERSION
            r["version_latest"] = MONITOR_VERSION
            r["version_outdated"] = False
            r["version_legacy"] = False
            continue
        if not r.get("infos_ok"):
            # sem resposta do agente infos: não dá para saber a versão
            r["agent_version"] = None
            r["version_latest"] = latest["local"]
            r["version_outdated"] = False
            r["version_legacy"] = False
            continue
        v, outdated, legacy = version_state(r.get("agent_version"), latest["local"])
        r["agent_version"] = v
        r["version_latest"] = latest["local"]
        r["version_outdated"] = outdated
        r["version_legacy"] = legacy
    return out


def annotate_versions_remote(items):
    """BSL-43: versão de cada NAS remoto (recebida no /api/remote/push)."""
    latest = latest_agent_versions()["remote"]
    for it in items or []:
        if not isinstance(it, dict):
            continue
        m = it.get("metrics") if isinstance(it.get("metrics"), dict) else None
        rep_v = it.get("agent_version")
        if rep_v is None and m is not None:
            rep_v = m.get("agent_version")
        it["version_latest"] = latest
        if m is None and rep_v is None and not it.get("has_metrics"):
            it["agent_version"] = None
            it["version_outdated"] = False
            it["version_legacy"] = False
            continue
        v, outdated, legacy = version_state(rep_v, latest)
        it["agent_version"] = v
        it["version_outdated"] = outdated
        it["version_legacy"] = legacy
    return items
_AGENT_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"))


def _agent_read(kind):
    """Retorna (bytes, sha256, size, mtime) do agente publicado, ou None."""
    name = _AGENT_FILES.get(kind)
    if not name:
        return None
    path = os.path.join(AGENTS_DIR, name)
    try:
        with open(path, "rb") as f:
            data = f.read()
        mt = int(os.stat(path).st_mtime)
    except Exception:
        return None
    if not data:
        return None
    return data, hashlib.sha256(data).hexdigest(), len(data), mt


def _agent_sha(kind):
    info = _agent_read(kind)
    return info[1] if info else None


def _agent_ip_is_private(ip):
    try:
        a = ipaddress.ip_address(str(ip or "").strip().split("%")[0])
    except Exception:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return any(a in n for n in _AGENT_PRIVATE_NETS if n.version == a.version)


class Handler(BaseHTTPRequestHandler):
    server_version = "MonitorRede/3.0"

    def log_message(self, fmt_, *args):
        pass

    def _client_ip(self):
        cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
        if cf_ip:
            return cf_ip[:64]
        xff = (self.headers.get("X-Forwarded-For") or "").strip()
        if xff:
            return xff.split(",")[0].strip()[:64]
        return str(self.client_address[0])[:64]

    def _is_https(self):
        xfp = (self.headers.get("X-Forwarded-Proto") or "").lower()
        if "https" in xfp:
            return True
        cfv = (self.headers.get("CF-Visitor") or "").lower()
        if "https" in cfv:
            return True
        return (self.headers.get("X-Forwarded-Ssl") or "").lower() == "on"

    def _sec_headers(self, cache_control="no-store"):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if cache_control:
            self.send_header("Cache-Control", cache_control)

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra_headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._sec_headers("no-store")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json_body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > 65536:
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def _current_session(self):
        auth = _load_auth()
        if not auth:
            return None, None
        cookies = _parse_cookies(self.headers.get("Cookie"))
        raw = cookies.get(COOKIE_NAME) or ""
        if "." not in raw:
            return None, None
        sid, sig = raw.split(".", 1)
        if not sid or not sig:
            return None, None
        expected_sig = _sign_sid(auth["session_secret"], sid)
        if not hmac.compare_digest(sig, expected_sig):
            return None, None
        now = time.time()
        uah = _ua_hash(self.headers.get("User-Agent"))
        with _auth_lock:
            _prune_sessions(now)
            sess = _sessions.get(sid)
            if not sess:
                return None, None
            if sess["ua_hash"] != uah:
                _sessions.pop(sid, None)
                return None, None
            sess["last_seen"] = now
            return sid, dict(sess)

    def _check_origin(self):
        req_host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").split(",")[0].strip().lower()
        if not req_host:
            return True
        for hdr in ("Origin", "Referer"):
            val = (self.headers.get(hdr) or "").strip()
            if not val:
                continue
            try:
                u = urllib.parse.urlsplit(val)
                if u.netloc.lower() != req_host:
                    return False
            except Exception:
                return False
        return True

    def _remote_push_url(self):
        if REMOTE_PUSH_URL:
            return REMOTE_PUSH_URL
        host = (self.headers.get("Host") or "localhost").strip()
        proto = "https" if self._is_https() else "http"
        return "%s://%s/api/remote/push" % (proto, host)

    def _require_auth(self, check_csrf=False):
        sid, sess = self._current_session()
        if not sess:
            self._send(401, {"ok": False, "error": "Autenticação necessária. Faça login para continuar."})
            return None, None
        if check_csrf:
            if not self._check_origin():
                self._send(403, {"ok": False, "error": "Origem da requisição não permitida."})
                return None, None
            tok = (self.headers.get("X-CSRF-Token") or "").strip()
            if not tok or not hmac.compare_digest(tok, sess["csrf_token"]):
                self._send(403, {"ok": False, "error": "Token CSRF inválido ou ausente."})
                return None, None
        return sid, sess

    def _is_blocked_path(self, path):
        low = path.lower()
        return (".." in low or low.startswith("/data") or "auth.json" in low or
                "config.json" in low or ".log" in low or "last_scan.json" in low or "telegram.json" in low or "telegram_state.json" in low or
                "remote_agents" in low or "remote_nas" in low)

    def _remote_push(self, ip):
        tok = _remote_load_token(create=True)
        auth = (self.headers.get("Authorization") or "").strip()
        given = ""
        if auth[:7].lower() == "bearer ":
            given = auth[7:].strip()
        if not given:
            given = (self.headers.get("X-Agent-Token") or "").strip()
        if not tok or not given or not hmac.compare_digest(given.encode("utf-8"), tok.encode("utf-8")):
            return self._send(401, {"ok": False, "error": "Token de agente inválido ou ausente."})
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n <= 0:
            return self._send(400, {"ok": False, "error": "Corpo vazio"})
        if n > REMOTE_MAX_BODY:
            return self._send(413, {"ok": False, "error": "Corpo muito grande (máx. 512 KB)"})
        try:
            body = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return self._send(400, {"ok": False, "error": "JSON inválido"})
        try:
            code, resp = remote_record_push(body, ip)
        except Exception as e:
            log("erro push remoto:", repr(e))
            return self._send(500, {"ok": False, "error": "Falha ao registrar métricas"})
        if code == 200 and isinstance(resp, dict):
            resp = dict(resp)
            try:
                remote_finish_rescan_on_push(resp.get("nas_id") or body.get("nas_id"))
            except Exception:
                pass
            sha = _agent_sha("remoto")
            if sha:
                resp["agent_sha256"] = sha
            resp["commands"] = remote_dispatch_commands(resp.get("nas_id") or body.get("nas_id"))
        return self._send(code, resp)

    def _remote_unregister(self, ip):
        tok = _remote_load_token(create=True)
        auth = (self.headers.get("Authorization") or "").strip()
        given = ""
        if auth[:7].lower() == "bearer ":
            given = auth[7:].strip()
        if not given:
            given = (self.headers.get("X-Agent-Token") or "").strip()
        if not tok or not given or not hmac.compare_digest(given.encode("utf-8"), tok.encode("utf-8")):
            return self._send(401, {"ok": False, "error": "auth failed"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n <= 0:
            return self._send(400, {"ok": False, "error": "Corpo vazio"})
        if n > 16384:
            return self._send(413, {"ok": False, "error": "Corpo muito grande"})
        try:
            body = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return self._send(400, {"ok": False, "error": "JSON inválido"})
        if not isinstance(body, dict):
            return self._send(400, {"ok": False, "error": "JSON inválido"})
        nid = _remote_clean_str(body.get("nas_id") or body.get("id"), 40).lower()
        name = _remote_clean_str(body.get("nas_name") or body.get("name"), 60)
        nas_ip = _remote_clean_str(body.get("nas_ip") or body.get("local_ip") or body.get("ip"), 45)
        removed = False
        if nid:
            removed = remote_delete(nid) or removed
        if not removed and (name or nas_ip):
            _remote_load_meta()
            targets = []
            with _remote_lock:
                for k, m in list(_remote_meta.items()):
                    same_name = name and str(m.get("nas_name") or "") == name
                    same_ip = nas_ip and (str(m.get("nas_ip") or "") == nas_ip or str(m.get("remote_ip") or "") == nas_ip)
                    if same_name or same_ip:
                        targets.append(k)
            for k in targets:
                removed = remote_delete(k) or removed
        log("remoto unregister de %s (%s): %s" % (nid or "-", ip, "removido" if removed else "não encontrado"))
        return self._send(200, {"ok": True, "removed": bool(removed), "nas_id": nid})


    def _agent_peer_ip(self):
        # IP real do peer: se a conexão chegou por um proxy local (cloudflared/túnel em
        # loopback/rede privada), usa o IP encaminhado; cabeçalhos vindos de IP público são ignorados.
        peer = str(self.client_address[0])
        if _agent_ip_is_private(peer):
            cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
            if cf_ip:
                return cf_ip[:64]
            xff = (self.headers.get("X-Forwarded-For") or "").strip()
            if xff:
                return xff.split(",")[0].strip()[:64]
        return peer[:64]

    def _agent_token_valid(self):
        tok = _remote_load_token(create=False)
        auth = (self.headers.get("Authorization") or "").strip()
        given = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
        if not given:
            given = (self.headers.get("X-Agent-Token") or "").strip()
        return bool(tok and given and hmac.compare_digest(given.encode("utf-8"), tok.encode("utf-8")))

    def _agent_endpoint(self, serve_script):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
        kind = (q.get("kind") or [""])[0]
        if kind not in _AGENT_FILES:
            return self._send(400, {"ok": False, "error": "kind inválido (use 'local' ou 'remoto')"})
        tok_ok = self._agent_token_valid()
        if kind == "remoto":
            if not tok_ok:
                return self._send(401, {"ok": False, "error": "Token de agente inválido ou ausente."})
        elif not tok_ok and not _agent_ip_is_private(self._agent_peer_ip()):
            return self._send(403, {"ok": False, "error": "Acesso permitido apenas da rede local ou com token."})
        info = _agent_read(kind)
        if not info:
            return self._send(404, {"ok": False, "error": "agente não publicado"})
        data, sha, size, mt = info
        if serve_script:
            return self._send(200, data, "text/x-python; charset=utf-8", extra_headers=[("X-Agent-SHA256", sha)])
        return self._send(200, {"ok": True, "kind": kind, "sha256": sha, "size": size, "mtime": mt})

    def do_GET(self):
        path = self.path.split("?")[0]
        if self._is_blocked_path(path):
            return self._send(404, {"ok": False, "error": "não encontrado"})
        if path in ("/", "/index.html"):
            try:
                with open(INDEX_PATH, "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            except Exception as e:
                return self._send(500, {"ok": False, "error": str(e)})
        if path == "/api/auth/me":
            _, sess = self._current_session()
            if not sess:
                return self._send(200, {"authenticated": False})
            return self._send(200, {"authenticated": True, "username": sess["username"],
                                    "role": sess.get("role", "admin"), "csrf_token": sess["csrf_token"]})
        if path == "/api/state":
            _, sess = self._current_session()
            return self._send(200, build_state(authenticated=bool(sess)))
        if path == "/api/status":
            _, sess = self._current_session()
            return self._send(200, build_state(authenticated=bool(sess)))
        if path == "/api/remote/config":
            _, sess = self._require_auth(check_csrf=False)
            if not sess:
                return
            return self._send(200, {"ok": True, "push_url": self._remote_push_url(), "token": _remote_load_token(create=True),
                                    "online_window_sec": REMOTE_ONLINE_SEC, "agents": remote_list(include_metrics=False)})
        if path == "/api/remote/commands":
            if not self._agent_token_valid():
                return self._send(401, {"ok": False, "error": "Token de agente inválido ou ausente."})
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            nid = _remote_clean_str((q.get("id") or q.get("nas_id") or [""])[0], 40).lower()
            if not nid:
                return self._send(400, {"ok": False, "error": "Parâmetro 'id' ausente."})
            return self._send(200, {"ok": True, "nas_id": nid, "commands": remote_dispatch_commands(nid)})
        if path == "/api/progress":
            pr = prog_snapshot()
            with _lock:
                pr["scanning"] = _state["scanning"]
                pr["last_scan_at"] = _state["last_scan_at"]
            return self._send(200, pr)
        if path == "/api/favicon":
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            ip = (q.get("ip") or [""])[0].strip()
            try:
                port = int((q.get("port") or [""])[0])
                assert 1 <= port <= 65535
            except Exception:
                return self._send(400, {"ok": False, "error": "porta inválida"})
            if not is_allowed_ip(ip):
                return self._send(400, {"ok": False, "error": "IP não permitido"})
            try:
                ct, data = get_favicon(ip, port)
            except Exception:
                ct, data = None, None
            if not ct or not data:
                self.send_response(204)
                self._sec_headers("public, max-age=3600")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(data)))
            self._sec_headers("public, max-age=3600")
            if ct == "image/svg+xml":
                self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/api/metrics":
            return self._send(200, metrics_snapshot())
        if path == "/api/colors":
            try:
                from nas_colors import public_payload
                return self._send(200, public_payload(load_config()))
            except Exception as e:
                return self._send(500, {"ok": False, "error": str(e)[:120]})
        if path == "/api/config":
            _, sess = self._require_auth(check_csrf=False)
            if not sess:
                return
            cfg = load_config()
            ranges = cfg.get("ip_ranges") or {}
            ded_order = sorted(dedicated_ips_of(cfg), key=ip_key)
            import mesh
            dests = mesh.load_destinations(CONFIG_DIR)
            return self._send(200, {
                "ok": True,
                "subnets": cfg.get("subnets") or [],
                "subnets_effective": [str(n) for n in effective_subnets(cfg)],
                "extra_ports": cfg.get("extra_ports") or [],
                "ip_ranges": {ip: ranges[ip] for ip in ranges},
                "servers": runtime_cfg.public_servers(cfg.get("servers") or []),
                "truenas_keys": truenas_public(cfg),
                "local_truenas_configured": bool(((cfg.get("truenas_keys") or {}).get(LOCAL_IP) or {}).get("key")
                                                 or ((cfg.get("truenas_keys") or {}).get("127.0.0.1") or {}).get("key")),
                "telegram": _telegram_public(),
                "nas_colors": __import__("nas_colors").public_payload(cfg),
                "scan_interval_min": runtime_cfg.clamp_scan_interval_min(cfg.get("scan_interval_min")),
                "max_plugin_tabs": runtime_cfg.MAX_PLUGIN_TABS,
                "servers_per_row": runtime_cfg.clamp_servers_per_row(cfg.get("servers_per_row")),
                "devices_per_row": runtime_cfg.clamp_devices_per_row(cfg.get("devices_per_row")),
                "plugins": runtime_cfg.sanitize_plugins(cfg.get("plugins"), fallback_env=False),
                "account": {"username": (_list_users_public()[0]["username"] if _list_users_public() else "")},
                "monitored_devices": runtime_cfg.sanitize_monitored_devices(cfg.get("monitored_devices")),
                "incoming_agent_key": _remote_load_token(create=True),
                "push_url": self._remote_push_url(),
                "push_destinations": mesh.public_destinations(dests, mesh.status_snapshot()),
                "mesh_status": mesh.status_snapshot(),
            })
        if path == "/api/discover":
            _, sess = self._require_auth(check_csrf=False)
            if not sess:
                return
            with _lock:
                payload = {
                    "ok": True,
                    "running": bool(_discovery.get("running") or _state.get("scanning")),
                    "at": _discovery.get("at"),
                    "error": _discovery.get("error"),
                    "hosts": list(_discovery.get("hosts") or []),
                    "monitored_devices": runtime_cfg.sanitize_monitored_devices(load_config().get("monitored_devices")),
                }
            for h in payload["hosts"]:
                if h.get("ip") and not h.get("dedicated"):
                    try:
                        h.update(classify_device(h))
                    except Exception:
                        pass
            return self._send(200, payload)
        if path == "/api/users":
            _, sess = self._require_auth(check_csrf=False)
            if not sess:
                return
            users = _list_users_public()
            if users:
                users = users[:1]
            return self._send(200, {"ok": True, "users": users, "single_user": True})
        if path == "/api/config/export":
            _, sess = self._require_auth(check_csrf=False)
            if not sess:
                return
            cfg = runtime_cfg.exportable_config(load_config())
            body = json.dumps(cfg, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Disposition", 'attachment; filename="monitor-nas-config.json"')
            self._sec_headers("no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/diagnostics/pdf":
            _, sess = self._require_auth(check_csrf=False)
            if not sess:
                return
            fresh = _scan_diag_freshness()
            if not fresh["diag_fresh"]:
                return self._send(409, {
                    "ok": False,
                    "error": "Execute um novo escaneamento para gerar o diagnóstico atualizado.",
                    "diag_fresh_window_sec": DIAG_FRESH_SEC,
                })
            try:
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                lang = (q.get("lang") or [""])[0] or self.headers.get("X-Monitor-Lang") or ""
                pdf, now = build_diagnostics_pdf(generated_by=sess["username"], lang=lang)
            except Exception as e:
                log("erro diagnóstico pdf:", repr(e))
                return self._send(500, {"ok": False, "error": "Falha ao gerar o diagnóstico: %s" % str(e)[:120]})
            _audit("pdf_export", sess["username"], self._client_ip())
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(pdf)))
            self.send_header("Content-Disposition", 'attachment; filename="monitor-nas-diagnostics-%s.pdf"' % now.strftime("%Y%m%d-%H%M"))
            self._sec_headers("no-store")
            self.end_headers()
            self.wfile.write(pdf)
            return
        if path == "/api/agent/version":
            return self._agent_endpoint(False)
        if path == "/api/agent/script":
            return self._agent_endpoint(True)
        if path == "/health":
            return self._send(200, {"ok": True, "role": "host", "mode": "mesh", "version": MONITOR_VERSION})
        if path == "/api/i18n":
            try:
                from i18n import SUPPORTED, DEFAULT_LANGUAGE, default_language, load_locale, normalize_lang
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                lang = (q.get("lang") or [""])[0]
                # Fresh install / first visit: always English unless the client asks explicitly.
                # Do not auto-switch from Accept-Language or the browser locale.
                if not lang:
                    lang = default_language()
                lang = normalize_lang(lang)
                return self._send(200, {"ok": True, "lang": lang, "default": DEFAULT_LANGUAGE,
                                        "supported": list(SUPPORTED), "strings": load_locale(lang)})
            except Exception as e:
                return self._send(500, {"ok": False, "error": str(e)[:120]})
        if path.startswith("/locales/") and path.endswith(".json"):
            name = os.path.basename(path)
            loc = os.path.join(APP_DIR, "locales", name)
            if os.path.isfile(loc):
                with open(loc, "rb") as f:
                    return self._send(200, f.read(), "application/json; charset=utf-8")
            return self._send(404, {"ok": False, "error": "locale não encontrado"})
        if path == "/api/plugins":
            try:
                from plugins import get_manager
                cfg = load_config()
                max_tabs = runtime_cfg.MAX_PLUGIN_TABS
                return self._send(200, get_manager().list_public(max_tabs))
            except Exception as e:
                return self._send(500, {"ok": False, "error": str(e)[:120]})
        if path.startswith("/api/plugins/"):
            _, sess = self._require_auth(check_csrf=False)
            if not sess:
                return
            try:
                from plugins import get_manager
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                result = get_manager().dispatch("GET", path, {"query": q, "session": sess, "handler": self})
                if result is None:
                    return self._send(404, {"ok": False, "error": "não encontrado"})
                status = 200
                if isinstance(result, dict) and "_status" in result:
                    status = int(result.pop("_status") or 200)
                return self._send(status, result)
            except Exception as e:
                log("plugin GET:", repr(e))
                return self._send(500, {"ok": False, "error": "Falha no plugin."})
        if path.startswith("/plugins/") and path.endswith("/frontend"):
            pid = path.split("/")[2] if path.count("/") >= 2 else ""
            try:
                from plugins import get_manager
                fe = get_manager().frontend(pid)
                if not fe:
                    return self._send(404, {"ok": False, "error": "plugin sem frontend"})
                return self._send(200, {"ok": True, "id": pid, "frontend": fe})
            except Exception as e:
                return self._send(500, {"ok": False, "error": str(e)[:120]})
        if path == "/assets/icon.svg":
            icon = os.path.join(os.path.dirname(APP_DIR), "assets", "icon.svg")
            if os.path.isfile(icon):
                with open(icon, "rb") as f:
                    return self._send(200, f.read(), "image/svg+xml")
        return self._send(404, {"ok": False, "error": "não encontrado"})

    def do_POST(self):
        path = self.path.split("?")[0]
        if self._is_blocked_path(path):
            return self._send(404, {"ok": False, "error": "não encontrado"})
        ip = self._client_ip()

        if path == "/api/remote/push":
            return self._remote_push(ip)
        if path == "/api/remote/unregister":
            return self._remote_unregister(ip)
        if path == "/api/remote/command-result":
            if not self._agent_token_valid():
                return self._send(401, {"ok": False, "error": "Token de agente inválido ou ausente."})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                n = 0
            if n <= 0 or n > 16384:
                return self._send(400, {"ok": False, "error": "Corpo inválido."})
            try:
                b = json.loads(self.rfile.read(n).decode("utf-8"))
            except Exception:
                return self._send(400, {"ok": False, "error": "JSON inválido."})
            if not isinstance(b, dict):
                return self._send(400, {"ok": False, "error": "JSON inválido."})
            nid = b.get("id") or b.get("nas_id") or ""
            cid = b.get("cmd_id") or b.get("command_id") or ""
            code, resp = remote_record_command_result(nid, cid, bool(b.get("ok")), b.get("message") or "", b.get("details"),
                                                      status=b.get("status"), progress=b.get("progress"))
            return self._send(code, resp)
        if path == "/api/local/recover":
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                n = 0
            body = {}
            if 0 < n <= 4096:
                try:
                    body = json.loads(self.rfile.read(n).decode("utf-8"))
                except Exception:
                    body = {}
            code, resp = local_recover_notify(body, str(self.client_address[0]))
            return self._send(code, resp)
        if path == "/api/auth/login":
            # BSL-35: login normal por usuário + senha (scrypt em auth.json); código OTP pelo Telegram removido.
            if not self._check_origin():
                return self._send(403, {"ok": False, "error": "Origem da requisição não permitida."})
            auth = _load_auth()
            if not auth:
                return self._send(503, {"ok": False, "error": "Autenticação não configurada no servidor."})
            b = self._json_body()
            if not isinstance(b, dict):
                b = {}
            uname_raw = str(b.get("username") or "").strip()
            pwd = b.get("password")
            uname_norm = uname_raw.lower()[:40]
            rem = _check_brute_lock(ip, uname_norm)
            if rem > 0:
                mins = max(1, (rem + 59) // 60)
                return self._send(429, {
                    "ok": False,
                    "error": "Muitas tentativas falhas. Tente novamente em %d min." % mins,
                    "retry_after_sec": rem,
                }, extra_headers=[("Retry-After", str(rem))])
            users = auth.get("users") or {}
            user_rec = users.get(uname_norm)
            if not isinstance(user_rec, dict):
                user_rec = None
                for k, v in users.items():
                    if str(k).strip().lower() == uname_norm and isinstance(v, dict):
                        user_rec = v
                        break
            ok = isinstance(pwd, str) and user_rec is not None and _verify_password(user_rec, pwd)
            if not ok:
                time.sleep(0.35)
                locked_now = _record_brute_fail(ip, uname_norm)
                if locked_now:
                    _audit("login_locked", uname_raw or "-", ip, "lock=%ds" % BRUTE_LOCK_SEC)
                    return self._send(429, {
                        "ok": False,
                        "error": "Muitas tentativas falhas. Acesso bloqueado por 15 min.",
                        "retry_after_sec": BRUTE_LOCK_SEC,
                    }, extra_headers=[("Retry-After", str(BRUTE_LOCK_SEC))])
                _audit("login_fail", uname_raw or "-", ip)
                return self._send(401, {"ok": False, "error": "Usuário ou senha inválidos."})

            _clear_brute_fail(ip, uname_norm)
            now = time.time()
            sid = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(24)
            canon = user_rec.get("username") or uname_raw
            with _auth_lock:
                _prune_sessions(now)
                _sessions[sid] = {
                    "username": canon,
                    "role": user_rec.get("role", "admin"),
                    "created_at": now,
                    "last_seen": now,
                    "ip": ip,
                    "ua_hash": _ua_hash(self.headers.get("User-Agent")),
                    "csrf_token": csrf,
                }
            sig = _sign_sid(auth["session_secret"], sid)
            cookie = "%s=%s.%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d" % (
                COOKIE_NAME, sid, sig, SESSION_MAX_SEC
            )
            if self._is_https():
                cookie += "; Secure"
            _audit("login_ok", canon, ip)
            return self._send(200, {
                "ok": True,
                "authenticated": True,
                "username": canon,
                "role": user_rec.get("role", "admin"),
                "csrf_token": csrf,
            }, extra_headers=[("Set-Cookie", cookie)])

        if path == "/api/auth/logout":
            sid, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            with _auth_lock:
                _sessions.pop(sid, None)
            _audit("logout", sess["username"], ip)
            cookie = "%s=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" % COOKIE_NAME
            if self._is_https():
                cookie += "; Secure"
            return self._send(200, {"ok": True, "authenticated": False}, extra_headers=[("Set-Cookie", cookie)])

        if path == "/api/remote/token/rotate":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            try:
                tok = _remote_rotate_token()
            except Exception as e:
                log("erro ao gerar novo token remoto:", repr(e))
                return self._send(500, {"ok": False, "error": "Não foi possível salvar o novo token."})
            _audit("remote_token_rotate", sess["username"], ip)
            return self._send(200, {"ok": True, "token": tok, "push_url": self._remote_push_url()})
        if path == "/api/remote/delete":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            nid = (b.get("nas_id") or "") if isinstance(b, dict) else ""
            if not nid:
                return self._send(400, {"ok": False, "error": "nas_id ausente"})
            if not remote_delete(nid):
                return self._send(404, {"ok": False, "error": "NAS remoto não encontrado"})
            _audit("remote_delete", sess["username"], ip, str(nid)[:40])
            return self._send(200, {"ok": True, "agents": remote_list(include_metrics=False)})
        if path == "/api/telegram/test":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            ok, info = _tg_send("✅ <b>Monitor NAS ativo</b>\n• Teste enviado por <b>%s</b>%s" % (_tg_e(sess["username"]), _tg_foot(now_local().strftime("%d/%m/%Y %H:%M"))))
            _audit("telegram_test", sess["username"], ip, "ok=%s" % ok)
            if not ok:
                return self._send(502, {"ok": False, "error": info})
            return self._send(200, {"ok": True, "message": "Test message sent to Telegram."})

        if path in ("/api/remote/command", "/api/remote/rescan"):
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            rid = str(b.get("remote_id") or b.get("nas_id") or "").strip()
            action = "rescan" if path == "/api/remote/rescan" else str(b.get("action") or "").strip().lower()
            if action not in REMOTE_CMD_ACTIONS:
                return self._send(400, {"ok": False, "error": "Ação remota não permitida."})
            if action in ("reboot", "app_upgrade") and b.get("confirm") is not True:
                return self._send(400, {"ok": False, "error": "Confirmação obrigatória para esta ação."})
            code, resp = remote_enqueue_command(rid, action, b, requested_by=sess["username"])
            _audit("remote_" + action, sess["username"], ip, "remote=%s result=%s" % (rid[:40], "enfileirado" if code == 200 else ("http_%d" % code)))
            if code == 200 and action in ("reboot", "app_upgrade"):
                rname = resp.get("nas_name") or rid
                try:
                    if action == "reboot":
                        msg = ("🔄 <b>Reinício de NAS remoto solicitado</b>\n%s\n• Solicitado por <b>%s</b> pelo Monitor NAS.%s") % (
                            _tg_srv(rname, resp.get("nas_id") or rid), _tg_e(sess["username"]), _tg_foot(now_local().strftime("%d/%m/%Y %H:%M")))
                    else:
                        msg = ("⬆️ <b>Upgrade de app remoto solicitado</b>\n• App: <code>%s</code>\n%s\n• Solicitado por <b>%s</b> pelo Monitor NAS.%s") % (
                            _tg_e(resp.get("target") or ""), _tg_srv(rname, resp.get("nas_id") or rid), _tg_e(sess["username"]), _tg_foot(now_local().strftime("%d/%m/%Y %H:%M")))
                    threading.Thread(target=_tg_send, args=(msg,), daemon=True).start()
                except Exception:
                    pass
            return self._send(code, resp)

        if path == "/api/nas/reboot":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            rid = str(b.get("remote_id") or "").strip()
            if rid:
                if b.get("confirm") is not True:
                    _audit("nas_reboot", sess["username"], ip, "remote=%s result=sem_confirmacao" % rid[:40])
                    return self._send(400, {"ok": False, "error": "Confirmação obrigatória para reiniciar o NAS."})
                code, resp = remote_enqueue_command(rid, "reboot", {}, requested_by=sess["username"])
                _audit("nas_reboot", sess["username"], ip, "remote=%s result=%s" % (rid[:40], "enfileirado" if code == 200 else ("http_%d" % code)))
                if code == 200:
                    rname = resp.get("nas_name") or rid
                    try:
                        msg = ("🔄 <b>Reinício de NAS remoto solicitado</b>\n%s\n• Solicitado por <b>%s</b> pelo Monitor NAS."
                               "\n• Todos os serviços deste NAS ficarão offline durante o reinício.%s") % (
                            _tg_srv(rname, resp.get("nas_id") or rid), _tg_e(sess["username"]), _tg_foot(now_local().strftime("%d/%m/%Y %H:%M")))
                        threading.Thread(target=_tg_send, args=(msg,), daemon=True).start()
                    except Exception:
                        pass
                return self._send(code, resp)
            target = str(b.get("ip") or "").strip()
            cfg = load_config()
            ranges = {ip: True for ip in dedicated_ips_of(cfg)}
            if b.get("confirm") is not True:
                _audit("nas_reboot", sess["username"], ip, "target=%s result=sem_confirmacao" % target[:40])
                return self._send(400, {"ok": False, "error": "Confirmação obrigatória para reiniciar o NAS."})
            if target not in ranges:
                _audit("nas_reboot", sess["username"], ip, "target=%s result=ip_invalido" % target[:40])
                return self._send(400, {"ok": False, "error": "Este IP não é um dos servidores NAS configurados."})
            tn = (cfg.get("truenas_keys") or {}).get(target)
            if not isinstance(tn, dict) or not tn.get("key"):
                _audit("nas_reboot", sess["username"], ip, "target=%s result=sem_api_key" % target)
                return self._send(400, {"ok": False, "error": "Configure a API Key do TrueNAS deste servidor em ⚙ Configurações (com permissão de sistema/reboot) para reiniciar por aqui."})
            ok, detail = _tn_reboot(target, tn, 3)
            _audit("nas_reboot", sess["username"], ip, "target=%s result=%s" % (target, "aceito" if ok else "falha"))
            if not ok:
                return self._send(502, {"ok": False, "error": detail})
            name = (cfg.get("host_aliases") or {}).get(target) or DEFAULT_ALIASES.get(target) or target
            try:
                msg = ("🔄 <b>Reinício de NAS solicitado</b>\n%s\n• Solicitado por <b>%s</b> pelo Monitor NAS."
                       "\n• Todos os serviços deste NAS ficarão offline durante o reinício.%s") % (
                    _tg_srv(name, target), _tg_e(sess["username"]), _tg_foot(now_local().strftime("%d/%m/%Y %H:%M")))
                threading.Thread(target=_tg_send, args=(msg,), daemon=True).start()
            except Exception:
                pass
            try:
                local_track_reboot(target, name)
            except Exception:
                pass
            return self._send(200, {"ok": True, "message": "Reinício de %s (%s) solicitado ao TrueNAS." % (name, target)})

        if path == "/api/nas/app-upgrade":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            rid = str(b.get("remote_id") or "").strip()
            app_name = str(b.get("app_name") or "").strip()
            req_apps = b.get("apps")
            if b.get("all") is True or isinstance(req_apps, list):
                # v1.0.1/v1.0.2: botão "↑ Atualizar (N)" -> todos (all: true) ou só os marcados (apps: [...]), um de cada vez
                if b.get("confirm") is not True:
                    return self._send(400, {"ok": False, "error": "Confirmação obrigatória para atualizar os apps."})
                use_list = isinstance(req_apps, list)
                if use_list and not req_apps:
                    return self._send(400, {"ok": False, "error": "Selecione ao menos 1 app para atualizar."})
                if rid:
                    avail = _remote_available_upgrades(rid)
                    if not avail:
                        return self._send(409, {"ok": False, "error": "Nenhum app com atualização disponível neste NAS remoto."})
                    if use_list:
                        apps, is_all = _upg_select(avail, req_apps)
                        if not apps:
                            return self._send(409, {"ok": False, "error": "Nenhum dos apps selecionados tem atualização disponível neste NAS remoto."})
                    else:
                        apps, is_all = avail, True
                    scope = "all" if is_all else "selected"
                    code, resp = remote_start_batch(rid, apps, requested_by=sess["username"], scope=scope)
                    _audit("app_upgrade", sess["username"], ip, "remote=%s app=%s(%d) result=%s" % (rid[:40], "TODOS" if is_all else "SELECIONADOS", len(apps), "enfileirado" if code == 200 else ("http_%d" % code)))
                else:
                    target = str(b.get("ip") or "").strip()
                    cfg = load_config()
                    if not is_nas_ip(cfg, target):
                        return self._send(400, {"ok": False, "error": "Este IP não é um dos servidores NAS configurados."})
                    avail, tn = _local_available_upgrades(target, cfg)
                    if avail is None:
                        return self._send(400, {"ok": False, "error": "Configure a API Key do TrueNAS deste servidor em ⚙ Configurações para atualizar apps por aqui."})
                    if not avail:
                        return self._send(409, {"ok": False, "error": "Nenhum app com atualização disponível neste NAS."})
                    if use_list:
                        apps, is_all = _upg_select(avail, req_apps)
                        if not apps:
                            return self._send(409, {"ok": False, "error": "Nenhum dos apps selecionados tem atualização disponível neste NAS."})
                    else:
                        apps, is_all = avail, True
                    scope = "all" if is_all else "selected"
                    code, resp = local_start_batch(target, tn, apps, requested_by=sess["username"], scope=scope)
                    _audit("app_upgrade", sess["username"], ip, "target=%s app=%s(%d) result=%s" % (target[:40], "TODOS" if is_all else "SELECIONADOS", len(apps), "iniciado" if code == 200 else ("http_%d" % code)))
                if code == 200:
                    try:
                        nm = resp.get("nas_name") or rid or ((cfg.get("host_aliases") or {}).get(target) if not rid else None) or target
                        msg = ("⬆️ <b>Upgrade de %s solicitado</b>\n• Apps (%d): <code>%s</code>\n%s\n• Solicitado por <b>%s</b> pelo Monitor NAS.%s") % (
                            "TODOS os apps" if is_all else "apps selecionados",
                            len(apps), _tg_e(", ".join(a["name"] for a in apps)), _tg_srv(nm, rid or target), _tg_e(sess["username"]), _tg_foot(now_local().strftime("%d/%m/%Y %H:%M")))
                        threading.Thread(target=_tg_send, args=(msg,), daemon=True).start()
                    except Exception:
                        pass
                return self._send(code, resp)
            if rid:
                if b.get("confirm") is not True:
                    _audit("app_upgrade", sess["username"], ip, "remote=%s app=%s result=sem_confirmacao" % (rid[:40], app_name[:60]))
                    return self._send(400, {"ok": False, "error": "Confirmação obrigatória para atualizar o app."})
                _rk, _m, _on = _remote_resolve_agent(rid)
                if _rk and _upg_batch_active(("remote", remote_canon_id(_rk) or _rk)):
                    return self._send(409, {"ok": False, "error": "Já existe uma atualização em lote em andamento neste NAS. Aguarde terminar."})
                code, resp = remote_enqueue_command(rid, "app_upgrade", b, requested_by=sess["username"])
                _audit("app_upgrade", sess["username"], ip, "remote=%s app=%s result=%s" % (rid[:40], app_name[:60], "enfileirado" if code == 200 else ("http_%d" % code)))
                if code == 200:
                    rname = resp.get("nas_name") or rid
                    try:
                        msg = ("⬆️ <b>Upgrade de app remoto solicitado</b>\n• App: <code>%s</code>\n%s\n• Solicitado por <b>%s</b> pelo Monitor NAS.%s") % (
                            _tg_e(app_name), _tg_srv(rname, resp.get("nas_id") or rid), _tg_e(sess["username"]), _tg_foot(now_local().strftime("%d/%m/%Y %H:%M")))
                        threading.Thread(target=_tg_send, args=(msg,), daemon=True).start()
                    except Exception:
                        pass
                return self._send(code, resp)
            target = str(b.get("ip") or "").strip()
            cfg = load_config()
            ranges = {ip: True for ip in dedicated_ips_of(cfg)}

            def _deny(code, msg, result):
                _audit("app_upgrade", sess["username"], ip, "target=%s app=%s result=%s" % (target[:40], app_name[:60], result))
                return self._send(code, {"ok": False, "error": msg})

            if b.get("confirm") is not True:
                return _deny(400, "Confirmação obrigatória para atualizar o app.", "sem_confirmacao")
            if target not in ranges:
                return _deny(400, "Este IP não é um dos servidores NAS configurados.", "ip_invalido")
            if not APP_NAME_RE.match(app_name):
                return _deny(400, "Nome de app inválido.", "app_invalido")
            tn = (cfg.get("truenas_keys") or {}).get(target)
            if not isinstance(tn, dict) or not tn.get("key"):
                return _deny(400, "Configure a API Key do TrueNAS deste servidor em ⚙ Configurações para atualizar apps por aqui.", "sem_api_key")
            if _upg_batch_active(("local", target)):
                return _deny(409, "Já existe uma atualização em lote em andamento neste NAS. Aguarde terminar.", "lote_em_andamento")
            ok, detail, job = _tn_app_upgrade(target, tn, app_name)
            _audit("app_upgrade", sess["username"], ip, "target=%s app=%s result=%s" % (target, app_name, "aceito" if ok else "falha"))
            if not ok:
                return self._send(502, {"ok": False, "error": detail})
            invalidate_apps(target)
            try:
                local_track_upgrade(target, tn, app_name, job)
            except Exception:
                pass
            name = (cfg.get("host_aliases") or {}).get(target) or DEFAULT_ALIASES.get(target) or target
            try:
                msg = ("⬆️ <b>Upgrade de app solicitado</b>\n• App: <code>%s</code>\n%s\n• Solicitado por <b>%s</b> pelo Monitor NAS.%s") % (
                    _tg_e(app_name), _tg_srv(name, target), _tg_e(sess["username"]), _tg_foot(now_local().strftime("%d/%m/%Y %H:%M")))
                threading.Thread(target=_tg_send, args=(msg,), daemon=True).start()
            except Exception:
                pass
            out = {"ok": True, "message": "Upgrade de %s iniciado no TrueNAS (%s)." % (app_name, name)}
            if job is not None:
                out["job_id"] = job
            return self._send(200, out)

        if path == "/api/discover":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            with _lock:
                if _state["scanning"] or _discovery.get("running"):
                    return self._send(200, {"ok": True, "started": False, "message": "Já existe uma verificação em andamento."})
                _discovery["running"] = True
            def _run_discover():
                try:
                    scan_once("discover")
                finally:
                    with _lock:
                        _discovery["running"] = False
            _audit("discover_lan", sess["username"], ip)
            threading.Thread(target=_run_discover, daemon=True).start()
            return self._send(200, {"ok": True, "started": True})

        if path == "/api/monitor-device":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            target_ip = str((b or {}).get("ip") or "").strip()
            try:
                assert ipaddress.ip_address(target_ip).version == 4
            except Exception:
                return self._send(400, {"ok": False, "error": "IP inválido"})
            with _lock:
                cfg = load_config()
                monitored = runtime_cfg.sanitize_monitored_devices(cfg.get("monitored_devices"))
                if target_ip not in monitored:
                    monitored.append(target_ip)
                cfg["monitored_devices"] = monitored
                save_config(cfg)
                found = None
                for h in (_discovery.get("hosts") or []):
                    if h.get("ip") == target_ip:
                        found = h
                        break
                if found:
                    hosts = [h for h in (_state.get("hosts") or []) if h.get("ip") != target_ip]
                    hosts.append(found)
                    _state["hosts"] = hosts
            _audit("monitor_device_add", sess["username"], ip, "ip=%s" % target_ip)
            return self._send(200, {"ok": True, "monitored_devices": monitored})

        if path == "/api/unmonitor-device":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            target_ip = str((b or {}).get("ip") or "").strip()
            try:
                assert ipaddress.ip_address(target_ip).version == 4
            except Exception:
                return self._send(400, {"ok": False, "error": "IP inválido"})
            with _lock:
                cfg = load_config()
                monitored = [x for x in runtime_cfg.sanitize_monitored_devices(cfg.get("monitored_devices")) if x != target_ip]
                cfg["monitored_devices"] = monitored
                save_config(cfg)
            _audit("monitor_device_remove", sess["username"], ip, "ip=%s" % target_ip)
            return self._send(200, {"ok": True, "monitored_devices": monitored})

        if path == "/api/users":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body() or {}
            action = str(b.get("action") or "add").strip().lower()
            return self._send(400, {"ok": False, "error": "This install has a single user (ADMIN_USER / ADMIN_PASSWORD)."})

        if path == "/api/config/import":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            if not isinstance(b, dict):
                return self._send(400, {"ok": False, "error": "JSON inválido."})
            incoming = b.get("config") if isinstance(b.get("config"), dict) else b
            if not isinstance(incoming, dict):
                return self._send(400, {"ok": False, "error": "Envie um objeto JSON de configuração."})
            try:
                applied = _import_config_payload(incoming)
            except ValueError as e:
                return self._send(400, {"ok": False, "error": str(e)})
            _audit("config_import", sess["username"], ip)
            try:
                from plugins import get_manager, reset_manager
                reset_manager()
                get_manager().discover()
            except Exception:
                pass
            return self._send(200, {"ok": True, "config": runtime_cfg.exportable_config(applied)})

        if path == "/api/scan":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            with _lock:
                if _state["scanning"]:
                    return self._send(200, {"ok": True, "started": False, "message": "Já existe uma varredura em andamento."})
                lm = _state.get("last_manual_epoch")
                if lm and time.time() - lm < MANUAL_MIN_GAP_SEC:
                    return self._send(429, {"ok": False, "started": False,
                                            "message": "Aguarde %d s para escanear de novo." % int(MANUAL_MIN_GAP_SEC - (time.time() - lm))})
                _state["last_manual_epoch"] = time.time()
            _audit("scan_manual", sess["username"], ip)
            threading.Thread(target=scan_once, args=("manual",), daemon=True).start()
            return self._send(200, {"ok": True, "started": True})

        if path == "/api/device-link":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            child = b.get("child") or b.get("child_ip") or b.get("ip")
            parent = b.get("parent") if "parent" in b else b.get("parent_ip")
            with _lock:
                cfg = load_config()
                hosts = list((_state.get("hosts") or []))
                links, err = lan_devices.apply_device_link(cfg.get("device_links") or {}, child, parent, hosts)
                if err:
                    return self._send(400, {"ok": False, "error": err})
                cfg["device_links"] = lan_devices.sanitize_device_links(links)
                save_config(cfg)
                _audit("device_link_update", sess["username"], ip, "child=%s parent=%s" % (child, parent or ""))
            return self._send(200, {"ok": True, "device_links": cfg["device_links"]})

        if path in ("/api/alias", "/api/host-alias", "/api/port-label"):
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            kind = b.get("kind") or ("host" if path == "/api/host-alias" else ("port" if path == "/api/port-label" else None))
            label = str(b.get("label") or "").strip()[:80]
            with _lock:
                cfg = load_config()
                if kind == "host":
                    target_ip = str(b.get("ip") or "").strip()
                    try:
                        ipaddress.ip_address(target_ip)
                    except Exception:
                        return self._send(400, {"ok": False, "error": "IP inválido"})
                    if label:
                        cfg["host_aliases"][target_ip] = label
                    else:
                        cfg["host_aliases"].pop(target_ip, None)
                    servers = list(cfg.get("servers") or [])
                    changed_srv = False
                    for s in servers:
                        if isinstance(s, dict) and s.get("ip") == target_ip:
                            if label:
                                s["name"] = label
                            changed_srv = True
                    if changed_srv:
                        cfg["servers"] = servers
                    elif label and target_ip == LOCAL_IP:
                        servers, _ = _ensure_local_server(servers)
                        for s in servers:
                            if s.get("ip") == target_ip:
                                s["name"] = label
                        _apply_servers_to_cfg(cfg, servers)
                    save_config(cfg)
                    _audit("alias_update", sess["username"], ip, "ip=%s" % target_ip)
                    if changed_srv or target_ip == LOCAL_IP:
                        try:
                            import mesh
                            mesh.push_once(__import__(__name__), mesh.load_destinations(CONFIG_DIR))
                        except Exception as e:
                            log("mesh push após rename:", type(e).__name__, str(e)[:120])
                elif kind == "port":
                    target_ip = str(b.get("ip") or "").strip()
                    try:
                        ipaddress.ip_address(target_ip)
                        port = int(b.get("port"))
                        assert 1 <= port <= 65535
                    except Exception:
                        return self._send(400, {"ok": False, "error": "IP/porta inválidos"})
                    key = "%s:%d" % (target_ip, port)
                    if label:
                        cfg["port_labels"][key] = label
                    else:
                        cfg["port_labels"].pop(key, None)
                    save_config(cfg)
                    _audit("port_label_update", sess["username"], ip, "target=%s" % key)
                else:
                    return self._send(400, {"ok": False, "error": "kind inválido"})
            return self._send(200, {"ok": True})

        if path == "/api/account":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body() or {}
            err = _update_account(
                current_username=sess.get("username"),
                new_username=b.get("username"),
                current_password=b.get("current_password") or b.get("password"),
                new_password=b.get("new_password"),
            )
            if err:
                return self._send(400, {"ok": False, "error": err})
            _audit("account_update", sess["username"], ip)
            users = _list_users_public()
            return self._send(200, {"ok": True, "username": (users[0]["username"] if users else sess.get("username"))})

        if path == "/api/config":
            _, sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            b = self._json_body()
            with _lock:
                cfg = load_config()
                if "subnets" in b:
                    subs = b.get("subnets") or []
                    if isinstance(subs, str):
                        subs = [s.strip() for s in subs.split(",")]
                    clean = []
                    for s in subs:
                        s = str(s).strip()
                        if not s:
                            continue
                        try:
                            n = ipaddress.ip_network(s if "/" in s else s + "/24", strict=False)
                        except Exception:
                            return self._send(400, {"ok": False, "error": "Sub-rede inválida: %s" % s})
                        if n.version != 4 or n.num_addresses > 1024:
                            return self._send(400, {"ok": False, "error": "Use sub-redes IPv4 até /22: %s" % s})
                        clean.append(str(n))
                    cfg["subnets"] = clean
                if "extra_ports" in b:
                    ep = b.get("extra_ports") or []
                    if isinstance(ep, str):
                        ep = re.split(r"[,\s;]+", ep)
                    clean = []
                    for p in ep:
                        if str(p).strip() == "":
                            continue
                        try:
                            p = int(p)
                            assert 1 <= p <= 65535
                        except Exception:
                            return self._send(400, {"ok": False, "error": "Porta inválida: %s" % p})
                        if p not in clean:
                            clean.append(p)
                    cfg["extra_ports"] = sorted(clean)[:200]
                if "servers" in b or "ip_ranges" in b:
                    try:
                        payload = b.get("servers") if "servers" in b else b.get("ip_ranges")
                        servers = parse_servers_payload(payload)
                        _apply_servers_to_cfg(cfg, servers)
                    except ValueError as e:
                        return self._send(400, {"ok": False, "error": str(e)})
                if "local_truenas_key" in b:
                    tk = dict(cfg.get("truenas_keys") or {})
                    key = str(b.get("local_truenas_key") or "").strip()
                    if b.get("local_truenas_remove") or key == "":
                        if b.get("local_truenas_remove"):
                            tk.pop(LOCAL_IP, None)
                            tk.pop("127.0.0.1", None)
                    elif key:
                        if len(key) > 512:
                            return self._send(400, {"ok": False, "error": "API Key too long"})
                        rec = {"key": key, "scheme": "https", "port": 443}
                        tk[LOCAL_IP] = rec
                        tk["127.0.0.1"] = rec
                    cfg["truenas_keys"] = tk
                if isinstance(b.get("truenas_keys"), dict):
                    tk = dict(cfg.get("truenas_keys") or {})
                    for target_ip, v in b["truenas_keys"].items():
                        target_ip = str(target_ip).strip()
                        try:
                            assert ipaddress.ip_address(target_ip).version == 4
                        except Exception:
                            return self._send(400, {"ok": False, "error": "IP inválido em TrueNAS: %s" % target_ip})
                        if not isinstance(v, dict):
                            continue
                        if v.get("remove"):
                            tk.pop(target_ip, None)
                            continue
                        key = str(v.get("key") or "").strip()
                        scheme = str(v.get("scheme") or "https").lower()
                        if scheme not in ("http", "https"):
                            return self._send(400, {"ok": False, "error": "Esquema inválido"})
                        try:
                            port = int(v.get("port") or (443 if scheme == "https" else 80))
                            assert 1 <= port <= 65535
                        except Exception:
                            return self._send(400, {"ok": False, "error": "Porta inválida para %s" % target_ip})
                        prev = tk.get(target_ip) if isinstance(tk.get(target_ip), dict) else {}
                        if key:
                            if len(key) > 512:
                                return self._send(400, {"ok": False, "error": "API Key muito longa"})
                            tk[target_ip] = {"key": key, "scheme": scheme, "port": port}
                        elif prev.get("key"):
                            tk[target_ip] = {"key": prev["key"], "scheme": scheme, "port": port}
                    cfg["truenas_keys"] = tk
                try:
                    from nas_colors import parse_schemes_payload, parse_color_map, schemes_are_default
                    if b.get("restore_nas_colors"):
                        cfg["nas_color_schemes"] = None
                        cfg["nas_color_map"] = {}
                    else:
                        if "nas_color_schemes" in b:
                            if b.get("nas_color_schemes") in (None, []):
                                cfg["nas_color_schemes"] = None
                            else:
                                parsed = parse_schemes_payload(b.get("nas_color_schemes"))
                                cfg["nas_color_schemes"] = None if schemes_are_default(parsed) else parsed
                        if "nas_color_map" in b:
                            cfg["nas_color_map"] = parse_color_map(b.get("nas_color_map"))
                except ValueError as e:
                    return self._send(400, {"ok": False, "error": str(e)})
                if "scan_interval_min" in b:
                    cfg["scan_interval_min"] = runtime_cfg.clamp_scan_interval_min(b.get("scan_interval_min"))
                cfg["max_plugin_tabs"] = runtime_cfg.MAX_PLUGIN_TABS
                if "servers_per_row" in b:
                    cfg["servers_per_row"] = runtime_cfg.clamp_servers_per_row(b.get("servers_per_row"))
                if "devices_per_row" in b:
                    cfg["devices_per_row"] = runtime_cfg.clamp_devices_per_row(b.get("devices_per_row"))
                if "plugins" in b:
                    plugins = runtime_cfg.sanitize_plugins(b.get("plugins"), fallback_env=False)
                    if len(b.get("plugins") or []) > runtime_cfg.MAX_PLUGIN_TABS:
                        return self._send(400, {"ok": False, "error": "A maximum of 5 plugins is allowed."})
                    cfg["plugins"] = plugins
                if "monitored_devices" in b:
                    cfg["monitored_devices"] = runtime_cfg.sanitize_monitored_devices(b.get("monitored_devices"))
                removed_dests = []
                if "push_destinations" in b:
                    import mesh
                    incoming = b.get("push_destinations") or []
                    existing_list = mesh.load_destinations(CONFIG_DIR)
                    existing = {d.get("id"): d for d in existing_list}
                    existing_by_url = {runtime_cfg.display_mesh_url(d.get("url") or "").lower(): d for d in existing_list}
                    merged = []
                    if isinstance(incoming, list):
                        for item in incoming:
                            if not isinstance(item, dict):
                                continue
                            rec = dict(item)
                            if not rec.get("agent_key"):
                                prev = existing.get(rec.get("id")) or existing_by_url.get(runtime_cfg.display_mesh_url(rec.get("url") or "").lower())
                                if prev:
                                    rec["agent_key"] = prev.get("agent_key")
                                    rec["id"] = rec.get("id") or prev.get("id")
                            merged.append(rec)
                    dests = mesh.save_destinations(CONFIG_DIR, merged)
                    cfg["push_destinations"] = dests
                    keep_ids = {d.get("id") for d in dests}
                    keep_urls = {runtime_cfg.display_mesh_url(d.get("url") or "").lower() for d in dests}
                    for old in existing_list:
                        oid = old.get("id")
                        ourl = runtime_cfg.display_mesh_url(old.get("url") or "").lower()
                        if oid not in keep_ids and ourl not in keep_urls:
                            removed_dests.append(old)
                if isinstance(b.get("telegram"), dict):
                    _save_telegram(b.get("telegram"))
                elif any(k in b for k in ("telegram_token", "telegram_chat_id", "telegram_enabled", "bot_token", "chat_id")):
                    _save_telegram({
                        "bot_token": b.get("telegram_token") or b.get("bot_token"),
                        "chat_id": b.get("telegram_chat_id") or b.get("chat_id"),
                        "enabled": b.get("telegram_enabled") if "telegram_enabled" in b else b.get("enabled", True),
                    })
                save_config(cfg)
            _audit("config_update", sess["username"], ip)
            try:
                from plugins import get_manager, reset_manager
                reset_manager()
                get_manager().discover()
            except Exception:
                pass
            import mesh
            if removed_dests:
                try:
                    mesh.unregister_destinations(__import__(__name__), removed_dests, timeout=3.0)
                except Exception as e:
                    log("mesh unregister:", type(e).__name__, str(e)[:120])
            needs_scan = any(k in b for k in ("servers", "ip_ranges", "extra_ports", "nas_color_schemes", "nas_color_map", "restore_nas_colors"))
            needs_push = needs_scan or ("push_destinations" in b) or ("servers" in b)
            if needs_scan:
                def _scan_then_push():
                    try:
                        scan_once("config")
                    except Exception as e:
                        log("scan após salvar:", type(e).__name__, str(e)[:120])
                    try:
                        mesh.push_once(__import__(__name__), mesh.load_destinations(CONFIG_DIR))
                    except Exception as e:
                        log("mesh push após scan:", type(e).__name__, str(e)[:120])
                threading.Thread(target=_scan_then_push, daemon=True, name="scan-mesh-save").start()
            if needs_push:
                try:
                    mesh.push_once(__import__(__name__), mesh.load_destinations(CONFIG_DIR))
                except Exception as e:
                    log("mesh push imediato:", type(e).__name__, str(e)[:120])
            dests_pub = mesh.public_destinations(mesh.load_destinations(CONFIG_DIR), mesh.status_snapshot())
            return self._send(200, {"ok": True, "subnets": cfg["subnets"], "extra_ports": cfg["extra_ports"],
                                    "ip_ranges": cfg["ip_ranges"], "servers": runtime_cfg.public_servers(cfg.get("servers") or []),
                                    "truenas_keys": truenas_public(cfg),
                                    "nas_colors": __import__("nas_colors").public_payload(cfg),
                                    "scan_interval_min": cfg.get("scan_interval_min"),
                                    "max_plugin_tabs": runtime_cfg.MAX_PLUGIN_TABS,
                                    "servers_per_row": cfg.get("servers_per_row"),
                                    "devices_per_row": cfg.get("devices_per_row"),
                                    "plugins": cfg.get("plugins"),
                                    "telegram": _telegram_public(),
                                    "mesh_status": mesh.status_snapshot(),
                                    "push_destinations": dests_pub})
        return self._send(404, {"ok": False, "error": "não encontrado"})


# ---------------------------------------------------------------- relatório PDF executivo de diagnóstico (stdlib puro)
_PDF_REPL = {"↓": "Down ", "↑": "Up ", "•": "-", "–": "-", "—": "-", "✓": "OK", "✗": "x", "✖": "x",
             "≥": ">=", "≤": "<=", "→": "->", "“": '"', "”": '"', "‘": "'", "’": "'", "…": "...", "·": "-"}


def _pdf_txt(s):
    s = "" if s is None else str(s)
    for k, v in _PDF_REPL.items():
        s = s.replace(k, v)
    return s.encode("cp1252", "replace").decode("cp1252")


def _pdf_esc(s):
    return _pdf_txt(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_w(s, size, bold=False):
    s = _pdf_txt(s)
    w = 0.0
    for ch in s:
        if ch in "ilI1.,:;|!' " or ord(ch) == 96:
            w += 0.30
        elif ch in "MWm@#%&":
            w += 0.84
        elif ch.isupper():
            w += 0.68
        elif ch.isdigit():
            w += 0.58
        else:
            w += 0.55
    return w * size * (1.07 if bold else 1.02)


def _pdf_trunc(s, size, max_w, bold=False):
    s = _pdf_txt(s).strip()
    if _pdf_w(s, size, bold) <= max_w:
        return s
    ell = "..."
    ew = _pdf_w(ell, size, bold)
    if max_w <= ew:
        return ""
    lo, hi = 0, len(s)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _pdf_w(s[:mid], size, bold) + ew <= max_w:
            lo = mid
        else:
            hi = mid - 1
    return (s[:lo].rstrip(" -_.") + ell) if lo > 0 else ell


def _wrap(text, size, width, bold=False):
    out = []
    for raw in _pdf_txt(text).splitlines() or [""]:
        cur = ""
        for w in raw.split():
            cand = (cur + " " + w).strip()
            if _pdf_w(cand, size, bold) <= width:
                cur = cand
            else:
                if cur:
                    out.append(cur)
                while _pdf_w(w, size, bold) > width and len(w) > 4:
                    cut = max(3, int(len(w) * width / max(_pdf_w(w, size, bold), 1)))
                    out.append(w[:cut])
                    w = w[cut:]
                cur = w
        out.append(cur)
    return out


class PdfDoc:
    W, H = 595.0, 842.0
    ML, MR, MT, MB = 40.0, 40.0, 42.0, 48.0

    def __init__(self):
        self.pages = []
        self.cur = []
        self.y = self.H - self.MT
        self.new_page()

    @property
    def cw(self):
        return self.W - self.ML - self.MR

    def new_page(self):
        self.cur = []
        self.pages.append(self.cur)
        self.y = self.H - self.MT

    def need(self, h):
        if self.y - h < self.MB:
            self.new_page()
            return True
        return False

    def rect_fill(self, x, y, w, h, color):
        self.cur.append("%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (color[0], color[1], color[2], x, y, w, h))

    def rect_box(self, x, y, w, h, fill=None, stroke=(0.82, 0.86, 0.91), lw=0.6):
        if fill is not None:
            self.cur.append("%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (fill[0], fill[1], fill[2], x, y, w, h))
        if stroke is not None:
            self.cur.append("%.3f %.3f %.3f RG %.2f w %.2f %.2f %.2f %.2f re S" % (stroke[0], stroke[1], stroke[2], lw, x, y, w, h))

    def line(self, x1, y1, x2, y2, color=(0.82, 0.86, 0.91), w=0.6):
        self.cur.append("%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S" % (color[0], color[1], color[2], w, x1, y1, x2, y2))

    def text_at(self, x, y, s, size=9.5, bold=False, color=(0.10, 0.14, 0.22)):
        fn = "F2" if bold else "F1"
        self.cur.append("BT /%s %.1f Tf %.3f %.3f %.3f rg %.2f %.2f Td (%s) Tj ET" % (
            fn, size, color[0], color[1], color[2], x, y, _pdf_esc(s)))

    def text_right(self, x_right, y, s, size=9.5, bold=False, color=(0.10, 0.14, 0.22)):
        w = _pdf_w(s, size, bold)
        self.text_at(x_right - w, y, s, size, bold, color)

    def pill(self, x_right, y_bot, label, fill, fg=(1, 1, 1), size=7.8):
        tw = _pdf_w(label, size, True)
        pw = tw + 14
        ph = 15
        x0 = x_right - pw
        self.rect_fill(x0, y_bot, pw, ph, fill)
        self.text_at(x0 + 7, y_bot + 4.3, label, size, True, fg)
        return x0

    def para(self, s, size=9.0, bold=False, color=(0.12, 0.16, 0.24), indent=0, gap=3, max_w=None):
        mw = max_w if max_w is not None else (self.cw - indent)
        lh = size * 1.38
        for ln in _wrap(s, size, mw, bold):
            self.need(lh + 2)
            self.text_at(self.ML + indent, self.y, ln, size, bold, color)
            self.y -= lh
        self.y -= gap

    def build(self, title="Diagnóstico", footer_left="Monitor NAS · Diagnóstico de Servidores NAS"):
        total_p = len(self.pages)
        for idx, p in enumerate(self.pages, 1):
            y_line = 34.0
            p.append("0.840 0.870 0.910 RG 0.50 w %.2f %.2f m %.2f %.2f l S" % (self.ML, y_line, self.W - self.MR, y_line))
            p.append("BT /F1 8.0 Tf 0.420 0.470 0.550 rg %.2f 21.00 Td (%s) Tj ET" % (self.ML, _pdf_esc(footer_left)))
            pg_txt = "Página %d de %d" % (idx, total_p)
            pw = _pdf_w(pg_txt, 8.0, False)
            p.append("BT /F1 8.0 Tf 0.420 0.470 0.550 rg %.2f 21.00 Td (%s) Tj ET" % (self.W - self.MR - pw, _pdf_esc(pg_txt)))

        objs = []
        def add(b):
            objs.append(b if isinstance(b, bytes) else b.encode("latin-1"))
            return len(objs)

        f1 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        f2 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        pages_id = add(b"")
        pids = []
        for p in self.pages:
            stream = ("\n".join(p) + "\n").encode("cp1252", "replace")
            cid = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"endstream")
            pids.append(add(
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 595 842] "
                b"/Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> /Contents %d 0 R >>" % (pages_id, f1, f2, cid)))
        objs[pages_id - 1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (
            b" ".join(b"%d 0 R" % i for i in pids), len(pids))
        cat = add(b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id)
        info = add(b"<< /Title (%s) /Producer (Monitor NAS) >>" % _pdf_esc(title).encode("cp1252", "replace"))
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offs = [0]
        for i, o in enumerate(objs, 1):
            offs.append(len(out))
            out.extend(b"%d 0 obj\n" % i + o + b"\nendobj\n")
        xref = len(out)
        out.extend(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
        for off in offs[1:]:
            out.extend(b"%010d 00000 n \n" % off)
        out.extend(b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
            len(objs) + 1, cat, info, xref))
        return bytes(out)


def _fmt_rate_pdf(bps):
    if bps is None:
        return "-"
    v = float(bps)
    if v >= 1048576:
        return ("%.1f MB/s" % (v / 1048576)).replace(".", ",")
    if v >= 1024:
        return "%.0f KB/s" % (v / 1024)
    return "%.0f B/s" % v


def _fmt_link_pdf(mbps):
    if not mbps:
        return "-"
    return ("%.1f Gbps" % (mbps / 1000.0)).replace(",0", "").replace(".0", "") if mbps >= 1000 else "%d Mbps" % int(mbps)


def _n(v, d=1):
    if v is None:
        return "-"
    s = ("%." + str(d) + "f") % float(v)
    return s.replace(".", ",")


def _disk_is_bad(it):
    if not isinstance(it, dict):
        return False
    if str(it.get("status") or "").upper() not in ("", "OK", "ONLINE"):
        return True
    vs = str(it.get("vdev_status") or "").upper()
    if vs and vs != "ONLINE":
        return True
    r = int(it.get("read_errors") or 0)
    w = int(it.get("write_errors") or 0)
    c = int(it.get("checksum_errors") or 0)
    if r + w + c > 0:
        return True
    return bool(it.get("errors"))


def _fmt_disk_errs_pdf(it):
    has_rwc = any(k in it and it.get(k) is not None for k in ("read_errors", "write_errors", "checksum_errors"))
    if has_rwc:
        r = int(it.get("read_errors") or 0)
        w = int(it.get("write_errors") or 0)
        c = int(it.get("checksum_errors") or 0)
        if r + w + c > 0:
            return "R:%d W:%d C:%d" % (r, w, c)
        return "0/0/0"
    errs = it.get("errors") or []
    if errs:
        return "%d erro%s" % (len(errs), "s" if len(errs) != 1 else "")
    return "-"


def collect_diagnostics():
    st = build_state(authenticated=True)
    snap = metrics_snapshot()
    servers = snap.get("servers") or {}
    cfg = load_config()
    ranges = cfg.get("ip_ranges") or {}
    dedicated = set(dedicated_ips_of(cfg))
    hosts = {h["ip"]: h for h in st.get("hosts") or []}
    ips = sorted(dedicated | set(servers), key=ip_key)
    rows = []
    for ip in ips:
        h = hosts.get(ip) or {}
        m = dict(servers.get(ip) or {})
        ports = h.get("ports") or []
        online = h.get("online")
        if ip == LOCAL_IP:
            online = True
        elif m.get("online") is not None:
            online = bool(m.get("online")) or bool(online)
        rows.append({"ip": ip, "final": ip_key(ip)[3] if len(ip_key(ip)) == 4 else "",
                     "alias": h.get("alias"), "hostname": h.get("hostname"), "mac": h.get("mac"),
                     "online": bool(online), "range": ranges.get(ip), "local": ip == LOCAL_IP,
                     "ports": sorted(ports, key=lambda p: p.get("port", 0)), "m": m})
    try:
        remotes = remote_list(include_metrics=True)
    except Exception:
        remotes = []
    for rr in remotes:
        m = dict(rr.get("metrics") or {})
        if rr.get("zfs_pools") and isinstance(m.get("disks"), dict) and not m["disks"].get("pools"):
            m["disks"] = dict(m["disks"], pools=rr["zfs_pools"])
        ports = [dict(p) for p in (rr.get("ports") or []) if isinstance(p, dict)]
        rows.append({"ip": rr.get("nas_id"), "final": "", "alias": rr.get("nas_name"), "hostname": m.get("hostname"), "mac": None,
                     "online": bool(rr.get("online")), "range": None, "local": False, "remote": True,
                     "site": rr.get("site") or "", "last_seen_brt": rr.get("last_seen_brt"), "last_seen_sec": rr.get("last_seen_sec"),
                     "docker_containers": rr.get("docker_containers") or [], "truenas_apps": rr.get("truenas_apps") or [],
                     "ports": ports, "m": m})
    return {"rows": rows, "last_scan_at": st.get("last_scan_at"), "updated_at": snap.get("updated_at")}



_REMOTE_SYS_PORTS = {22, 23, 53, 80, 111, 123, 137, 138, 139, 323, 443, 445, 631, 1900, 3702, 5353, 5357, 6000, 6999, 7465}


def _remote_is_app_port(p):
    if not isinstance(p, dict):
        return False
    if p.get("docker") or p.get("app_name") or p.get("source") in ("manual", "docker"):
        return True
    try:
        port = int(p.get("port"))
    except Exception:
        return False
    if port in _REMOTE_SYS_PORTS:
        return False
    nm = str(p.get("name") or "")
    if re.match(r"^(Porta \d+|UDP \d+)", nm) or p.get("source") in ("padrao", "desconhecido"):
        return 9000 <= port <= 9999
    return True


def _pdf_lang(lang=None):
    try:
        from i18n import normalize_lang, translate, default_language
        code = normalize_lang(lang or default_language())
        return code, (lambda key, fallback: translate(code, key, fallback))
    except Exception:
        return "en", (lambda key, fallback: fallback)


def build_diagnostics_pdf(generated_by=None, lang=None):
    d = collect_diagnostics()
    rows = d["rows"]
    now = now_local()
    doc = PdfDoc()
    lang_code, pt = _pdf_lang(lang)

    NAVY = (0.059, 0.090, 0.165)
    SLATE = (0.118, 0.161, 0.231)
    SLATE_OFF = (0.278, 0.333, 0.412)
    ACCENT = (0.220, 0.741, 0.973)
    INK = (0.059, 0.090, 0.165)
    MUT = (0.392, 0.455, 0.545)
    CARD_BG = (0.973, 0.980, 0.988)
    BORDER = (0.847, 0.878, 0.918)
    TH_BG = (0.886, 0.910, 0.941)
    GREEN = (0.086, 0.639, 0.290)
    GREEN_BG = (0.941, 0.992, 0.957)
    GREEN_BD = (0.733, 0.969, 0.816)
    RED = (0.725, 0.110, 0.110)
    RED_BAR = (0.863, 0.149, 0.149)
    RED_BG = (0.996, 0.949, 0.949)
    RED_BD = (0.996, 0.792, 0.792)
    AMBER = (0.710, 0.325, 0.035)
    WHITE = (1.0, 1.0, 1.0)

    banner_h = 94.0
    doc.rect_fill(0, doc.H - banner_h, doc.W, banner_h, NAVY)
    doc.rect_fill(0, doc.H - banner_h - 3.0, doc.W, 3.0, ACCENT)
    doc.text_at(doc.ML, doc.H - 36, pt("pdf.title", "Diagnostics Report — NAS Servers"), 17.5, True, WHITE)
    doc.text_at(doc.ML, doc.H - 54, pt("pdf.subtitle", "Monitor NAS · Infrastructure overview"), 9.8, False, (0.72, 0.84, 0.96))
    date_fmt = "%d/%m/%Y %H:%M" if lang_code != "en" else "%Y-%m-%d %H:%M"
    meta_parts = [pt("pdf.issued", "Issued at") + " %s" % now.strftime(date_fmt)]
    if generated_by:
        meta_parts.append(pt("pdf.by", "By") + ": %s" % generated_by)
    if d.get("last_scan_at"):
        meta_parts.append(pt("pdf.lastScan", "Last scan") + ": %s" % d["last_scan_at"])
    doc.text_at(doc.ML, doc.H - 76, "  ·  ".join(meta_parts), 8.5, False, (0.78, 0.84, 0.92))

    doc.y = doc.H - banner_h - 18
    online_cnt = sum(1 for r in rows if r["online"])
    total_ports = sum(len(r["ports"]) for r in rows)
    total_alerts = sum(len((r["m"].get("errors") or [])) for r in rows)
    total_disks = sum(int(((r["m"].get("disks") or {}).get("total")) or 0) for r in rows)
    bad_disks = sum(int(((r["m"].get("disks") or {}).get("error_count")) or 0) for r in rows)
    ok_disks = sum(int(((r["m"].get("disks") or {}).get("healthy")) or 0) for r in rows)

    kpi_h = 54.0
    gap = 9.0
    kw = (doc.cw - 3 * gap) / 4.0
    y_kpi = doc.y - kpi_h
    kpis = [
        (pt("pdf.kpiOnline", "SERVERS ONLINE"), "%d / %d" % (online_cnt, len(rows)), "%d offline" % (len(rows) - online_cnt), ACCENT, INK),
        (pt("pdf.kpiPorts", "OPEN PORTS"), str(total_ports), pt("pdf.kpiPortsSub", "on monitored NAS"), (0.388, 0.400, 0.945), INK),
        (pt("pdf.kpiAlerts", "SYSTEM ALERTS"), str(total_alerts), pt("pdf.kpiAlertsOn", "active now") if total_alerts else pt("pdf.kpiAlertsOff", "no alerts"), RED_BAR if total_alerts else GREEN, RED if total_alerts else GREEN),
        (pt("pdf.kpiDisks", "DISK HEALTH"), ("%d error%s" % (bad_disks, "s" if bad_disks != 1 else "")) if bad_disks else ("%d OK" % ok_disks if total_disks else "-"),
         (pt("pdf.kpiDisksSub", "%d healthy / %d total") % (ok_disks, total_disks)) if total_disks else pt("pdf.kpiDisksNone", "no reading"), RED_BAR if bad_disks else GREEN, RED if bad_disks else GREEN),
    ]
    for idx, (lbl, val, sub, bar_c, val_c) in enumerate(kpis):
        kx = doc.ML + idx * (kw + gap)
        doc.rect_box(kx, y_kpi, kw, kpi_h, fill=CARD_BG, stroke=BORDER, lw=0.6)
        doc.rect_fill(kx, y_kpi + kpi_h - 3.0, kw, 3.0, bar_c)
        doc.text_at(kx + 9, y_kpi + kpi_h - 15, lbl, 7.2, True, MUT)
        doc.text_at(kx + 9, y_kpi + 20, _pdf_trunc(val, 15.5, kw - 18, True), 15.5, True, val_c)
        doc.text_at(kx + 9, y_kpi + 7, _pdf_trunc(sub, 7.5, kw - 18, False), 7.5, False, MUT)

    doc.y = y_kpi - 18

    for r in rows:
        m = r["m"]
        online = r["online"]
        errs = m.get("errors") or []
        dk = m.get("disks") or {}
        dk_items = list(dk.get("items") or [])
        dk_items.sort(key=lambda it: (0 if _disk_is_bad(it) else 1, str(it.get("dev") or "")))
        pools = dk.get("pools") or []

        doc.need(148)

        hdr_h = 34.0
        y_hdr = doc.y - hdr_h
        doc.rect_fill(doc.ML, y_hdr, doc.cw, hdr_h, SLATE if online else SLATE_OFF)
        if r.get("remote"):
            title_str = pt("pdf.remote", "Remote") + " · %s" % (r["alias"] or r["ip"])
            if r["hostname"] and r["hostname"] != r["alias"]:
                title_str += "  (%s)" % r["hostname"]
        else:
            title_str = pt("pdf.host", "Host") + " .%s · %s" % (r["final"], r["alias"] or r["hostname"] or r["ip"])
            if r["alias"] or r["hostname"]:
                title_str += "  (%s)" % r["ip"]
        doc.text_at(doc.ML + 10, y_hdr + 19, _pdf_trunc(title_str, 11.0, doc.cw - 95, True), 11.0, True, WHITE)

        sub_bits = []
        if r["range"]:
            sub_bits.append(pt("pdf.range", "Range") + " %d-%d TCP/UDP" % (r["range"][0], r["range"][1]))
        if r["mac"]:
            sub_bits.append("MAC %s" % r["mac"])
        if r.get("remote"):
            sub_bits.append(pt("pdf.remotePush", "Remote NAS (push)") + ((" · " + r["site"]) if r.get("site") else ""))
            if r.get("last_seen_brt"):
                sub_bits.append(pt("pdf.lastPush", "Last push") + " %s%s" % (r["last_seen_brt"], (" (%ds)" % r["last_seen_sec"]) if r.get("last_seen_sec") is not None else ""))
        elif r["local"]:
            sub_bits.append(pt("pdf.localRead", "Local read"))
        elif m.get("source") == "infos+truenas":
            sub_bits.append("Agente infos + API TrueNAS")
        elif m.get("infos_ok"):
            sub_bits.append("Agente infos")
        elif m.get("api_ok"):
            sub_bits.append("API TrueNAS")
        if m.get("ping_ms") is not None:
            sub_bits.append(pt("pdf.latency", "Latency") + " %s ms" % _n(m["ping_ms"], 1))
        doc.text_at(doc.ML + 10, y_hdr + 6.5, _pdf_trunc("  ·  ".join(sub_bits) or pt("pdf.dedicated", "Dedicated server"), 7.8, doc.cw - 95, False), 7.8, False, (0.78, 0.84, 0.92))

        doc.pill(doc.ML + doc.cw - 10, y_hdr + 9.5, "ONLINE" if online else "OFFLINE", GREEN if online else (0.45, 0.50, 0.58))
        doc.y = y_hdr - 6

        if online:
            ram_val = "-"
            if m.get("ram_total_gb") is not None:
                ram_val = "%s / %s GB (%s%%)" % (_n(m.get("ram_used_gb"), 1), _n(m.get("ram_total_gb"), 1), _n(m.get("ram_pct"), 0))
            temp_val = ("%s °C" % _n(m.get("temp_c"), 0)) if m.get("temp_c") is not None else "-"
            if m.get("temp_label") and m.get("temp_c") is not None:
                temp_val += " (%s)" % str(m["temp_label"])[:12]
            traf_val = ("Down %s / Up %s" % (_fmt_rate_pdf(m.get("rx_bps")), _fmt_rate_pdf(m.get("tx_bps")))) if (m.get("rx_bps") is not None or m.get("tx_bps") is not None) else "-"
            load_val = ("%s (%d cores)" % (_n(m.get("load_1m"), 2), int(m.get("cpu_cores") or 0))) if m.get("load_1m") is not None else "-"
            grid_cells = [
                ("CPU", ("%s%%" % _n(m.get("cpu_pct"), 1)) if m.get("cpu_pct") is not None else "-", INK),
                ("RAM", ram_val, INK),
                (pt("pdf.temp", "TEMPERATURE"), temp_val, RED if (m.get("temp_c") or 0) >= 85 else (AMBER if (m.get("temp_c") or 0) >= 70 else INK)),
                (pt("pdf.link", "NETWORK LINK"), _fmt_link_pdf(m.get("link_mbps")), INK),
                (pt("pdf.traffic", "TRAFFIC (DOWN / UP)"), traf_val, INK),
                ("UPTIME", str(m.get("uptime") or "-"), INK),
                (pt("pdf.load", "LOAD"), load_val, INK),
                (pt("pdf.openPorts", "OPEN PORTS"), "%d" % len(r["ports"]), INK),
            ]
            cw4 = doc.cw / 4.0
            ch_row = 28.0
            for row_i in range(2):
                doc.need(ch_row + 4)
                ry = doc.y - ch_row
                for col_i in range(4):
                    lbl, val, vc = grid_cells[row_i * 4 + col_i]
                    cx = doc.ML + col_i * cw4
                    doc.rect_box(cx, ry, cw4, ch_row, fill=CARD_BG, stroke=BORDER, lw=0.45)
                    doc.text_at(cx + 7, ry + 18, lbl, 6.8, True, MUT)
                    doc.text_at(cx + 7, ry + 6.5, _pdf_trunc(val, 8.8, cw4 - 14, True), 8.8, True, vc)
                doc.y = ry
            doc.y -= 7
        else:
            doc.rect_box(doc.ML, doc.y - 22, doc.cw, 22, fill=CARD_BG, stroke=BORDER, lw=0.45)
            doc.text_at(doc.ML + 10, doc.y - 14, pt("pdf.remoteStale", "Remote agent silent for more than 60 s (data below is from the last push).") if r.get("remote") else pt("pdf.noReply", "Server did not respond on the last check."), 8.8, False, MUT)
            doc.y -= 28

        degraded_pool = any((p.get("status") or "").upper() not in ("", "ONLINE") for p in pools)
        if r.get("remote"):
            errs = list(errs)
            for x in _tg_remote_disk_issues(r):
                if not any(x in str(e) or str(e) in x for e in errs):
                    errs.append(x)
            for c in r.get("docker_containers") or []:
                if isinstance(c, dict) and c.get("name") and _tg_docker_bad(c):
                    errs.append("Container %s%s: %s%s" % (c["name"], (" (%s)" % _tg_image_short(c.get("image"))) if c.get("image") else "",
                                                       c.get("state") or "?", (" [%s]" % c["status"]) if c.get("status") and str(c.get("status")).lower() != str(c.get("state") or "").lower() else ""))
            for a in r.get("truenas_apps") or []:
                if isinstance(a, dict) and a.get("upgrade_available"):
                    errs.append("Atualização disponível: app %s%s" % (a.get("name"), (" (%s -> %s)" % (a.get("version") or "?", a.get("latest_version") or "mais recente")) if (a.get("version") or a.get("latest_version")) else ""))
        if errs:
            wrapped_errs = []
            for e in errs:
                wrapped_errs.extend(_wrap("- " + str(e), 8.4, doc.cw - 26, False))
            has_rwc_any = any(it.get("read_errors") is not None or it.get("write_errors") is not None for it in dk_items)
            show_tip = degraded_pool and not m.get("api_configured") and not m.get("api_ok") and not has_rwc_any
            tip_lines = _wrap(
                "Dica: cadastre a API Key somente leitura do TrueNAS em Configurações para ver qual HD específico do pool está com falha e os contadores R/W/C de cada disco.",
                7.8, doc.cw - 26, False
            ) if show_tip else []
            box_h = 20 + len(wrapped_errs) * 11.4 + (len(tip_lines) * 10.4 + 4 if tip_lines else 0) + 6
            doc.need(box_h + 6)
            by = doc.y - box_h
            doc.rect_box(doc.ML, by, doc.cw, box_h, fill=RED_BG, stroke=RED_BD, lw=0.6)
            doc.rect_fill(doc.ML, by, 3.5, box_h, RED_BAR)
            ty = doc.y - 14
            doc.text_at(doc.ML + 11, ty, "Alertas / Erros Ativos (%d)" % len(errs), 8.8, True, RED)
            ty -= 12.5
            for wl in wrapped_errs:
                doc.text_at(doc.ML + 11, ty, wl, 8.4, False, RED)
                ty -= 11.4
            if tip_lines:
                ty -= 3
                for tl in tip_lines:
                    doc.text_at(doc.ML + 11, ty, tl, 7.8, False, AMBER)
                    ty -= 10.4
            doc.y = by - 7
        elif online:
            doc.need(22)
            by = doc.y - 19
            doc.rect_box(doc.ML, by, doc.cw, 19, fill=GREEN_BG, stroke=GREEN_BD, lw=0.5)
            doc.rect_fill(doc.ML, by, 3.5, 19, GREEN)
            doc.text_at(doc.ML + 11, by + 6, "Nenhum erro ou alerta ativo.", 8.5, True, GREEN)
            doc.y = by - 7

        if pools or dk_items:
            doc.need(42)
            doc.text_at(doc.ML, doc.y - 9, "Saúde dos HDs e Pools ZFS", 9.2, True, NAVY)
            if pools:
                px = doc.ML + 140
                for p in pools:
                    pst = str(p.get("status") or "?").upper()
                    pbad = pst != "ONLINE"
                    ptxt = "Pool %s: %s" % (p.get("name"), pst)
                    pw = _pdf_w(ptxt, 7.5, True) + 10
                    if px + pw > doc.ML + doc.cw:
                        break
                    doc.rect_box(px, doc.y - 12.5, pw, 13, fill=RED_BG if pbad else GREEN_BG, stroke=RED_BD if pbad else GREEN_BD, lw=0.5)
                    doc.text_at(px + 5, doc.y - 9, ptxt, 7.5, True, RED if pbad else GREEN)
                    px += pw + 6
            doc.y -= 17

            if dk_items:
                cols = [
                    ("Disp.", 48.0),
                    ("ID / Serial", 150.0),
                    ("Modelo", 92.0),
                    ("Pool", 52.0),
                    ("Temp.", 38.0),
                    ("Erros (R/W/C)", 78.0),
                    ("Status", 57.0),
                ]
                th_h = 17.0
                doc.need(th_h + 16)
                y_th = doc.y - th_h
                doc.rect_box(doc.ML, y_th, doc.cw, th_h, fill=TH_BG, stroke=BORDER, lw=0.5)
                cx = doc.ML
                for cname, cw_ in cols:
                    doc.text_at(cx + 4, y_th + 5.5, cname, 7.6, True, SLATE)
                    cx += cw_
                doc.y = y_th

                row_h = 15.5
                for idx_d, it in enumerate(dk_items):
                    bad = _disk_is_bad(it)
                    err_detail = "; ".join(it.get("errors") or []) if bad else ""
                    extra_lines = _wrap("Detalhe: " + err_detail, 7.4, doc.cw - 18, False) if err_detail else []
                    need_h = row_h + (len(extra_lines) * 9.8 + 3 if extra_lines else 0)
                    if doc.need(need_h + 4):
                        y_th = doc.y - th_h
                        doc.rect_box(doc.ML, y_th, doc.cw, th_h, fill=TH_BG, stroke=BORDER, lw=0.5)
                        cx = doc.ML
                        for cname, cw_ in cols:
                            doc.text_at(cx + 4, y_th + 5.5, cname, 7.6, True, SLATE)
                            cx += cw_
                        doc.y = y_th

                    y_r = doc.y - row_h
                    bg = RED_BG if bad else (WHITE if idx_d % 2 == 0 else CARD_BG)
                    doc.rect_box(doc.ML, y_r, doc.cw, row_h, fill=bg, stroke=RED_BD if bad else BORDER, lw=0.35)
                    if bad:
                        doc.rect_fill(doc.ML, y_r, 3.0, row_h, RED_BAR)

                    st_lbl = str(it.get("vdev_status") or ("ERRO" if bad else "OK")).upper()
                    if bad and st_lbl == "ONLINE":
                        st_lbl = "ERRO"
                    vals = [
                        it.get("dev") or "-",
                        it.get("id") or "-",
                        it.get("model") or "-",
                        it.get("pool") or "-",
                        ("%s °C" % _n(it.get("temp_c"), 0)) if it.get("temp_c") is not None else "-",
                        _fmt_disk_errs_pdf(it),
                        st_lbl,
                    ]
                    cx = doc.ML
                    for (cname, cw_), v in zip(cols, vals):
                        txt = _pdf_trunc(v, 7.8, cw_ - 8, bold=bad)
                        col_c = RED if bad else (GREEN if cname == "Status" and st_lbl in ("OK", "ONLINE") else INK)
                        doc.text_at(cx + 4, y_r + 4.8, txt, 7.8, bold=(bad or cname == "Status"), color=col_c)
                        cx += cw_
                    doc.y = y_r

                    if extra_lines:
                        eh = len(extra_lines) * 9.8 + 4
                        y_e = doc.y - eh
                        doc.rect_box(doc.ML, y_e, doc.cw, eh, fill=RED_BG, stroke=RED_BD, lw=0.35)
                        doc.rect_fill(doc.ML, y_e, 3.0, eh, RED_BAR)
                        ey = doc.y - 9.5
                        for el in extra_lines:
                            doc.text_at(doc.ML + 10, ey, el, 7.4, False, RED)
                            ey -= 9.8
                        doc.y = y_e
                doc.y -= 7

        ports_pdf = r["ports"]
        if r.get("remote"):
            ports_pdf = [p for p in r["ports"] if _remote_is_app_port(p)]
        if ports_pdf:
            port_strs = ["%d (%s/%s)%s" % (p["port"], _pdf_trunc(p.get("name") or "-", 7.8, 78, False), p.get("proto") or "TCP",
                                          (" [Docker: %s]" % p["docker"].get("state")) if (r.get("remote") and isinstance(p.get("docker"), dict) and p["docker"].get("state") and p["docker"].get("state") != "running") else "")
                         for p in ports_pdf]
            doc.need(32)
            doc.text_at(doc.ML, doc.y - 9, ((pt("pdf.appPorts", "App/container ports") if r.get("remote") else pt("pdf.openPorts", "Open ports")) + " (%d)") % len(ports_pdf), 8.5, True, SLATE)
            doc.y -= 21
            doc.para(", ".join(port_strs), 7.8, False, MUT, indent=4, gap=6)

        doc.y -= 10

    return doc.build("Relatório de Diagnóstico — Servidores NAS"), now


def _tg_warmup_worker():
    """Após STARTUP_ALERT_DELAY_SEC: espera scan em andamento terminar, atualiza containers Docker
    e dispara o resumo inicial único, sem depender do próximo scan de 1 hora."""
    while _tg_warming():
        time.sleep(min(5.0, max(0.2, STARTUP_ALERT_DELAY_SEC - (time.monotonic() - PROCESS_START_MONO))))
    waited = 0.0
    while not _tg_boot.get("scan") and waited < 900:
        time.sleep(2); waited += 2
    waited = 0.0
    while _scan_lock.locked() and waited < 900:
        time.sleep(1); waited += 1
    # aguarda métricas recentes (o loop de métricas roda a cada poucos segundos)
    waited = 0.0
    while not _tg_boot.get("metrics") and waited < TG_BOOT_WAIT_SEC:
        time.sleep(2); waited += 2
    try:
        msg = _tg_startup_summary()
        log("telegram: aquecimento de %ds concluído; resumo inicial %s" % (STARTUP_ALERT_DELAY_SEC, "enviado" if msg else "sem problemas ativos/já tratado"))
    except Exception as e:
        _tg_boot["done"] = True
        log("telegram resumo inicial:", type(e).__name__)


def _save_auth(data):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    tmp = AUTH_PATH + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, AUTH_PATH)
    try:
        os.chmod(AUTH_PATH, 0o600)
    except OSError:
        pass
    with _auth_lock:
        _auth_cache["mtime"] = None
        _auth_cache["data"] = None


def _hash_password(password):
    salt = secrets.token_bytes(16)
    rec = {
        "algo": "scrypt",
        "salt": salt.hex(),
        "hash": hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32).hex(),
        "n": 16384, "r": 8, "p": 1, "role": "admin",
    }
    return rec


def _list_users_public():
    auth = _load_auth() or {}
    users = auth.get("users") if isinstance(auth.get("users"), dict) else {}
    out = []
    for name, rec in users.items():
        if not isinstance(rec, dict):
            continue
        out.append({"username": rec.get("username") or name, "role": rec.get("role") or "admin"})
    out.sort(key=lambda x: str(x.get("username") or "").lower())
    return out


def _add_user(username, password, role="admin"):
    uname = runtime_cfg.valid_username(username)
    if not uname:
        return "Usuário inválido. Use 1–40 caracteres (letras, números, ponto, hífen ou underline)."
    if not isinstance(password, str) or len(password) < 8:
        return "A senha deve ter pelo menos 8 caracteres."
    auth = _load_auth()
    if not auth:
        return "Autenticação não configurada."
    users = dict(auth.get("users") or {})
    key = uname.lower()
    for existing in users:
        if str(existing).strip().lower() == key:
            return "Já existe um usuário com esse nome."
    rec = _hash_password(password)
    rec["role"] = "admin" if str(role or "admin").strip().lower() == "admin" else "user"
    rec["username"] = uname
    users[uname] = rec
    auth["users"] = users
    _save_auth(auth)
    return None


def _remove_user(username, current_username=None):
    uname = str(username or "").strip()
    if not uname:
        return "Informe o usuário."
    auth = _load_auth()
    if not auth:
        return "Autenticação não configurada."
    users = dict(auth.get("users") or {})
    match = None
    for existing in list(users):
        if str(existing).strip().lower() == uname.lower():
            match = existing
            break
    if not match:
        return "Usuário não encontrado."
    if current_username and str(current_username).strip().lower() == str(match).strip().lower():
        return "Você não pode remover o usuário da sessão atual."
    if len(users) <= 1:
        return "Não é possível remover o último usuário."
    users.pop(match, None)
    auth["users"] = users
    _save_auth(auth)
    return None


def _import_config_payload(incoming):
    if not isinstance(incoming, dict):
        raise ValueError("JSON de configuração inválido.")
    with _lock:
        cfg = load_config()
        if "subnets" in incoming:
            cfg["subnets"] = incoming.get("subnets") or []
        if "extra_ports" in incoming:
            cfg["extra_ports"] = incoming.get("extra_ports") or []
        if "host_aliases" in incoming and isinstance(incoming.get("host_aliases"), dict):
            cfg["host_aliases"] = incoming.get("host_aliases")
        if "port_labels" in incoming and isinstance(incoming.get("port_labels"), dict):
            cfg["port_labels"] = incoming.get("port_labels")
        if "servers" in incoming or "ip_ranges" in incoming:
            payload = incoming.get("servers") if "servers" in incoming else incoming.get("ip_ranges")
            servers = parse_servers_payload(payload)
            _apply_servers_to_cfg(cfg, servers)
        if "device_links" in incoming:
            cfg["device_links"] = lan_devices.sanitize_device_links(incoming.get("device_links"))
        if "nas_color_schemes" in incoming:
            from nas_colors import parse_schemes_payload, schemes_are_default
            raw = incoming.get("nas_color_schemes")
            if raw in (None, []):
                cfg["nas_color_schemes"] = None
            else:
                parsed = parse_schemes_payload(raw)
                cfg["nas_color_schemes"] = None if schemes_are_default(parsed) else parsed
        if "nas_color_map" in incoming:
            from nas_colors import parse_color_map
            cfg["nas_color_map"] = parse_color_map(incoming.get("nas_color_map"))
        if "scan_interval_min" in incoming:
            cfg["scan_interval_min"] = runtime_cfg.clamp_scan_interval_min(incoming.get("scan_interval_min"))
        cfg["max_plugin_tabs"] = runtime_cfg.MAX_PLUGIN_TABS
        if "servers_per_row" in incoming:
            cfg["servers_per_row"] = runtime_cfg.clamp_servers_per_row(incoming.get("servers_per_row"))
        if "devices_per_row" in incoming:
            cfg["devices_per_row"] = runtime_cfg.clamp_devices_per_row(incoming.get("devices_per_row"))
        if "plugins" in incoming:
            cfg["plugins"] = runtime_cfg.sanitize_plugins(incoming.get("plugins"), fallback_env=False)
        if "monitored_devices" in incoming:
            cfg["monitored_devices"] = runtime_cfg.sanitize_monitored_devices(incoming.get("monitored_devices"))
        if isinstance(incoming.get("truenas_keys"), dict):
            tk = dict(cfg.get("truenas_keys") or {})
            for ip, rec in incoming["truenas_keys"].items():
                if not isinstance(rec, dict):
                    continue
                if rec.get("key"):
                    tk[str(ip)] = {
                        "key": str(rec.get("key")),
                        "scheme": rec.get("scheme") or "https",
                        "port": rec.get("port") or 443,
                    }
            cfg["truenas_keys"] = tk
        save_config(cfg)
        return load_config()


def _env_admin_password():
    return (os.environ.get("ADMIN_PASS") or os.environ.get("ADMIN_PASSWORD") or "")


def _env_admin_user():
    return (os.environ.get("ADMIN_USER") or "").strip()


def _env_pass_sha256(pwd=None):
    raw = _env_admin_password() if pwd is None else str(pwd or "")
    if not raw:
        return ""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _store_env_fingerprint(auth, user_env=None, pass_fp=None):
    if not isinstance(auth, dict):
        return auth
    auth["env_user"] = _env_admin_user() if user_env is None else str(user_env or "")
    auth["env_pass_sha256"] = _env_pass_sha256() if pass_fp is None else str(pass_fp or "")
    return auth


def _sync_admin_from_env():
    """Apply ADMIN_USER / ADMIN_PASS only on first boot fingerprint miss-change.

    Settings changes persist across restarts while the env values stay the same.
    Editing ADMIN_PASS or ADMIN_USER and restarting still resets the login.
    """
    pwd = _env_admin_password()
    user_env = _env_admin_user()
    auth = _load_auth()
    if not auth:
        return
    stored_user = auth.get("env_user")
    stored_fp = auth.get("env_pass_sha256")
    current_fp = _env_pass_sha256(pwd)
    if stored_user is None and stored_fp is None:
        # Upgrade from a previous version: record the current env fingerprint
        # without overwriting credentials changed in Settings.
        _store_env_fingerprint(auth, user_env, current_fp)
        _save_auth(auth)
        return
    user_changed = str(stored_user or "") != str(user_env or "")
    pass_changed = str(stored_fp or "") != str(current_fp or "")
    if not user_changed and not pass_changed:
        return
    users = dict(auth.get("users") or {})
    if not users:
        _store_env_fingerprint(auth, user_env, current_fp)
        _save_auth(auth)
        return
    current_key = next(iter(users.keys()))
    rec = dict(users.get(current_key) or {})
    if user_env and runtime_cfg.valid_username(user_env) and user_env != current_key:
        rec["username"] = user_env
        users = {user_env: rec}
        current_key = user_env
    if pwd:
        hashed = _hash_password(pwd)
        hashed["role"] = rec.get("role") or "admin"
        hashed["username"] = rec.get("username") or current_key
        users[current_key] = hashed
    auth["users"] = users
    _store_env_fingerprint(auth, user_env, current_fp)
    _save_auth(auth)
    log("auth: credenciais sincronizadas a partir de ADMIN_USER/ADMIN_PASS")


def _update_account(current_username, new_username=None, current_password=None, new_password=None):
    auth = _load_auth()
    if not auth:
        return "Autenticação não configurada."
    users = dict(auth.get("users") or {})
    match = None
    rec = None
    for existing, item in users.items():
        if str(existing).strip().lower() == str(current_username or "").strip().lower() and isinstance(item, dict):
            match = existing
            rec = dict(item)
            break
    if not match or rec is None:
        return "Usuário não encontrado."
    if not isinstance(current_password, str) or not _verify_password(rec, current_password):
        return "Senha atual incorreta."
    target_name = match
    if new_username not in (None, ""):
        uname = runtime_cfg.valid_username(new_username)
        if not uname:
            return "Usuário inválido. Use 1–40 caracteres (letras, números, ponto, hífen ou underline)."
        target_name = uname
    if new_password not in (None, ""):
        if not isinstance(new_password, str) or len(new_password) < 8:
            return "A senha deve ter pelo menos 8 caracteres."
        rec = _hash_password(new_password)
        rec["role"] = "admin"
    rec["username"] = target_name
    users.pop(match, None)
    users[target_name] = rec
    auth["users"] = users
    _save_auth(auth)
    return None


def _ensure_auth_file():
    """Cria auth.json no primeiro boot a partir de ADMIN_USER / ADMIN_PASS (ou senha gerada)."""
    if os.path.exists(AUTH_PATH):
        _sync_admin_from_env()
        return
    user = (os.environ.get("ADMIN_USER") or "admin").strip() or "admin"
    pwd = _env_admin_password()
    generated = False
    if not pwd:
        pwd = secrets.token_urlsafe(12)
        generated = True
    salt = secrets.token_bytes(16)
    rec = {
        "algo": "scrypt",
        "salt": salt.hex(),
        "hash": hashlib.scrypt(pwd.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32).hex(),
        "n": 16384, "r": 8, "p": 1, "role": "admin",
    }
    data = {"session_secret": secrets.token_hex(32), "users": {user: rec}}
    _store_env_fingerprint(data, user if not _env_admin_user() else _env_admin_user(), _env_pass_sha256())
    os.makedirs(CONFIG_DIR, exist_ok=True)
    tmp = AUTH_PATH + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, AUTH_PATH)
    if generated:
        log("auth: usuário inicial '%s' criado; defina ADMIN_PASS ou consulte o log do container" % user)
        log("auth: senha inicial gerada (altere após o primeiro acesso): %s" % pwd)
    else:
        log("auth: usuário inicial '%s' criado a partir de ADMIN_USER/ADMIN_PASS" % user)


def main():
    os.makedirs(DATA_DIR, exist_ok=True); os.makedirs(CONFIG_DIR, exist_ok=True); os.makedirs(HISTORY_DIR, exist_ok=True)
    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.makedirs(HISTORY_DIR, exist_ok=True)
    os.makedirs(os.path.join(DATA_DIR, "plugins"), exist_ok=True)
    try:
        import paths as _paths
        _paths.bootstrap(DATA_DIR)
        _paths.apply_to_server(__import__(__name__))
    except Exception as e:
        log("bootstrap DATA_DIR:", repr(e))
    try:
        from plugins import get_manager, reset_manager
        reset_manager()
        get_manager().discover()
    except Exception as e:
        log("plugins:", repr(e))
    load_config()
    load_last_scan()
    try:
        _ensure_auth_file()
        _sync_admin_from_env()
    except Exception as e:
        log("auth bootstrap:", repr(e))
    if not _load_auth():
        log("AVISO: %s ausente ou inválido — rotas protegidas ficarão bloqueadas até configurar credenciais." % AUTH_PATH)
    try:
        _remote_load_token(create=True)
        _remote_load_meta()
    except Exception as e:
        log("agentes remotos: falha na inicialização:", repr(e))
    try:
        import mesh
        mesh.start_pusher(__import__(__name__), log=log)
    except Exception as e:
        log("mesh pusher:", repr(e))
    threading.Thread(target=scheduler, daemon=True).start()
    threading.Thread(target=metrics_loop, daemon=True).start()
    threading.Thread(target=_tg_warmup_worker, daemon=True).start()
    threading.Thread(target=watchdog_loop, daemon=True).start()
    threading.Thread(target=cpu_sampler_loop, daemon=True).start()
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    srv.daemon_threads = True
    log("Monitor de Rede ouvindo em %s:%d (intervalo %ds, diag_fresh %ds)" % (BIND, PORT, current_scan_interval_sec(), DIAG_FRESH_SEC))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
