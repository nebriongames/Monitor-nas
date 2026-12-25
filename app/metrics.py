# -*- coding: utf-8 -*-
"""Coleta local de métricas (CPU, RAM, rede, temperatura média dos cores, discos)."""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time

PROC = os.environ.get("PROC_ROOT", "/proc")
SYS = os.environ.get("SYS_ROOT", "/sys")
BYID = os.environ.get("BYID_DIR", "/dev/disk/by-id")
AGENT_VERSION = os.environ.get("AGENT_VERSION", "1.4.0")
NET_SKIP = ("lo", "docker", "veth", "br-", "virbr", "tailscale", "wg", "tun", "tap", "kube", "cni", "flannel", "dummy")
CPU_SENSORS = ("coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "soc_thermal")
CPU_LABELS = ("package id", "tctl", "tdie", "cpu")

_cpu_prev = None
_net_prev = None
_err_base = {}
_CORE_LABEL_RE = re.compile(r"^core\s*(\d+)$", re.I)


def _read(p):
    try:
        with open(p, "r", errors="replace") as f:
            return f.read()
    except Exception:
        return None


def _int(s):
    try:
        return int(str(s).strip())
    except Exception:
        return None


def fmt_uptime(sec):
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
    txt = _read(os.path.join(PROC, "stat"))
    if not txt:
        return None
    try:
        vals = [int(x) for x in txt.splitlines()[0].split()[1:]]
    except Exception:
        return None
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals[:8])
    prev = _cpu_prev
    _cpu_prev = (idle, total)
    if not prev or total - prev[1] <= 0:
        return None
    dt = total - prev[1]
    return round(max(0.0, min(100.0, 100.0 * (dt - (idle - prev[0])) / dt)), 1)


def cpu_cores():
    txt = _read(os.path.join(PROC, "cpuinfo")) or ""
    n = sum(1 for ln in txt.splitlines() if ln.lower().startswith("processor"))
    return n or (os.cpu_count() or 1)


def read_load():
    txt = _read(os.path.join(PROC, "loadavg"))
    try:
        p = txt.split()
        return {"load1": float(p[0]), "load5": float(p[1]), "load15": float(p[2])}
    except Exception:
        return {}


def read_ram():
    txt = _read(os.path.join(PROC, "meminfo"))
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
    try:
        sec = float(_read(os.path.join(PROC, "uptime")).split()[0])
        return {"uptime_sec": int(sec), "uptime": fmt_uptime(sec)}
    except Exception:
        return {}


def _ok_temp(milli):
    try:
        c = float(milli) / 1000.0
    except Exception:
        return None
    return round(c, 1) if 5.0 <= c <= 125.0 else None


def _is_core_label(lab):
    return bool(_CORE_LABEL_RE.match(str(lab or "").strip()))


def cpu_core_average(temps):
    """Média das leituras por core. Retorna (média, nº de cores) ou (None, 0)."""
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
    if len(temps) <= limit:
        return list(temps)
    cores = [t for t in temps if _is_core_label(t.get("label"))]
    rest = [t for t in temps if not _is_core_label(t.get("label"))]
    keep = cores[:limit] + rest[:max(0, limit - len(cores[:limit]))]
    return [t for t in temps if any(t is k for k in keep)]


def read_temps():
    temps = []
    hw = os.path.join(SYS, "class/hwmon")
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
        tz = os.path.join(SYS, "class/thermal")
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
    out = {"temps": [{"label": t["label"] if t["label"] != t["sensor"] else t["sensor"], "temp_c": t["temp_c"]}
                     for t in _temps_keep_cores(temps)]}
    if temps:
        avg, n = cpu_core_average(temps)
        if avg is not None:
            out["temp_c"] = avg
            out["temp_label"] = "Média de %d cores" % n
            out["temp_cores"] = n
        else:
            cpus = [t for t in temps if t["cpu"]]
            best = max(cpus, key=lambda t: t["temp_c"]) if cpus else max(temps, key=lambda t: t["temp_c"])
            out["temp_c"] = best["temp_c"]
            out["temp_label"] = best["label"]
    return out


def _phys_ifaces():
    txt = _read(os.path.join(PROC, "net/dev"))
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
    return _int(_read(os.path.join(SYS, "class/net", name, "statistics", key))) or 0


def sample_net():
    global _net_prev
    now = time.time()
    cur = _phys_ifaces()
    active = {}
    link = 0
    names = []
    issues = []
    for name in sorted(cur):
        state = (_read(os.path.join(SYS, "class/net", name, "operstate")) or "").strip()
        errs = _if_stat(name, "rx_errors") + _if_stat(name, "tx_errors")
        drops = _if_stat(name, "rx_dropped") + _if_stat(name, "tx_dropped")
        base = _err_base.get(name)
        if base is None:
            _err_base[name] = [errs, drops, state == "up"]
        else:
            if state == "up":
                base[2] = True
            if errs > base[0]:
                issues.append("Interface %s: %d erro(s) de rede novo(s)" % (name, errs - base[0]))
            base[0] = errs
            base[1] = drops
            if state and state != "up" and base[2] and (_int(_read(os.path.join(SYS, "class/net", name, "carrier_changes"))) or 0) > 0:
                issues.append("Interface %s sem link (%s)" % (name, state))
        if state and state != "up":
            continue
        active[name] = cur[name]
        names.append(name)
        sp = _int(_read(os.path.join(SYS, "class/net", name, "speed")))
        if sp and sp > 0:
            link += sp
    out = {"ifaces": names, "link_mbps": link or None, "rx_bps": None, "tx_bps": None, "_net_issues": issues}
    prev = _net_prev
    _net_prev = (now, active)
    if prev:
        dt = now - prev[0]
        if dt > 0.5:
            rx_d = tx_d = 0
            for name, (rx, tx) in active.items():
                if name in prev[1]:
                    prx, ptx = prev[1][name]
                    rx_d += max(0, rx - prx)
                    tx_d += max(0, tx - ptx)
            out["rx_bps"] = int(rx_d / dt)
            out["tx_bps"] = int(tx_d / dt)
    return out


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
    blk = os.path.join(SYS, "block")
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
    zfs = os.path.join(PROC, "spl/kstat/zfs")
    try:
        for p in sorted(os.listdir(zfs)):
            st = (_read(os.path.join(zfs, p, "state")) or "").strip().upper()
            if st:
                pools.append({"name": p, "status": st})
    except Exception:
        pass
    md = _read(os.path.join(PROC, "mdstat")) or ""
    degraded = bool(re.search(r"\[[U_]*_[U_]*\]", md))
    err_disks = [dict(i, reason="; ".join(i["errors"])) for i in items if i["status"] == "ERROR"]
    for p in pools:
        if p["status"] != "ONLINE":
            err_disks.append({"dev": None, "id": p["name"], "model": None, "pool": p["name"], "status": p["status"],
                              "reason": "Pool ZFS %s: %s" % (p["name"], p["status"])})
    if degraded:
        err_disks.append({"dev": None, "id": "md", "model": None, "pool": "md", "status": "DEGRADED",
                          "reason": "RAID md degradado (/proc/mdstat)"})
    return {"total": len(items), "healthy": sum(1 for i in items if i["status"] == "OK"),
            "error_count": len(err_disks), "pools": pools, "items": items, "error_disks": err_disks}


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


_SECTION_KEYS = {
    "memória": ("ram_total_gb", "ram_used_gb", "ram_pct"),
    "uptime": ("uptime", "uptime_sec"),
    "carga": ("load1", "load5", "load15"),
    "rede": ("ifaces", "link_mbps", "rx_bps", "tx_bps", "_net_issues"),
    "temperatura": ("temps", "temp_c", "temp_label"),
}

_disks_cache = {"data": None, "next": 0.0}


def collect(disks_interval=60.0, prev=None):
    s = {"agent": "infos", "source": "infos", "hostname": socket.gethostname()}
    c = sample_cpu()
    s["cpu_pct"] = c
    prev = prev or {}
    soft = []
    for label, fn in (("memória", read_ram), ("uptime", read_uptime), ("carga", read_load),
                      ("rede", sample_net), ("temperatura", read_temps)):
        try:
            s.update(fn() or {})
        except Exception:
            soft.append(label)
            for k in _SECTION_KEYS.get(label, ()):
                if k in prev:
                    s[k] = prev[k]
    try:
        s["cpu_cores"] = cpu_cores()
    except Exception:
        s["cpu_cores"] = os.cpu_count() or 1
    try:
        if _disks_cache["data"] is None or time.time() >= _disks_cache["next"]:
            _disks_cache["data"] = read_disks()
            _disks_cache["next"] = time.time() + float(disks_interval)
        s["disks"] = json.loads(json.dumps(_disks_cache["data"]))
    except Exception as e:
        s["disks"] = {"total": 0, "healthy": 0, "error_count": 0, "pools": [], "items": [], "error_disks": [],
                      "error": str(e)[:80]}
    s["errors"] = build_errors(s)
    s["error_count"] = len(s["errors"])
    s.pop("_net_issues", None)
    s["available"] = "ram_total_gb" in s
    s["_soft_fail"] = soft
    s["agent_version"] = AGENT_VERSION
    return s


def cpu_hot_sequence(samples, now=None, limit=59.0, gap=150.0):
    """3 amostras consecutivas acima de 59 °C. samples: [(bucket_minuto, temp), ...]."""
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
