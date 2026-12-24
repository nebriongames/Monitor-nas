# -*- coding: utf-8 -*-
"""Identificação de dispositivos LAN: OUI extra, hostname e vínculos pai→filho."""
from __future__ import annotations

import ipaddress
import re
import socket
import struct
import threading
from typing import Dict, Iterable, List, Optional, Tuple

# Prefixos que a tabela principal ainda não cobre (MikroTik/RouterBOARD e afins).
OUI_EXTRA = {
    "000C42": ("MikroTik", "router"),
    "04F41C": ("MikroTik", "router"),
    "085531": ("MikroTik", "router"),
    "18FD74": ("MikroTik", "router"),
    "24D976": ("MikroTik", "router"),
    "2CC81B": ("MikroTik", "router"),
    "38327A": ("MikroTik", "router"),
    "488F5A": ("MikroTik", "router"),
    "48A98A": ("MikroTik", "router"),
    "4C5E0C": ("MikroTik", "router"),
    "64D154": ("MikroTik", "router"),
    "6C3B6B": ("MikroTik", "router"),
    "744D28": ("MikroTik", "router"),
    "789A18": ("MikroTik", "router"),
    "B869F4": ("MikroTik", "router"),
    "C4AD34": ("MikroTik", "router"),
    "CC2DE0": ("MikroTik", "router"),
    "D0EA11": ("MikroTik", "router"),
    "D401C3": ("MikroTik", "router"),
    "D4CA6D": ("MikroTik", "router"),
    "DC2C6E": ("MikroTik", "router"),
    "E48D8C": ("MikroTik", "router"),
    "F41E57": ("MikroTik", "router"),
    "001A3F": ("Intelbras", "router"),
    "180D2C": ("Intelbras", "router"),
    "D8365F": ("Intelbras", "router"),
    "B827EB": ("Raspberry Pi", "iot"),
    "DCA632": ("Raspberry Pi", "iot"),
    "E45F01": ("Raspberry Pi", "iot"),
    "D83ADD": ("Raspberry Pi", "iot"),
    "2CCF67": ("Raspberry Pi", "iot"),
    "28CDC1": ("Raspberry Pi", "iot"),
    "00E04C": ("Realtek", "pc"),
    "FC934E": ("Realtek", "pc"),
    "525400": ("QEMU", "pc"),
}

_MAC_RE = re.compile(r"[^0-9A-Fa-f]")
_LINK_KEY_RE = re.compile(r"^(mac:[0-9A-F]{12}|ip:\d{1,3}(?:\.\d{1,3}){3})$")


def mac_hex(mac) -> str:
    h = _MAC_RE.sub("", str(mac or "")).upper()
    return h if len(h) >= 6 else ""


def normalize_mac(mac) -> Optional[str]:
    h = mac_hex(mac)
    if len(h) < 12:
        return None
    h = h[:12]
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def mac_is_private(mac) -> bool:
    h = mac_hex(mac)
    if len(h) < 2:
        return False
    try:
        return bool(int(h[:2], 16) & 0x02)
    except Exception:
        return False


def oui_extra_lookup(mac) -> Optional[Tuple[str, str]]:
    h = mac_hex(mac)
    if not h:
        return None
    for n in (9, 7, 6):
        if len(h) >= n and h[:n] in OUI_EXTRA:
            return OUI_EXTRA[h[:n]]
    return None


def device_link_key(host: dict) -> str:
    mac = normalize_mac((host or {}).get("mac"))
    if mac:
        return "mac:" + mac.replace(":", "")
    ip = str((host or {}).get("ip") or "").strip()
    return "ip:" + ip


def _clean_link_key(value) -> Optional[str]:
    raw = str(value or "").strip()
    if not raw:
        return None
    if raw.startswith("mac:") or raw.startswith("ip:"):
        key = raw.lower() if raw.startswith("ip:") else ("mac:" + mac_hex(raw[4:]))
        if raw.startswith("mac:"):
            hx = mac_hex(raw[4:])
            if len(hx) < 12:
                return None
            key = "mac:" + hx[:12]
        else:
            try:
                ipaddress.ip_address(raw[3:])
            except Exception:
                return None
            key = "ip:" + raw[3:]
        return key if _LINK_KEY_RE.match(key) else None
    mac = normalize_mac(raw)
    if mac and (":" in raw or "-" in raw or len(mac_hex(raw)) == 12):
        return "mac:" + mac.replace(":", "")
    try:
        ipaddress.ip_address(raw)
        return "ip:" + raw
    except Exception:
        return None


def sanitize_device_links(raw) -> Dict[str, str]:
    out = {}
    if not isinstance(raw, dict):
        return out
    for child, parent in raw.items():
        ck = _clean_link_key(child)
        pk = _clean_link_key(parent)
        if not ck or not pk or ck == pk:
            continue
        out[ck] = pk
    return _drop_cycles(out)


def _drop_cycles(links: Dict[str, str]) -> Dict[str, str]:
    clean = dict(links)
    changed = True
    while changed:
        changed = False
        for child in list(clean):
            if link_would_cycle(clean, child, clean[child], ignore_existing=True):
                clean.pop(child, None)
                changed = True
    return clean


def link_would_cycle(links: Dict[str, str], child: str, parent: Optional[str], ignore_existing: bool = False) -> bool:
    if not parent:
        return False
    if child == parent:
        return True
    seen = {child}
    cur = parent
    guard = 0
    table = dict(links)
    if not ignore_existing:
        table.pop(child, None)
    while cur:
        if cur in seen:
            return True
        seen.add(cur)
        cur = table.get(cur)
        guard += 1
        if guard > 256:
            return True
    return False


def resolve_link_key(token, hosts: Iterable[dict]) -> Optional[str]:
    key = _clean_link_key(token)
    hosts = list(hosts or [])
    by_key = {device_link_key(h): h for h in hosts if h.get("ip")}
    by_ip = {str(h.get("ip")): h for h in hosts if h.get("ip")}
    by_mac = {}
    for h in hosts:
        mac = normalize_mac(h.get("mac"))
        if mac:
            by_mac[mac.replace(":", "")] = h
    if key and key in by_key:
        return key
    raw = str(token or "").strip()
    if raw in by_ip:
        return device_link_key(by_ip[raw])
    mac = normalize_mac(raw)
    if mac and mac.replace(":", "") in by_mac:
        return device_link_key(by_mac[mac.replace(":", "")])
    return key


def apply_device_link(links: Dict[str, str], child_token, parent_token, hosts: Iterable[dict]) -> Tuple[Dict[str, str], Optional[str]]:
    child = resolve_link_key(child_token, hosts)
    if not child:
        return links, "Dispositivo filho inválido."
    parent_raw = parent_token
    if parent_raw in (None, "", False, "none", "root", "null"):
        out = dict(links)
        out.pop(child, None)
        # also drop ip:/mac: aliases of the same host
        host = _host_for_key(child, hosts)
        if host:
            out.pop(device_link_key(host), None)
            out.pop("ip:" + str(host.get("ip")), None)
            mac = normalize_mac(host.get("mac"))
            if mac:
                out.pop("mac:" + mac.replace(":", ""), None)
        return out, None
    parent = resolve_link_key(parent_raw, hosts)
    if not parent:
        return links, "Dispositivo pai inválido."
    if child == parent:
        return links, "Um dispositivo não pode ser conectado a si mesmo."
    if link_would_cycle(links, child, parent):
        return links, "Este vínculo criaria um ciclo entre os dispositivos."
    out = dict(links)
    host = _host_for_key(child, hosts)
    if host:
        out.pop("ip:" + str(host.get("ip")), None)
        mac = normalize_mac(host.get("mac"))
        if mac:
            out.pop("mac:" + mac.replace(":", ""), None)
    out[child] = parent
    return out, None


def _host_for_key(key: str, hosts: Iterable[dict]) -> Optional[dict]:
    for h in hosts or []:
        if device_link_key(h) == key:
            return h
        if key == "ip:" + str(h.get("ip") or ""):
            return h
        mac = normalize_mac(h.get("mac"))
        if mac and key == "mac:" + mac.replace(":", ""):
            return h
    return None


def parent_key_for_host(host: dict, links: Dict[str, str]) -> Optional[str]:
    if not links:
        return None
    key = device_link_key(host)
    if key in links:
        return links[key]
    ip_key = "ip:" + str(host.get("ip") or "")
    if ip_key in links:
        return links[ip_key]
    mac = normalize_mac(host.get("mac"))
    if mac:
        mk = "mac:" + mac.replace(":", "")
        if mk in links:
            return links[mk]
    return None


def annotate_device_links(hosts: List[dict], links: Dict[str, str]) -> None:
    links = sanitize_device_links(links)
    by_key = {}
    for h in hosts:
        h["link_key"] = device_link_key(h)
        by_key[h["link_key"]] = h
        by_key["ip:" + str(h.get("ip") or "")] = h
        mac = normalize_mac(h.get("mac"))
        if mac:
            by_key["mac:" + mac.replace(":", "")] = h
    children = {}
    for h in hosts:
        pk = parent_key_for_host(h, links)
        parent = by_key.get(pk) if pk else None
        if parent and parent is not h and not parent.get("dedicated"):
            h["parent_key"] = parent.get("link_key")
            h["parent_ip"] = parent.get("ip")
            children.setdefault(parent.get("link_key"), []).append(h.get("link_key"))
        else:
            h["parent_key"] = None
            h["parent_ip"] = None
    for h in hosts:
        kids = children.get(h.get("link_key")) or []
        h["child_keys"] = kids
        h["connected_count"] = len(kids)


def _call_timeout(fn, timeout: float, default=None):
    box = {}

    def run():
        try:
            box["v"] = fn()
        except Exception:
            box["v"] = default

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    return box.get("v", default)


def reverse_dns_timeout(ip: str, timeout: float = 0.55) -> Optional[str]:
    def lookup():
        name = socket.gethostbyaddr(ip)[0]
        if name and name != ip:
            return str(name).rstrip(".")
        return None

    return _call_timeout(lookup, timeout, None)


def _nb_encode_star() -> bytes:
    return (b"\x80\x94\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20" +
            b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00\x00\x21\x00\x01")


def parse_netbios_names(data: bytes) -> Optional[str]:
    if not data or len(data) < 57:
        return None
    try:
        idx = 12
        # skip question name
        if data[idx] == 0x20:
            idx += 34
        else:
            while idx < len(data) and data[idx] != 0:
                idx += 1 + data[idx]
            idx += 1
        idx += 4
        if idx + 12 > len(data):
            return None
        # skip answer name/type/class/ttl/rdlength
        if data[idx] & 0xC0:
            idx += 2
        else:
            while idx < len(data) and data[idx] != 0:
                idx += 1 + data[idx]
            idx += 1
        if idx + 10 > len(data):
            return None
        rdlen = struct.unpack("!H", data[idx + 8:idx + 10])[0]
        idx += 10
        rdata = data[idx:idx + rdlen]
        if not rdata:
            return None
        n = rdata[0]
        best = None
        for i in range(n):
            off = 1 + i * 18
            if off + 18 > len(rdata):
                break
            raw = rdata[off:off + 15]
            name = raw.decode("ascii", "ignore").strip()
            ntype = rdata[off + 15]
            flags = struct.unpack("!H", rdata[off + 16:off + 18])[0]
            group = bool(flags & 0x8000)
            if not name or group:
                continue
            if ntype in (0x00, 0x20) and not best:
                best = name
        return best
    except Exception:
        return None


def netbios_name(ip: str, timeout: float = 0.4) -> Optional[str]:
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(_nb_encode_star(), (ip, 137))
        data, _ = sock.recvfrom(2048)
        return parse_netbios_names(data)
    except Exception:
        return None
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def _dns_encode_name(name: str) -> bytes:
    out = b""
    for part in str(name).strip(".").split("."):
        if not part:
            continue
        b = part.encode("idna")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _dns_query_ptr(name: str, qid: int = 0x4D4E) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0000, 1, 0, 0, 0)
    return header + _dns_encode_name(name) + struct.pack("!HH", 12, 1)


def _dns_read_name(data: bytes, idx: int) -> Tuple[str, int]:
    labels = []
    jumped = False
    end = idx
    seen = 0
    while idx < len(data) and seen < 20:
        seen += 1
        ln = data[idx]
        if ln == 0:
            if not jumped:
                end = idx + 1
            break
        if ln & 0xC0 == 0xC0:
            if idx + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[idx + 1]
            if not jumped:
                end = idx + 2
            idx = ptr
            jumped = True
            continue
        idx += 1
        labels.append(data[idx:idx + ln].decode("utf-8", "ignore"))
        idx += ln
        if not jumped:
            end = idx
    return ".".join(labels), end


def parse_dns_ptr(data: bytes) -> Optional[str]:
    if not data or len(data) < 12:
        return None
    try:
        _, _, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
        idx = 12
        for _ in range(qd):
            _, idx = _dns_read_name(data, idx)
            idx += 4
        for _ in range(an):
            _, idx = _dns_read_name(data, idx)
            if idx + 10 > len(data):
                return None
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[idx:idx + 10])
            idx += 10
            if rtype == 12:
                name, _ = _dns_read_name(data, idx)
                name = (name or "").rstrip(".")
                if name:
                    return name
            idx += rdlen
    except Exception:
        return None
    return None


def mdns_name(ip: str, timeout: float = 0.4) -> Optional[str]:
    try:
        parts = str(ip).split(".")
        if len(parts) != 4:
            return None
        rev = ".".join(reversed(parts)) + ".in-addr.arpa"
        query = _dns_query_ptr(rev)
    except Exception:
        return None
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(query, (ip, 5353))
        try:
            data, _ = sock.recvfrom(2048)
            name = parse_dns_ptr(data)
            if name:
                return name
        except Exception:
            pass
        sock.sendto(query, ("224.0.0.251", 5353))
        deadline_tries = 3
        for _ in range(deadline_tries):
            try:
                data, addr = sock.recvfrom(2048)
            except Exception:
                break
            if addr and addr[0] not in (ip, "224.0.0.251"):
                # still accept if the PTR is present
                pass
            name = parse_dns_ptr(data)
            if name:
                return name
        return None
    except Exception:
        return None
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def resolve_hostname(ip: str, timeout: float = 0.55) -> Optional[str]:
    name = reverse_dns_timeout(ip, timeout=timeout)
    if name:
        return name
    name = netbios_name(ip, timeout=min(0.4, timeout))
    if name:
        return name
    return mdns_name(ip, timeout=min(0.4, timeout))
