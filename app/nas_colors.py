# -*- coding: utf-8 -*-
"""Paletas dos cards de NAS: 10 esquemas padrão, customização e mapa por servidor."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")

# Ordem do arco-íris + Cinza com branco (índices 0–9).
DEFAULT_NAS_COLOR_SCHEMES: List[Dict[str, str]] = [
    {"bg": "#241111", "accent": "#ef4444"},  # 0 vermelho
    {"bg": "#26150e", "accent": "#fb923c"},  # 1 laranja
    {"bg": "#241a11", "accent": "#f59e0b"},  # 2 amarelo/âmbar
    {"bg": "#18210f", "accent": "#a3e635"},  # 3 lima
    {"bg": "#0d1f1a", "accent": "#4ade80"},  # 4 verde
    {"bg": "#0d2022", "accent": "#14b8a6"},  # 5 turquesa
    {"bg": "#111a2e", "accent": "#38bdf8"},  # 6 azul
    {"bg": "#12142b", "accent": "#6366f1"},  # 7 índigo
    {"bg": "#17112e", "accent": "#a855f7"},  # 8 roxo
    {"bg": "#1a1d24", "accent": "#f3f4f6"},  # 9 cinza com branco
]

SCHEME_COUNT = len(DEFAULT_NAS_COLOR_SCHEMES)


def normalize_hex(value: Any) -> Optional[str]:
    s = str(value or "").strip()
    if re.fullmatch(r"[0-9a-fA-F]{6}", s):
        s = "#" + s
    if not HEX_RE.match(s):
        return None
    return s.lower()


def default_schemes() -> List[Dict[str, str]]:
    return [dict(item) for item in DEFAULT_NAS_COLOR_SCHEMES]


def effective_schemes(cfg: Optional[dict] = None) -> List[Dict[str, str]]:
    """Mescla customizações válidas sobre os 10 padrões. Entrada inválida é ignorada."""
    out = default_schemes()
    raw = (cfg or {}).get("nas_color_schemes") if isinstance(cfg, dict) else None
    if not isinstance(raw, list):
        return out
    for i, item in enumerate(raw[:SCHEME_COUNT]):
        if not isinstance(item, dict):
            continue
        bg = normalize_hex(item.get("bg"))
        accent = normalize_hex(item.get("accent"))
        if bg:
            out[i]["bg"] = bg
        if accent:
            out[i]["accent"] = accent
    return out


def schemes_are_default(schemes: List[Dict[str, str]]) -> bool:
    defs = default_schemes()
    if not isinstance(schemes, list) or len(schemes) != SCHEME_COUNT:
        return False
    for a, b in zip(schemes, defs):
        if normalize_hex(a.get("bg")) != b["bg"] or normalize_hex(a.get("accent")) != b["accent"]:
            return False
    return True


def parse_schemes_payload(raw: Any) -> List[Dict[str, str]]:
    """Valida a lista enviada pela UI. Levanta ValueError se algum hex for inválido."""
    if not isinstance(raw, list) or len(raw) != SCHEME_COUNT:
        raise ValueError("Envie exatamente 10 esquemas de cores.")
    out = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError("Esquema %d inválido." % i)
        bg = normalize_hex(item.get("bg"))
        accent = normalize_hex(item.get("accent"))
        if not bg or not accent:
            raise ValueError("Esquema %d: use cores hex no formato #RRGGBB." % i)
        out.append({"bg": bg, "accent": accent})
    return out


def parse_color_map(raw: Any) -> Dict[str, int]:
    if raw in (None, ""):
        return {}
    if not isinstance(raw, dict):
        raise ValueError("Mapa de cores por servidor inválido.")
    out: Dict[str, int] = {}
    for key, val in raw.items():
        k = str(key or "").strip()[:80]
        if not k:
            continue
        if val in (None, "", "auto"):
            continue
        try:
            idx = int(val)
        except (TypeError, ValueError):
            raise ValueError("Índice de esquema inválido para %s." % k)
        if idx < 0 or idx >= SCHEME_COUNT:
            raise ValueError("Esquema fora da faixa 0–9 para %s." % k)
        out[k] = idx
    return out


def effective_color_map(cfg: Optional[dict] = None) -> Dict[str, int]:
    raw = (cfg or {}).get("nas_color_map") if isinstance(cfg, dict) else None
    try:
        return parse_color_map(raw if isinstance(raw, dict) else {})
    except ValueError:
        return {}


def public_payload(cfg: Optional[dict] = None) -> dict:
    schemes = effective_schemes(cfg)
    cmap = effective_color_map(cfg)
    return {
        "ok": True,
        "schemes": schemes,
        "defaults": default_schemes(),
        "map": cmap,
        "customized": (not schemes_are_default(schemes)) or bool(cmap),
    }
