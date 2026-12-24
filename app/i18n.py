# -*- coding: utf-8 -*-
"""Monitor NAS internationalization (en, pt-BR, es)."""
from __future__ import annotations

import json
import os
from typing import Dict, Iterable, List, Optional

SUPPORTED = ("en", "pt-BR", "es")
DEFAULT_LANGUAGE = (os.environ.get("DEFAULT_LANGUAGE") or "en").strip() or "en"

_CACHE: Dict[str, dict] = {}


def locales_dir() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "locales")


def default_language() -> str:
    raw = (os.environ.get("DEFAULT_LANGUAGE") or DEFAULT_LANGUAGE or "en").strip() or "en"
    return raw if raw in SUPPORTED else "en"


def normalize_lang(value: Optional[str]) -> str:
    fallback = default_language()
    raw = (value or "").strip().replace("_", "-")
    if not raw:
        return fallback
    low = raw.lower()
    if low in ("pt", "pt-br", "pt-pt"):
        return "pt-BR"
    if low.startswith("es"):
        return "es"
    if low.startswith("en"):
        return "en"
    for code in SUPPORTED:
        if low == code.lower():
            return code
    return fallback


def detect_from_accept(header: Optional[str]) -> str:
    if not header:
        return default_language()
    parts = []
    for item in header.split(","):
        item = item.strip()
        if not item:
            continue
        lang, _, rest = item.partition(";")
        q = 1.0
        if rest.strip().startswith("q="):
            try:
                q = float(rest.strip()[2:])
            except ValueError:
                q = 0.0
        parts.append((q, lang.strip()))
    parts.sort(key=lambda x: -x[0])
    for _, lang in parts:
        n = normalize_lang(lang)
        if n in SUPPORTED and (lang.lower().startswith(n.lower()[:2]) or n.lower() == lang.lower()):
            return n
        if lang.lower().startswith("pt"):
            return "pt-BR"
        if lang.lower().startswith("es"):
            return "es"
        if lang.lower().startswith("en"):
            return "en"
    return default_language()


def load_locale(lang: str) -> dict:
    code = normalize_lang(lang)
    if code in _CACHE:
        return _CACHE[code]
    path = os.path.join(locales_dir(), code + ".json")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("invalid locale: %s" % code)
    _CACHE[code] = data
    return data


def flatten_keys(obj, prefix: str = "") -> List[str]:
    keys = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = ("%s.%s" % (prefix, k)) if prefix else str(k)
            if isinstance(v, dict):
                keys.extend(flatten_keys(v, p))
            else:
                keys.append(p)
    return keys


def locale_key_sets() -> Dict[str, set]:
    return {code: set(flatten_keys(load_locale(code))) for code in SUPPORTED}


def translate(lang: str, key: str, default: Optional[str] = None) -> str:
    data = load_locale(lang)
    cur = data
    for part in key.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default if default is not None else key
        cur = cur[part]
    return str(cur) if not isinstance(cur, dict) else (default if default is not None else key)


def available() -> Iterable[str]:
    return SUPPORTED
