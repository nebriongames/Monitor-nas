# -*- coding: utf-8 -*-
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]

EXPECTED = [
    ("#241111", "#ef4444"),
    ("#26150e", "#fb923c"),
    ("#241a11", "#f59e0b"),
    ("#18210f", "#a3e635"),
    ("#0d1f1a", "#4ade80"),
    ("#0d2022", "#14b8a6"),
    ("#111a2e", "#38bdf8"),
    ("#12142b", "#6366f1"),
    ("#17112e", "#a855f7"),
    ("#1a1d24", "#f3f4f6"),
]


def _schemes_from(text):
    block = re.search(r"NAS_COLOR_SCHEMES\s*=\s*\[(.*?)\];", text, re.S)
    assert block, "NAS_COLOR_SCHEMES não encontrado"
    pairs = re.findall(r'bg:\s*"(#[0-9a-fA-F]{6})",\s*accent:\s*"(#[0-9a-fA-F]{6})"', block.group(1))
    return [(a.lower(), b.lower()) for a, b in pairs]


def test_core_has_ten_unified_schemes():
    html = (ROOT / "app" / "index.html").read_text(encoding="utf-8")
    schemes = _schemes_from(html)
    assert schemes == [(a.lower(), b.lower()) for a, b in EXPECTED]
    assert "NAS_COLOR_SCHEMES.length" in html
    assert "% NAS_COLOR_SCHEMES.length" in html
    for i, (bg, accent) in enumerate(EXPECTED):
        assert (".nas-style-%d" % i) in html
        assert bg in html and accent in html


def test_storj_plugin_matches_core_palette():
    js = (ROOT / "plugins" / "storj" / "ui.js").read_text(encoding="utf-8")
    css = (ROOT / "plugins" / "storj" / "ui.css").read_text(encoding="utf-8")
    schemes = _schemes_from(js)
    assert schemes == [(a.lower(), b.lower()) for a, b in EXPECTED]
    assert "window.MonitorNAS" in js or "H.NAS_COLOR_SCHEMES" in js
    for i, (bg, accent) in enumerate(EXPECTED):
        assert ("nas-style-%d" % i) in css
        assert bg in css and accent in css


def test_numbered_nas_rotates_modulo_10():
    def index_for(n):
        return (n - 1) % 10

    assert index_for(1) == 0
    assert index_for(6) == 5
    assert index_for(7) == 6
    assert index_for(10) == 9
    assert index_for(11) == 0
    html = (ROOT / "app" / "index.html").read_text(encoding="utf-8")
    assert "(parseInt(m[1], 10) - 1) % NAS_COLOR_SCHEMES.length" in html
    assert "NAS_COLOR_MAP" in html
    assert "/api/colors" in html
    js = (ROOT / "plugins" / "storj" / "ui.js").read_text(encoding="utf-8")
    assert "(parseInt(m[1], 10) - 1) % NAS_COLOR_SCHEMES.length" in js
    assert "loadNasColors" in js
