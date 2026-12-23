# -*- coding: utf-8 -*-
import os
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP = {".git", "__pycache__", ".pytest_cache"}
PATTERNS = [
    re.compile(r"192\.168\.88\."),
    re.compile(r"192\.168\.19\."),
    re.compile(r"nebriongames\.com", re.I),
    re.compile(r"reinarte\.com", re.I),
    re.compile(r"@[a-z0-9.-]+\.(com|com\.br|net)", re.I),
]


def test_no_private_personal_data():
    offenders = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        for name in filenames:
            path = pathlib.Path(dirpath) / name
            if path.suffix.lower() in {".png", ".pyc"}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except Exception:
                continue
            for pat in PATTERNS:
                if pat.search(text):
                    # example.com emails in fixtures are allowed
                    if "example.com" in text and pat.pattern.startswith("@"):
                        # still flag non-example emails
                        emails = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
                        bad = [e for e in emails if not e.endswith("@example.com")]
                        if bad:
                            offenders.append("%s: %s" % (path, bad))
                        continue
                    offenders.append("%s matches %s" % (path, pat.pattern))
    assert not offenders, offenders
