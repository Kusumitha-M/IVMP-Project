"""NLP advisory analysis – rule-based entity extraction (synopsis 6.4.2, classical-NLP tier per ADR-004).

Extracts FIXED and AFFECTED version mentions, patch identifiers and workarounds from advisory or
CVE description text. The trained sentence classifier (ivmp_ml.nlp) complements this at training time;
the patterns here are deterministic, explainable and evaluated against OSV ground truth.
"""
from __future__ import annotations

import re

VERSION = r"v?\d+(?:\.\d+){1,3}(?:[-_.]?(?:p\d+|rc\d+|beta\d*|alpha\d*|post\d+|r\d+))?"
FIXED_PATTERNS = [
    rf"(?:fixed|patched|resolved|addressed|remediated)\s+in\s+(?:version\s+|v)?(?P<v>{VERSION})",
    rf"(?:upgrade|update)\s+to\s+(?:version\s+|v)?(?P<v>{VERSION})",
    rf"(?:version\s+)?(?P<v>{VERSION})\s+(?:and later\s+)?(?:fixes|contains a fix|includes a fix|addresses|patches|resolves)",
    rf"(?:has been|was|is)\s+(?:fixed|patched)\s+in\s+(?:version\s+)?(?P<v>{VERSION})",
    rf"users should (?:upgrade|update) to\s+(?:version\s+)?(?P<v>{VERSION})",
]
AFFECTED_PATTERNS = [
    rf"(?:before|prior to|earlier than|below)\s+(?:version\s+)?(?P<v>{VERSION})",
    rf"(?:through|up to and including|up to|<=)\s+(?:version\s+)?(?P<v>{VERSION})",
    rf"versions?\s+(?P<a>{VERSION})\s+(?:through|to|-)\s+(?P<v>{VERSION})",
]
PATCH_ID = re.compile(r"\b(?:KB\d{6,7}|MS\d{2}-\d{3}|RHSA-\d{4}:\d{4,5}|DSA-\d{4,5}-\d|USN-\d{4,5}-\d+|GHSA-[\w]{4}-[\w]{4}-[\w]{4})\b")
WORKAROUND = re.compile(r"(?:workaround|mitigat\w+|as a temporary measure|disable|restrict access)[^.]{5,250}\.", re.I)
_FIXED_RE = [re.compile(p, re.I) for p in FIXED_PATTERNS]
_AFFECTED_RE = [re.compile(p, re.I) for p in AFFECTED_PATTERNS]


def _clean(v: str) -> str:
    return v.lstrip("vV").rstrip(".")


def extract_fixed_version(text: str) -> str | None:
    """Most explicit fixed-version mention; 'before X' implies X is the fix when nothing explicit exists."""
    if not text:
        return None
    for rx in _FIXED_RE:
        m = rx.search(text)
        if m:
            return _clean(m.group("v"))
    m = re.search(rf"(?:before|prior to)\s+(?:version\s+)?(?P<v>{VERSION})", text, re.I)
    return _clean(m.group("v")) if m else None


def analyse(text: str) -> dict:
    """Structured record (synopsis example: product, affected, fixed, type, workaround)."""
    text = text or ""
    affected = []
    for rx in _AFFECTED_RE:
        for m in rx.finditer(text):
            affected.append({"upto": _clean(m.group("v")), "from": _clean(m.group("a")) if "a" in m.groupdict() and m.group("a") else None,
                             "inclusive": not re.match(r"(?:before|prior|earlier|below)", m.group(0), re.I)})
    attack = None
    for label, rx in (("remote code execution", r"remote code execution|execute arbitrary code"),
                      ("sql injection", r"sql injection"), ("cross-site scripting", r"cross[- ]site scripting"),
                      ("buffer overflow", r"buffer overflow|out-of-bounds write"), ("denial of service", r"denial of service"),
                      ("path traversal", r"path traversal|directory traversal"),
                      ("authentication bypass", r"authentication bypass"), ("information disclosure", r"information disclosure")):
        if re.search(rx, text, re.I):
            attack = label
            break
    wk = WORKAROUND.search(text)
    return {"fixed_version": extract_fixed_version(text), "affected": affected, "patch_ids": sorted(set(PATCH_ID.findall(text))),
            "attack_type": attack, "workaround": wk.group(0).strip() if wk else None}
