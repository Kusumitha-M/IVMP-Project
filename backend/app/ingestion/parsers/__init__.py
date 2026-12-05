"""Scanner connector registry and automatic format detection.

Each parser implements the same contract: bytes -> ParseResult (synopsis: pluggable connectors).
"""
from __future__ import annotations

import json

from defusedxml import ElementTree as ET

from app.ingestion.parsers import csv_generic, nessus, nmap, openvas, sbom, trivy, zap
from app.ingestion.schema import ParseResult

PARSERS = {
    "trivy": trivy.parse, "nmap": nmap.parse, "zap": zap.parse, "zap-xml": zap.parse_xml, "openvas": openvas.parse,
    "nessus": nessus.parse, "csv": csv_generic.parse, "cyclonedx": sbom.parse_cyclonedx, "spdx": sbom.parse_spdx,
}


class UnsupportedFormat(ValueError):
    pass


def detect_format(raw: bytes) -> str:
    head = raw.lstrip()[:1]
    if head in (b"{", b"["):
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise UnsupportedFormat(f"invalid JSON: {exc}") from exc
        for name, check in (("trivy", trivy.detect), ("zap", zap.detect), ("cyclonedx", sbom.detect_cyclonedx),
                            ("spdx", sbom.detect_spdx)):
            if check(doc):
                return name
        raise UnsupportedFormat("unrecognised JSON report")
    if head == b"<":
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise UnsupportedFormat(f"invalid XML: {exc}") from exc
        for name, check in (("nmap", nmap.detect_xml), ("zap-xml", zap.detect_xml), ("nessus", nessus.detect_xml),
                            ("openvas", openvas.detect_xml)):
            if check(root):
                return name
        raise UnsupportedFormat("unrecognised XML report")
    text = raw.decode("utf-8-sig", errors="replace")
    if csv_generic.detect_text(text):
        return "csv"
    raise UnsupportedFormat("unsupported file format")


def parse_report(raw: bytes, fmt: str | None = None) -> tuple[str, ParseResult]:
    fmt = fmt or detect_format(raw)
    if fmt not in PARSERS:
        raise UnsupportedFormat(f"unknown scanner format {fmt}")
    return fmt, PARSERS[fmt](raw)
