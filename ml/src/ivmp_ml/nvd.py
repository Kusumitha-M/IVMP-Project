"""NVD API 2.0 client and CVE record parser.

`parse_cve` converts one NVD `vulnerabilities[i]` item into a flat dictionary.
The same function is used by the training pipeline and by the backend, which
guarantees identical feature inputs at training and serving time.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

import httpx

from .config import NVD_API_URL
from .http import get

log = logging.getLogger(__name__)

CVSS_PREFERENCE = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")
_V2_AV = {"NETWORK": "N", "ADJACENT_NETWORK": "A", "LOCAL": "L", "PHYSICAL": "P"}
_V2_AC = {"LOW": "L", "MEDIUM": "H", "HIGH": "H"}
_V2_AU = {"NONE": "N", "SINGLE": "L", "MULTIPLE": "H"}
_V2_IMP = {"NONE": "N", "PARTIAL": "L", "COMPLETE": "H"}


def _vector_parts(vector: str) -> dict[str, str]:
    parts = {}
    for token in vector.split("/"):
        if ":" in token:
            k, v = token.split(":", 1)
            parts[k] = v
    return parts


def _pick_metric(metrics: dict) -> tuple[str | None, dict | None]:
    for key in CVSS_PREFERENCE:
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = [e for e in entries if e.get("type") == "Primary"]
        return key, (primary or entries)[0]
    return None, None


def parse_cvss(metrics: dict) -> dict[str, Any]:
    """Select one CVSS metric (v3.1 > v3.0 > v4.0 > v2) and normalise its components."""
    out: dict[str, Any] = {k: None for k in (
        "cvss_version", "cvss_score", "cvss_vector", "cvss_source_type",
        "av", "ac", "pr", "ui", "scope", "c", "i", "a")}
    key, entry = _pick_metric(metrics or {})
    if not entry:
        return out
    data = entry.get("cvssData", {})
    out["cvss_source_type"] = entry.get("type")
    out["cvss_score"] = data.get("baseScore")
    out["cvss_vector"] = data.get("vectorString")
    if key == "cvssMetricV2":
        out["cvss_version"] = "2.0"
        out["av"] = _V2_AV.get(data.get("accessVector"))
        out["ac"] = _V2_AC.get(data.get("accessComplexity"))
        out["pr"] = _V2_AU.get(data.get("authentication"))
        out["ui"] = "R" if entry.get("userInteractionRequired") else "N"
        out["scope"] = "U"
        out["c"] = _V2_IMP.get(data.get("confidentialityImpact"))
        out["i"] = _V2_IMP.get(data.get("integrityImpact"))
        out["a"] = _V2_IMP.get(data.get("availabilityImpact"))
        return out
    parts = _vector_parts(out["cvss_vector"] or "")
    out["cvss_version"] = data.get("version")
    out["av"], out["ac"], out["pr"] = parts.get("AV"), parts.get("AC"), parts.get("PR")
    ui = parts.get("UI")
    out["ui"] = "N" if ui == "N" else ("R" if ui else None)  # v4 P/A -> R
    if key == "cvssMetricV40":
        out["scope"] = "C" if parts.get("SC", "N") != "N" else "U"
        out["c"], out["i"], out["a"] = parts.get("VC"), parts.get("VI"), parts.get("VA")
    else:
        out["scope"] = parts.get("S")
        out["c"], out["i"], out["a"] = parts.get("C"), parts.get("I"), parts.get("A")
    return out


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_cpe(criteria: str) -> dict[str, str]:
    p = criteria.split(":")
    get_ = lambda i: p[i] if len(p) > i else "*"  # noqa: E731
    return {"part": get_(2), "vendor": get_(3), "product": get_(4), "version": get_(5)}


def parse_cve(item: dict) -> dict[str, Any]:
    """Flatten one NVD API 2.0 vulnerability item."""
    cve = item.get("cve", item)
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    ranges, vendors, products = [], [], []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                cpe = parse_cpe(m.get("criteria", ""))
                if m.get("vulnerable"):
                    vendors.append(cpe["vendor"])
                    products.append(cpe["product"])
                    ranges.append({
                        "criteria": m.get("criteria"), "vendor": cpe["vendor"], "product": cpe["product"],
                        "version": cpe["version"],
                        "start_incl": m.get("versionStartIncluding"), "start_excl": m.get("versionStartExcluding"),
                        "end_incl": m.get("versionEndIncluding"), "end_excl": m.get("versionEndExcluding"),
                    })
    refs = cve.get("references", [])
    record = {
        "cve_id": cve["id"],
        "published": _parse_dt(cve.get("published")),
        "last_modified": _parse_dt(cve.get("lastModified")),
        "vuln_status": cve.get("vulnStatus"),
        "description": desc,
        "cwe_ids": cwes,
        "cpe_vendors": sorted(set(vendors)),
        "cpe_products": sorted(set(products)),
        "cpe_ranges": ranges,
        "reference_count": len(refs),
        "reference_urls": [r.get("url") for r in refs][:50],
    }
    record.update(parse_cvss(cve.get("metrics", {})))
    return record


class NvdClient:
    """Rate-limited NVD API 2.0 client.

    Public limits: 5 requests / 30 s without a key, 50 / 30 s with a key.
    """

    def __init__(self, api_key: str | None = None, timeout: float = 90.0):
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY") or None
        self.delay = 0.8 if self.api_key else 6.5
        self._last = 0.0
        self._client = httpx.Client(follow_redirects=True, timeout=timeout)

    def close(self) -> None:
        self._client.close()

    def _request(self, params: dict) -> dict:
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        headers = {"apiKey": self.api_key} if self.api_key else {}
        try:
            resp = get(NVD_API_URL, params=params, headers=headers, client=self._client, backoff=6.0)
        finally:
            self._last = time.monotonic()
        return resp.json()

    def fetch_cve(self, cve_id: str) -> dict | None:
        data = self._request({"cveId": cve_id})
        vulns = data.get("vulnerabilities", [])
        return vulns[0] if vulns else None

    def iter_published(self, start: datetime, end: datetime, page_size: int = 2000) -> Iterator[dict]:
        """Yield raw items published in [start, end); windows are split to <=120 days (API limit)."""
        cur = start
        while cur < end:
            win_end = min(cur + timedelta(days=119), end)
            index = 0
            while True:
                data = self._request({
                    "pubStartDate": cur.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "pubEndDate": win_end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "resultsPerPage": page_size, "startIndex": index})
                items = data.get("vulnerabilities", [])
                yield from items
                index += len(items)
                total = data.get("totalResults", 0)
                log.info("NVD %s..%s: %d/%d", cur.date(), win_end.date(), index, total)
                if not items or index >= total:
                    break
            cur = win_end

    def iter_modified(self, since: datetime, until: datetime) -> Iterator[dict]:
        """Incremental sync by lastModified (also limited to 120-day windows)."""
        cur = since
        while cur < until:
            win_end = min(cur + timedelta(days=119), until)
            index = 0
            while True:
                data = self._request({
                    "lastModStartDate": cur.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "lastModEndDate": win_end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "resultsPerPage": 2000, "startIndex": index})
                items = data.get("vulnerabilities", [])
                yield from items
                index += len(items)
                if not items or index >= data.get("totalResults", 0):
                    break
            cur = win_end


def write_jsonl_gz(items: Iterator[dict], path: Path) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    n = 0
    with gzip.open(tmp, "wt", encoding="utf-8") as fh:
        for it in items:
            fh.write(json.dumps(it) + "\n")
            n += 1
    tmp.replace(path)
    return n


def read_jsonl_gz(path: Path) -> Iterator[dict]:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            yield json.loads(line)
