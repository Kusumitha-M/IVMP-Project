#!/usr/bin/env python3
"""IVMP CI/CD security gate client – standard library only, so it runs in any pipeline image.

Uploads a scanner report (Trivy JSON, CycloneDX, SARIF-like formats supported by IVMP), waits for processing, then asks
IVMP whether the build may proceed under the given policy.

    export IVMP_URL=https://ivmp.example.internal      # default http://127.0.0.1:8000
    export IVMP_API_KEY=...                            # API key with scopes scans:upload + gate:check (Admin → API keys)
    trivy fs --format json -o trivy.json .
    python scripts/ivmp_gate.py trivy.json --fail-on-band High

Exit codes: 0 = gate passed, 1 = gate failed (blocking findings), 2 = usage/connection/processing error.
The API key is read from the environment only (never pass secrets as CLI arguments – they end up in shell history/logs).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path
from urllib import error, request

BANDS = ("Low", "Medium", "High", "Critical")


def _call(url: str, key: str, path: str, *, body: bytes, ctype: str, timeout: int) -> dict:
    req = request.Request(url.rstrip("/") + path, data=body, method="POST",
                          headers={"X-API-Key": key, "Content-Type": ctype, "Accept": "application/json",
                                   "User-Agent": "ivmp-gate/1.0"})
    try:
        with request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - URL is operator-supplied
            return json.loads(r.read())
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise SystemExit(_fail(f"HTTP {exc.code} on {path}: {detail}")) from None
    except error.URLError as exc:
        raise SystemExit(_fail(f"cannot reach IVMP at {url}: {exc.reason}")) from None


def _fail(msg: str) -> int:
    print(f"ivmp-gate: ERROR: {msg}", file=sys.stderr)
    return 2


def _multipart(fields: dict[str, str], file_field: str, path: Path) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append((f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; filename="{path.name}"\r\n'
                  "Content-Type: application/octet-stream\r\n\r\n").encode() + path.read_bytes() + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ivmp_gate", description=__doc__.split("\n\n")[0])
    ap.add_argument("report", type=Path, help="scanner report file")
    ap.add_argument("--scanner", help="force the parser (otherwise auto-detected), e.g. trivy, cyclonedx")
    ap.add_argument("--fail-on-band", choices=BANDS, default="Critical", help="fail if any open finding reaches this band")
    ap.add_argument("--no-fail-on-kev", action="store_true", help="do not fail just because a CISA-KEV CVE is present")
    ap.add_argument("--json-out", type=Path, help="write the gate decision as JSON (pipeline artefact)")
    ap.add_argument("--timeout", type=int, default=600)
    a = ap.parse_args(argv)

    url = os.environ.get("IVMP_URL", "http://127.0.0.1:8000")
    key = os.environ.get("IVMP_API_KEY")
    if not key:
        return _fail("set IVMP_API_KEY in the environment (scopes: scans:upload, gate:check)")
    if not a.report.is_file():
        return _fail(f"report not found: {a.report}")

    fields = {"wait": "true"}
    if a.scanner:
        fields["scanner"] = a.scanner
    body, ctype = _multipart(fields, "file", a.report)
    scan = _call(url, key, "/api/v1/scans", body=body, ctype=ctype, timeout=a.timeout)
    if scan.get("status") != "completed":
        return _fail(f"scan {scan.get('id')} status={scan.get('status')}: {scan.get('error') or scan.get('stats')}")

    policy = {"scan_id": scan["id"], "fail_on_band": a.fail_on_band, "fail_on_kev": not a.no_fail_on_kev}
    res = _call(url, key, "/api/v1/gate/check", body=json.dumps(policy).encode(), ctype="application/json",
                timeout=a.timeout)
    if a.json_out:
        a.json_out.write_text(json.dumps(res, indent=1), encoding="utf-8")

    print(f"IVMP gate – scan #{res['scan_id']} ({a.report.name}): {res['open_findings']} open findings; "
          f"policy: fail on >= {a.fail_on_band}{'' if a.no_fail_on_kev else ' or any KEV CVE'}")
    for b in res["blocking"]:
        print(f"  BLOCKING  {b['risk_score']:5.1f} {b['band']:<8} {'KEV ' if b['kev'] else '    '}"
              f"{b['cve_id'] or '-':<16} {b['title'][:80]}")
    print("RESULT: PASSED" if res["passed"] else f"RESULT: FAILED ({len(res['blocking'])} blocking finding(s))")
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
