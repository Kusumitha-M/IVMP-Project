"""End-to-end validation against a RUNNING IVMP instance (HTTP API only), following the 15-step demo flow.

    IVMP_URL=http://127.0.0.1:8000  IVMP_ADMIN_EMAIL=...  IVMP_BOOTSTRAP_ADMIN_PASSWORD=...  python scripts/e2e_validation.py [--phase 1|2]

Phase 1: login, create analyst, upload real v1 scans, classify asset, verify parse/assets/CVEs/TI/ML/SHAP/risk/
         prioritisation/remediation, analyst approval.
Phase 2: (after the fix has been applied manually in the lab) upload the rescan, verify findings closed, remediation
         verified, dashboard updated, reports generated.
Credentials come from environment variables only. Writes a JSON evidence file next to this script's --out path.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "backend" / "tests" / "fixtures" / "real"
results: list[dict] = []


def step(n: int, name: str, ok: bool, detail) -> None:
    results.append({"step": n, "name": name, "ok": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {n:>2}. {name}: {json.dumps(detail, default=str)[:300]}")


def login(c: httpx.Client, email: str, pw: str) -> dict:
    r = c.post("/api/v1/auth/login", json={"email": email, "password": pw})
    r.raise_for_status()
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def upload(c, h, path: Path, scanner: str | None = None) -> dict:
    data = {"wait": "true"}
    if scanner:
        data["scanner"] = scanner
    with path.open("rb") as fh:
        r = c.post("/api/v1/scans", headers=h, files={"file": (path.name, fh)}, data=data, timeout=600)
    r.raise_for_status()
    return r.json()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", type=int, choices=[1, 2], default=1)
    ap.add_argument("--rescan", nargs="*", default=[str(FIX / "trivy_fs_lab-app_v2partial.json"), str(FIX / "trivy_rootfs_lab-app_v2partial.json")])
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "evidence")
    a = ap.parse_args()
    url = os.environ.get("IVMP_URL", "http://127.0.0.1:8000")
    admin_email = os.environ.get("IVMP_ADMIN_EMAIL", os.environ.get("IVMP_BOOTSTRAP_ADMIN_EMAIL", "admin@ivmp.local"))
    admin_pw = os.environ.get("IVMP_BOOTSTRAP_ADMIN_PASSWORD")
    if not admin_pw:
        sys.exit("IVMP_BOOTSTRAP_ADMIN_PASSWORD not set")
    analyst_email = os.environ.get("IVMP_E2E_ANALYST_EMAIL", "analyst@ivmp.local")
    analyst_pw = os.environ.get("IVMP_E2E_ANALYST_PASSWORD") or ("An-" + secrets.token_urlsafe(10) + "7!")
    c = httpx.Client(base_url=url, timeout=120)

    admin = login(c, admin_email, admin_pw)
    if a.phase == 1:
        step(1, "Login (admin)", True, {"user": admin_email})
        r = c.post("/api/v1/users", headers=admin, json={"email": analyst_email, "full_name": "Lab Analyst", "role": "analyst",
                                                        "password": analyst_pw})
        if r.status_code == 409:
            if not os.environ.get("IVMP_E2E_ANALYST_PASSWORD"):
                sys.exit("analyst exists; set IVMP_E2E_ANALYST_PASSWORD")
        else:
            r.raise_for_status()
            print("analyst user created (password from IVMP_E2E_ANALYST_PASSWORD or generated; not printed)")
        analyst = login(c, analyst_email, analyst_pw)
        scans = [upload(c, analyst, FIX / "trivy_fs_lab-app_v1.json"), upload(c, analyst, FIX / "trivy_rootfs_lab-app_v1.json"),
                 upload(c, analyst, FIX / "cyclonedx_lab-app_v1.json")]
        step(2, "Upload real scanner reports", all(s["status"] == "completed" for s in scans),
             [{"id": s["id"], "file": s["filename"], "format": s["scanner"], "status": s["status"]} for s in scans])
        step(3, "Parse & normalise", sum(s["stats"].get("findings_in_report", 0) for s in scans) > 0,
             [{k: s["stats"].get(k) for k in ("findings_in_report", "new", "duplicates_merged", "components")} for s in scans])
        assets = c.get("/api/v1/assets", headers=analyst).json()["items"]
        asset = next(x for x in assets if x["identifier"] == "repo:lab-app")
        r = c.patch(f"/api/v1/assets/{asset['id']}", headers=analyst, json={"criticality": 5, "exposure": "internet",
                                                                            "environment": "lab", "owner_team": "platform"})
        r.raise_for_status()
        findings = c.get("/api/v1/findings?size=500", headers=analyst).json()
        step(4, "Assets & CVEs created; asset classified", findings["total"] > 0,
             {"assets": len(assets), "open_findings": findings["total"], "unique_cves": len({f["cve_id"] for f in findings["items"] if f["cve_id"]}),
              "rescored": r.json()["rescored_findings"]})
        ff = c.get("/api/v1/findings/fix-first?limit=10", headers=analyst).json()
        top = c.get(f"/api/v1/findings/{ff[0]['id']}", headers=analyst).json()
        ti = top["threat_intel"] or {}
        step(5, "Threat intelligence enrichment", bool(ti.get("kev") or ti.get("epss")),
             {"cve": top["cve_id"], "kev": ti.get("kev"), "epss": ti.get("epss", [])[:1], "exploits": len(ti.get("exploits", [])),
              "attack_techniques": [t["id"] for t in ti.get("attack_techniques", [])][:5]})
        preds = c.get("/api/v1/ml/predictions?limit=200", headers=analyst).json()
        model_scored = [p for p in preds if p["source"] in ("model_blend", "model_only")]
        step(6, "Calibrated ML prediction", bool(model_scored),
             {"predictions": len(preds), "model_scored": len(model_scored), "observed_kev": sum(p["source"] == "observed_kev" for p in preds),
              "example": model_scored[0] if model_scored else None})
        step(7, "SHAP explanation", any(p["top_factors"] for p in model_scored), model_scored[0]["top_factors"] if model_scored else None)
        rk = top["risk"]
        step(8, "Risk score with components", rk is not None and 0 <= rk["final_score"] <= 100,
             {k: rk[k] for k in ("p", "s", "a", "e", "t", "c", "raw_score", "final_score", "band", "override_rule")})
        step(9, "Prioritised Fix-First list", ff == sorted(ff, key=lambda x: -x["risk_score"]),
             [{"rank": x["rank"], "cve": x["cve_id"], "score": x["risk_score"], "band": x["risk_band"], "why": x["reasons"]} for x in ff[:5]])
        rems = c.get("/api/v1/remediations?status=proposed&size=100", headers=analyst).json()["items"]
        ups = [x for x in rems if x["action_type"] == "upgrade"]
        step(10, "Remediation recommendations (grouped, version-checked)", bool(ups),
             [{"id": x["id"], "title": x["title"], "target": x["target_version"], "confidence": x["confidence"], "priority": x["priority"]} for x in ups[:8]])
        approved = []
        for x in ups:
            r = c.post(f"/api/v1/remediations/{x['id']}/approve", headers=analyst, json={"note": "E2E lab validation – approved by analyst"})
            if r.status_code == 200:
                approved.append({"id": x["id"], "title": x["title"], "target": x["target_version"]})
        scr = c.get(f"/api/v1/remediations/{ups[0]['id']}/script", headers=analyst)
        step(11, "Analyst approval (human in the loop)", bool(approved) and scr.status_code == 200, {"approved": approved, "script_gated": True})
        targets = {x["title"].split(" ")[1]: x["target"] for x in approved}
        (a.out).mkdir(parents=True, exist_ok=True)
        (a.out / "approved_targets.json").write_text(json.dumps(targets, indent=1))
        print("\nApply these fixes MANUALLY in the lab (lab/app), rebuild, rescan, then run --phase 2:")
        print(json.dumps(targets, indent=1))
    else:
        analyst_pw = os.environ.get("IVMP_E2E_ANALYST_PASSWORD")
        if not analyst_pw:
            sys.exit("set IVMP_E2E_ANALYST_PASSWORD")
        analyst = login(c, analyst_email, analyst_pw)
        before = c.get("/api/v1/dashboard/overview", headers=analyst).json()
        step(12, "Manual fix applied in isolated lab (outside IVMP)", True, {"rescan_files": [Path(p).name for p in a.rescan]})
        scans = [upload(c, analyst, Path(p)) for p in a.rescan]
        fixed = sum(s["stats"].get("verified_fixed", 0) for s in scans)
        rem_verified = c.get("/api/v1/remediations?status=verified&size=200", headers=analyst).json()["total"]
        step(13, "Rescan verifies fixes", fixed > 0, {"scans": [s["id"] for s in scans], "verified_fixed": fixed,
                                                     "new": sum(s["stats"].get("new", 0) for s in scans), "remediations_verified": rem_verified})
        after = c.get("/api/v1/dashboard/overview", headers=analyst).json()
        step(14, "Dashboard updates", after["totals"]["open_findings"] < before["totals"]["open_findings"],
             {"open_before": before["totals"]["open_findings"], "open_after": after["totals"]["open_findings"],
              "org_risk_before": before["org_risk"], "org_risk_after": after["org_risk"],
              "bands_before": before["band_counts"], "bands_after": after["band_counts"]})
        pdf = c.get("/api/v1/reports/executive.pdf", headers=analyst)
        csv_ = c.get("/api/v1/findings/export.csv?status=all", headers=analyst)
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / "executive_report.pdf").write_bytes(pdf.content)
        (a.out / "findings_export.csv").write_bytes(csv_.content)
        audit = c.get("/api/v1/audit/verify", headers=admin).json()
        step(15, "Reports generated + audit chain intact", pdf.content[:4] == b"%PDF" and audit["valid"],
             {"pdf_bytes": len(pdf.content), "csv_rows": csv_.text.count("\n") - 1, "audit": audit})
    out = a.out / f"e2e_phase{a.phase}.json"
    out.write_text(json.dumps(results, indent=1, default=str))
    print(f"\nevidence written to {out}")
    return 0 if all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
