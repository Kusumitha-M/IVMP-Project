"""API integration tests (FastAPI TestClient) on real Trivy fixtures; offline (no NVD/OSV/Jira/SMTP calls)."""
from __future__ import annotations

import pyotp
import pytest
from fastapi.testclient import TestClient

from tests.conftest import REAL, latest_raw

PW = "Str0ng!Passw0rd"


@pytest.fixture()
def client(db):
    from app.main import app
    with TestClient(app) as c:
        yield c


def login(client, email, password=PW, **extra):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password, **extra})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def upload(client, headers, name, **form):
    with open(REAL / name, "rb") as fh:
        r = client.post("/api/v1/scans", headers=headers, files={"file": (name, fh, "application/json")},
                        data={"wait": "true", **form})
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "completed", r.json()
    return r.json()


@pytest.fixture()
def kev(db):
    from app.threat_intel.service import sync_kev
    path = latest_raw("kev")
    if path is None:
        pytest.skip("KEV raw file missing")
    assert sync_kev(db, path.read_bytes())["ok"]


@pytest.fixture()
def users(make_user):
    return {r: make_user(r) for r in ("admin", "analyst", "developer", "auditor", "executive")}


# ----------------------------------------------------------------------------- auth
def test_login_me_and_bad_password(client, users):
    h = login(client, "analyst@test.local")
    me = client.get("/api/v1/auth/me", headers=h).json()
    assert me["role"] == "analyst" and "findings:read" in me["permissions"]
    r = client.post("/api/v1/auth/login", json={"email": "analyst@test.local", "password": "wrong"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid email or password"
    r = client.post("/api/v1/auth/login", json={"email": "nobody@test.local", "password": "wrong"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid email or password"  # no user enumeration
    assert client.get("/api/v1/findings").status_code == 401
    assert client.get("/api/v1/findings", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_account_lockout(client, users):
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"email": "auditor@test.local", "password": "bad"})
    r = client.post("/api/v1/auth/login", json={"email": "auditor@test.local", "password": PW})
    assert r.status_code == 423


def test_refresh_token(client, users):
    r = client.post("/api/v1/auth/login", json={"email": "admin@test.local", "password": PW}).json()
    r2 = client.post("/api/v1/auth/refresh", json={"refresh_token": r["refresh_token"]})
    assert r2.status_code == 200 and r2.json()["access_token"]
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": r["access_token"]}).status_code == 401


def test_mfa_flow(client, users):
    h = login(client, "analyst@test.local")
    secret = client.post("/api/v1/auth/mfa/setup", headers=h).json()["secret"]
    assert client.post("/api/v1/auth/mfa/enable", headers=h, json={"code": "000000"}).status_code == 400
    assert client.post("/api/v1/auth/mfa/enable", headers=h, json={"code": pyotp.TOTP(secret).now()}).status_code == 200
    r = client.post("/api/v1/auth/login", json={"email": "analyst@test.local", "password": PW})
    assert r.status_code == 401 and r.headers.get("X-MFA-Required") == "true"
    login(client, "analyst@test.local", totp=pyotp.TOTP(secret).now())


# ----------------------------------------------------------------------------- RBAC
def test_rbac_matrix(client, users):
    h = {r: login(client, f"{r}@test.local") for r in users}
    assert client.get("/api/v1/users", headers=h["admin"]).status_code == 200
    assert client.get("/api/v1/users", headers=h["analyst"]).status_code == 403
    assert client.get("/api/v1/findings", headers=h["executive"]).status_code == 403
    assert client.get("/api/v1/dashboard/overview", headers=h["executive"]).status_code == 200
    assert client.get("/api/v1/audit", headers=h["auditor"]).status_code == 200
    assert client.get("/api/v1/audit", headers=h["developer"]).status_code == 403
    with open(REAL / "trivy_fs_lab-app_v1.json", "rb") as fh:
        r = client.post("/api/v1/scans", headers=h["auditor"], files={"file": ("a.json", fh)})
    assert r.status_code == 403
    assert client.put("/api/v1/risk/config", headers=h["analyst"],
                      json={"weights": {}, "sla_days": {}}).status_code == 403


def test_developer_sees_only_owned_assets(client, users, kev, db):
    admin = login(client, "admin@test.local")
    upload(client, admin, "trivy_fs_lab-app_v1.json")
    dev = login(client, "developer@test.local")
    assert client.get("/api/v1/findings", headers=dev).json()["total"] == 0
    asset_id = client.get("/api/v1/assets", headers=admin).json()["items"][0]["id"]
    assert client.get(f"/api/v1/assets/{asset_id}", headers=dev).status_code == 404
    client.patch(f"/api/v1/assets/{asset_id}", headers=admin, json={"owner_id": users["developer"].id})
    assert client.get("/api/v1/findings", headers=dev).json()["total"] > 0


# ----------------------------------------------------------------------------- main workflow
def test_full_workflow_upload_score_remediate_verify(client, users, kev):
    analyst = login(client, "analyst@test.local")
    scan = upload(client, analyst, "trivy_rootfs_lab-app_v1.json")
    assert scan["stats"]["findings_in_report"] == 8
    # asset classification -> rescoring (internet-facing + criticality 5 + KEV => override rule to >= 85)
    asset = client.get("/api/v1/assets", headers=analyst).json()["items"][0]
    r = client.patch(f"/api/v1/assets/{asset['id']}", headers=analyst, json={"criticality": 5, "exposure": "internet"})
    assert r.status_code == 200 and r.json()["rescored_findings"] == 8 and r.json()["status"] == "active"
    ff = client.get("/api/v1/findings/fix-first", headers=analyst).json()
    top = ff[0]
    assert top["cve_id"] == "CVE-2021-44228" and top["risk_band"] == "Critical" and top["risk_score"] >= 85
    assert any("KEV" in reason for reason in top["reasons"])
    # explainable detail
    d = client.get(f"/api/v1/findings/{top['id']}", headers=analyst).json()
    assert d["risk"]["p"] == 1.0 and d["risk"]["p_source"] == "observed_kev"
    assert d["risk"]["override_rule"] and d["threat_intel"]["kev"]["date_added"] == "2021-12-10"
    assert d["prediction"]["source"] == "observed_kev" and d["remediations"]
    # manual 'fixed' is refused – only a rescan verifies a fix
    r = client.post(f"/api/v1/findings/{top['id']}/status", headers=analyst, json={"status": "fixed", "reason": "patched"})
    assert r.status_code == 409
    # remediation: script refused before approval, approve, script text, in progress
    rem_id = d["remediations"][0]["id"]
    assert client.get(f"/api/v1/remediations/{rem_id}/script", headers=analyst).status_code == 403
    r = client.post(f"/api/v1/remediations/{rem_id}/approve", headers=analyst, json={"note": "approved in CAB"})
    assert r.status_code == 200 and r.json()["status"] == "approved"
    script = client.get(f"/api/v1/remediations/{rem_id}/script", headers=analyst)
    assert script.status_code == 200 and "never executes" in script.text.lower()
    assert client.post(f"/api/v1/remediations/{rem_id}/status", headers=analyst,
                       json={"status": "verified"}).status_code == 409
    assert client.post(f"/api/v1/remediations/{rem_id}/status", headers=analyst,
                       json={"status": "in_progress"}).json()["status"] == "in_progress"
    assert client.post(f"/api/v1/remediations/{rem_id}/ticket", headers=analyst).status_code == 503  # Jira not configured
    detail = client.get(f"/api/v1/remediations/{rem_id}", headers=analyst).json()
    assert detail["impact"]["total_risk_after"] < detail["impact"]["total_risk_before"]
    # rescan after the (manual, lab-only) fix: Log4Shell verified fixed, dashboard updates
    before = client.get("/api/v1/dashboard/overview", headers=analyst).json()
    upload(client, analyst, "trivy_rootfs_lab-app_v2partial.json")
    d2 = client.get(f"/api/v1/findings/{top['id']}", headers=analyst).json()
    assert d2["status"] == "fixed" and any(e["to"] == "fixed" for e in d2["events"])
    after = client.get("/api/v1/dashboard/overview", headers=analyst).json()
    assert after["band_counts"]["Critical"] < before["band_counts"]["Critical"]
    assert after["trend"][-1]["fixed"] >= 1
    # reconstructed series used by the dashboard KPI sparklines agree with the live totals
    last = after["trend"][-1]
    assert last["open"] == after["totals"]["open_findings"] and last["org_risk"] == after["org_risk"]
    assert last["fixed_total"] == after["status_counts"]["fixed"] >= 1
    assert last["total"] == sum(n for s, n in after["status_counts"].items() if s != "false_positive")
    assert sum(t["new"] for t in after["trend"]) == last["total"]


def test_override_and_acceptance_four_eyes(client, users, kev, make_user):
    analyst = login(client, "analyst@test.local")
    upload(client, analyst, "trivy_fs_lab-app_v1.json")
    f = client.get("/api/v1/findings?size=1", headers=analyst).json()["items"][0]
    r = client.post(f"/api/v1/findings/{f['id']}/override", headers=analyst, json={"score": 12, "justification": "short"})
    assert r.status_code == 422
    r = client.post(f"/api/v1/findings/{f['id']}/override", headers=analyst,
                    json={"score": 12.0, "justification": "Package is not loaded at runtime in this build.", "feedback": "too_high"})
    assert r.status_code == 200 and r.json()["risk_score"] == 12.0 and r.json()["risk_band"] == "Low"
    r = client.post(f"/api/v1/findings/{f['id']}/accept-risk", headers=analyst,
                    json={"justification": "Compensated by network isolation until Q2 rebuild.", "days": 30})
    assert r.status_code == 201
    acc_id = r.json()["id"]
    r = client.post(f"/api/v1/risk-acceptances/{acc_id}/decision", headers=analyst, json={"approve": True})
    assert r.status_code == 409 and "four-eyes" in r.json()["detail"]
    make_user("analyst", email="second@test.local")
    second = login(client, "second@test.local")
    r = client.post(f"/api/v1/risk-acceptances/{acc_id}/decision", headers=second, json={"approve": True, "note": "ok"})
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert client.get(f"/api/v1/findings/{f['id']}", headers=analyst).json()["status"] == "accepted_risk"


def test_risk_config_versioning_and_validation(client, users, kev):
    admin = login(client, "admin@test.local")
    upload(client, admin, "trivy_rootfs_lab-app_v1.json")
    cfg = client.get("/api/v1/risk/config", headers=admin).json()
    assert cfg["active"]["version"] == 1 and cfg["active"]["weights"]["w1"] == 0.30
    bad = {"weights": {**cfg["active"]["weights"], "w1": -1}, "sla_days": cfg["active"]["sla_days"]}
    unbalanced = {"weights": {**cfg["active"]["weights"], "w1": 0.35}, "sla_days": cfg["active"]["sla_days"]}
    r = client.put("/api/v1/risk/config", headers=admin, json=unbalanced)
    assert r.status_code == 422 and "sum to 1.0" in r.json()["detail"]
    assert client.put("/api/v1/risk/config", headers=admin, json=bad).status_code == 422
    good = {"weights": {**cfg["active"]["weights"], "w1": 0.35, "w2": 0.10}, "sla_days": cfg["active"]["sla_days"]}
    r = client.put("/api/v1/risk/config", headers=admin, json=good)
    assert r.status_code == 200 and r.json()["version"] == 2 and r.json()["rescored_findings"] == 8


def test_dashboard_sla_reports_audit(client, users, kev):
    admin = login(client, "admin@test.local")
    upload(client, admin, "trivy_fs_lab-app_v1.json")
    ov = client.get("/api/v1/dashboard/overview", headers=admin).json()
    assert ov["totals"]["open_findings"] == sum(ov["band_counts"].values()) > 0
    assert len(ov["trend"]) == 30 and ov["model"]["available"] is True
    # CVSS histogram covers every open finding exactly once (scored or unscored)
    cv = ov["cvss"]
    assert len(cv["bins"]) == 10 and sum(b["count"] for b in cv["bins"]) == cv["scored"] == sum(cv["by_range"].values())
    assert cv["scored"] + cv["unscored"] == ov["totals"]["open_findings"]
    assert [b["range"] for b in cv["bins"]][3:10:2] == ["Low", "Medium", "High", "Critical"]
    top = ov["top_assets_by_findings"]
    assert top and sum(top[0][b] for b in ("Critical", "High", "Medium", "Low")) == top[0]["open_findings"]
    # findings list: CVSS value per row and CVSS range filter
    page = client.get("/api/v1/findings?size=500", headers=admin).json()
    crit = client.get("/api/v1/findings?size=500&cvss_min=9", headers=admin).json()
    assert crit["total"] == cv["by_range"]["Critical"] and all(x["cvss"] >= 9 for x in crit["items"])
    assert {x["id"] for x in crit["items"]} <= {x["id"] for x in page["items"]}
    assert client.get("/api/v1/findings?cvss_min=11", headers=admin).status_code == 422
    sla = client.get("/api/v1/sla", headers=admin).json()
    assert set(sla["per_band"]) == {"Critical", "High", "Medium", "Low"}
    pdf = client.get("/api/v1/reports/executive.pdf", headers=admin)
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    csv_ = client.get("/api/v1/findings/export.csv", headers=admin)
    assert csv_.status_code == 200 and csv_.text.splitlines()[0].startswith("id,risk_score")
    assert client.get("/api/v1/reports/summary", headers=admin).json()["compliance"]
    ml = client.get("/api/v1/ml/model", headers=admin).json()
    assert ml["available"] and ml["epss_in_features"] is False and "xgboost" in ml["models"]
    # global SHAP importances come labelled, largest first, straight from the model metadata
    sg = ml["shap_global"]
    assert sg and sg[0]["label"] != sg[0]["feature"] and sg == sorted(sg, key=lambda x: -x["mean_abs_shap"])
    assert client.get("/api/v1/ml/plots/shap_global.png", headers=admin).status_code == 200
    preds = client.get("/api/v1/ml/predictions", headers=admin).json()
    assert preds and all(0 <= p["p_final"] <= 1 for p in preds)
    assert any(p["top_factors"] for p in preds if p["source"] != "observed_kev")
    v = client.get("/api/v1/audit/verify", headers=admin).json()
    assert v["valid"] is True and v["checked"] >= 2
    actions = {a["action"] for a in client.get("/api/v1/audit?size=200", headers=admin).json()["items"]}
    assert {"auth.login", "scan.uploaded", "scan.processed"} <= actions
    m = client.get("/metrics")
    assert m.status_code == 200 and "ivmp_open_findings" in m.text
    assert client.get("/api/health").json()["database"] is True


def test_api_key_upload_and_ci_gate(client, users, kev):
    admin = login(client, "admin@test.local")
    r = client.post("/api/v1/api-keys", headers=admin, json={"name": "ci", "scopes": ["scans:upload", "gate:check"]})
    assert r.status_code == 201
    key = {"X-API-Key": r.json()["key"]}
    assert client.get("/api/v1/findings", headers=key).status_code == 403  # scope not granted
    scan = upload(client, key, "trivy_rootfs_lab-app_v1.json")
    assert scan["source"] == "ci"
    g = client.post("/api/v1/gate/check", headers=key, json={"scan_id": scan["id"]}).json()
    assert g["passed"] is False and any(b["cve_id"] == "CVE-2021-44228" and b["kev"] for b in g["blocking"])
    client.delete(f"/api/v1/api-keys/{r.json()['id']}", headers=admin)
    assert client.post("/api/v1/gate/check", headers=key, json={"scan_id": scan["id"]}).status_code == 401


def test_admin_user_management(client, users):
    admin = login(client, "admin@test.local")
    r = client.post("/api/v1/users", headers=admin, json={"email": "new@test.local", "role": "auditor", "password": "weak"})
    assert r.status_code == 422
    r = client.post("/api/v1/users", headers=admin, json={"email": "new@test.local", "role": "auditor", "password": PW})
    assert r.status_code == 201
    uid = r.json()["id"]
    assert client.patch(f"/api/v1/users/{uid}", headers=admin, json={"is_active": False}).json()["is_active"] is False
    assert client.post("/api/v1/auth/login", json={"email": "new@test.local", "password": PW}).status_code == 401
    me = client.get("/api/v1/auth/me", headers=admin).json()
    assert client.patch(f"/api/v1/users/{me['id']}", headers=admin, json={"role": "analyst"}).status_code == 400


def test_escalation_to_critical_notifies_and_records_skipped_channels(client, users, kev):
    """A finding that becomes Critical through re-classification (no new scan) triggers an alert."""
    analyst, admin = login(client, "analyst@test.local"), login(client, "admin@test.local")
    upload(client, analyst, "trivy_rootfs_lab-app_v1.json")
    before = client.get("/api/v1/notifications", headers=analyst).json()["total"]
    bands = {f["cve_id"]: f["risk_band"] for f in client.get("/api/v1/findings?size=50", headers=analyst).json()["items"]}
    assert bands["CVE-2021-44228"] != "Critical"          # unclassified asset: internal, criticality 3
    asset = client.get("/api/v1/assets", headers=analyst).json()["items"][0]
    client.patch(f"/api/v1/assets/{asset['id']}", headers=analyst, json={"criticality": 5, "exposure": "internet"})
    items = client.get("/api/v1/notifications", headers=analyst).json()["items"]
    assert len(items) == before + 1 and "became Critical" in items[0]["subject"] and "CVE-2021-44228" in items[0]["body"]
    # e-mail / Slack are not configured in tests -> recorded as skipped, never silently dropped
    deliveries = client.get("/api/v1/notifications/deliveries", headers=admin).json()["items"]
    assert {d["channel"] for d in deliveries} >= {"email", "slack"} and {d["status"] for d in deliveries} == {"skipped"}
    # the same escalation is not re-announced by a later rescore
    assert client.post("/api/v1/risk/rescore", headers=analyst).status_code == 200
    assert client.get("/api/v1/notifications", headers=analyst).json()["total"] == before + 1
