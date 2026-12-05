"""End-to-end ingestion on REAL Trivy reports of the lab app (see tests/fixtures/real/README.md).

Offline: NVD on-demand and OSV are disabled, so CVE records are scanner-metadata stubs and fixes are
'scanner_only'. KEV comes from the real downloaded catalogue when present.
"""
from __future__ import annotations

import pytest
from sqlalchemy import func, select

from tests.conftest import REAL, latest_raw


def vuln_keys(name):
    """(vulnerability id, package) pairs actually present in a fixture – expectations come from the data."""
    import json
    doc = json.loads((REAL / name).read_text())
    return {(v["VulnerabilityID"], v["PkgName"]) for r in doc["Results"] for v in r.get("Vulnerabilities") or []}


def ingest(db, tenant, name):
    from app.ingestion.service import process_scan, store_upload
    raw = (REAL / name).read_bytes()
    scan = store_upload(db, tenant.id, name, raw)
    db.commit()
    stats = process_scan(db, scan.id, use_osv=False, allow_network=False)
    return scan, stats


@pytest.fixture()
def kev_loaded(db):
    from app.threat_intel.service import sync_kev
    path = latest_raw("kev")
    if path is None:
        pytest.skip("KEV raw file not downloaded (python -m ivmp_ml.collect kev)")
    res = sync_kev(db, path.read_bytes())
    assert res["ok"], res
    return res


def test_v1_import_creates_asset_findings_scores_and_remediations(db, tenant, kev_loaded):
    from app.models import Asset, Cve, Finding, Remediation, RiskScore, ScanImport
    scan, stats = ingest(db, tenant, "trivy_fs_lab-app_v1.json")
    assert stats["format"] == "trivy" and stats["findings_in_report"] == 36
    assert db.get(ScanImport, scan.id).status == "completed"
    assets = list(db.execute(select(Asset)).scalars())
    assert [a.identifier for a in assets] == ["repo:lab-app"] and assets[0].status == "unclassified"
    n = db.execute(select(func.count()).select_from(Finding)).scalar()
    assert n == 36 - stats["duplicates_merged"]
    # every finding has a current, fully decomposed risk score
    rs = list(db.execute(select(RiskScore).where(RiskScore.is_current.is_(True))).scalars())
    assert len(rs) == n
    for r in rs:
        assert 0 <= r.final_score <= 100 and r.band in ("Critical", "High", "Medium", "Low")
        assert set(r.explanation["contributions"]) >= {"P", "S", "A", "E", "T", "C"}
    # CVEs unknown locally became stubs from scanner metadata (offline)
    assert db.execute(select(func.count()).select_from(Cve).where(Cve.source == "stub")).scalar() == stats["cves"]["stub"]
    # remediation: grouped upgrade actions, never executed, all start as proposed
    rems = list(db.execute(select(Remediation)).scalars())
    assert rems and all(r.status == "proposed" for r in rems)
    upgrades = {r.package_name.lower(): r for r in rems if r.action_type == "upgrade"}
    assert {"urllib3", "jinja2", "requests"} <= set(upgrades)
    linked = {f.id for r in rems for f in r.findings}
    assert len(linked) == n  # every open finding is covered by exactly one recommendation group
    assert db.get(Asset, assets[0].id).risk_score > 0


def test_reimport_is_idempotent(db, tenant, kev_loaded):
    from app.models import Finding, FindingObservation, Remediation
    ingest(db, tenant, "trivy_fs_lab-app_v1.json")
    n1 = db.execute(select(func.count()).select_from(Finding)).scalar()
    r1 = db.execute(select(func.count()).select_from(Remediation)).scalar()
    _, stats = ingest(db, tenant, "trivy_fs_lab-app_v1.json")
    assert stats["new"] == 0 and stats["updated"] == n1
    assert db.execute(select(func.count()).select_from(Finding)).scalar() == n1
    assert db.execute(select(func.count()).select_from(Remediation)).scalar() == r1
    assert db.execute(select(func.count()).select_from(FindingObservation)).scalar() == 2 * n1


def test_log4shell_observed_in_kev_gets_p_1(db, tenant, kev_loaded):
    from app.models import Finding, RiskScore
    ingest(db, tenant, "trivy_rootfs_lab-app_v1.json")
    f = db.execute(select(Finding).where(Finding.cve_id == "CVE-2021-44228")).scalar_one()
    rs = db.execute(select(RiskScore).where(RiskScore.finding_id == f.id, RiskScore.is_current.is_(True))).scalar_one()
    assert rs.p == 1.0 and rs.p_source == "observed_kev" and rs.t == 1.0
    assert f.package_name == "org.apache.logging.log4j:log4j-core" and f.ecosystem == "jar"


def test_rescan_verification_loop_is_scoped_to_scanned_ecosystems(db, tenant, kev_loaded):
    from app.models import Finding, FindingEvent
    ingest(db, tenant, "trivy_fs_lab-app_v1.json")
    ingest(db, tenant, "trivy_rootfs_lab-app_v1.json")
    jar_open = db.execute(select(func.count()).select_from(Finding).where(Finding.ecosystem == "jar",
                                                                         Finding.status == "new")).scalar()
    assert jar_open == 8
    # fs rescan of the partially remediated app: pip findings that disappeared are verified fixed,
    # JAR findings are NOT touched because an fs scan does not inspect JARs
    v1, v2 = vuln_keys("trivy_fs_lab-app_v1.json"), vuln_keys("trivy_fs_lab-app_v2partial.json")
    _, stats = ingest(db, tenant, "trivy_fs_lab-app_v2partial.json")
    assert stats["verified_fixed"] == len(v1 - v2) and stats["new"] == len(v2 - v1)
    assert db.execute(select(func.count()).select_from(Finding).where(Finding.ecosystem == "jar",
                                                                     Finding.status == "fixed")).scalar() == 0
    fixed_pip = db.execute(select(Finding).where(Finding.ecosystem == "pip", Finding.status == "fixed")).scalars().all()
    assert {(f.cve_id, f.package_name) for f in fixed_pip} == v1 - v2
    assert all(f.fixed_at is not None for f in fixed_pip)
    ev = db.execute(select(FindingEvent).where(FindingEvent.finding_id == fixed_pip[0].id,
                                               FindingEvent.to_status == "fixed")).scalar_one()
    assert "rescan" in ev.reason
    # CVEs that still affect the upgraded version stay open (same fingerprint: asset + CVE + package)
    still = db.execute(select(Finding).where(Finding.ecosystem == "pip", Finding.status == "open")).scalars().all()
    assert {(f.cve_id, f.package_name) for f in still} == v1 & v2
    # rootfs rescan: Log4j findings that disappeared are verified fixed; Log4Shell among them
    j1, j2 = vuln_keys("trivy_rootfs_lab-app_v1.json"), vuln_keys("trivy_rootfs_lab-app_v2partial.json")
    _, stats2 = ingest(db, tenant, "trivy_rootfs_lab-app_v2partial.json")
    assert stats2["verified_fixed"] == len(j1 - j2) and stats2["new"] == len(j2 - j1)
    log4shell = db.execute(select(Finding).where(Finding.cve_id == "CVE-2021-44228")).scalar_one()
    assert log4shell.status == "fixed"
    remaining = db.execute(select(Finding).where(Finding.ecosystem == "jar", Finding.status.in_(("new", "open")))).scalars().all()
    assert {f.installed_version for f in remaining} == {"2.25.1"}


def test_regression_reopens_fixed_finding(db, tenant, kev_loaded):
    from app.models import Finding
    ingest(db, tenant, "trivy_rootfs_lab-app_v1.json")
    ingest(db, tenant, "trivy_rootfs_lab-app_v2partial.json")
    _, stats = ingest(db, tenant, "trivy_rootfs_lab-app_v1.json")
    j1, j2 = vuln_keys("trivy_rootfs_lab-app_v1.json"), vuln_keys("trivy_rootfs_lab-app_v2partial.json")
    assert stats["reopened"] == len(j1 - j2)
    f = db.execute(select(Finding).where(Finding.cve_id == "CVE-2021-44228")).scalar_one()
    assert f.status == "reopened" and f.reopen_count == 1


def test_remediation_verified_when_all_linked_findings_fixed(db, tenant, kev_loaded):
    from app.models import Finding, Remediation
    ingest(db, tenant, "trivy_rootfs_lab-app_v1.json")
    rem = db.execute(select(Remediation).where(Remediation.action_type == "upgrade")).scalars().first()
    assert rem is not None and "2.14.1" in rem.title and rem.status == "proposed"
    # simulate an analyst-approved fix that removed every Log4j finding: rescan with an empty JAR result
    import json
    doc = json.loads((REAL / "trivy_rootfs_lab-app_v2partial.json").read_text())
    for r in doc["Results"]:
        r["Vulnerabilities"] = None
    from app.ingestion.service import process_scan, store_upload
    scan = store_upload(db, tenant.id, "clean.json", json.dumps(doc).encode())
    db.commit()
    stats = process_scan(db, scan.id, use_osv=False, allow_network=False)
    assert stats["verified_fixed"] == len(vuln_keys("trivy_rootfs_lab-app_v1.json"))
    db.refresh(rem)
    assert rem.status == "verified"
    assert db.execute(select(func.count()).select_from(Finding).where(Finding.status != "fixed")).scalar() == 0


def test_sbom_import_stores_components(db, tenant):
    from app.models import SbomComponent, SbomDocument
    _, stats = ingest(db, tenant, "cyclonedx_lab-app_v1.json")
    assert stats["format"] == "cyclonedx" and stats["components"] > 0
    doc = db.execute(select(SbomDocument)).scalar_one()
    assert doc.component_count == stats["components"]
    names = set(db.execute(select(SbomComponent.name)).scalars())
    assert {"flask", "urllib3"} <= {n.lower() for n in names}


def test_sbom_attaches_to_same_asset_as_trivy_fs_scan(db, tenant):
    from app.models import Asset, SbomDocument
    ingest(db, tenant, "trivy_fs_lab-app_v1.json")
    ingest(db, tenant, "cyclonedx_lab-app_v1.json")
    assets = db.execute(select(Asset)).scalars().all()
    assert [a.identifier for a in assets] == ["repo:lab-app"]
    assert db.execute(select(SbomDocument)).scalar_one().asset_id == assets[0].id


def test_bad_upload_rejected(db, tenant):
    from app.ingestion.service import IngestionError, store_upload
    with pytest.raises(IngestionError):
        store_upload(db, tenant.id, "x.json", b'{"hello": 1}')
    with pytest.raises(IngestionError):
        store_upload(db, tenant.id, "x.txt", b"   ")
