"""Automated remediation recommendation engine (synopsis 6.6 / Module 7).

For each open finding the engine:
  1. identifies product + installed version (scanner package data / CPE),
  2. queries OSV for affected ranges and fixed versions, cross-checked with the scanner's fixed version,
  3. chooses the lowest version that fixes *all* CVEs of that package on that asset and VERIFIES it against
     every known affected range (ecosystem-aware comparison),
  4. falls back to configuration changes / compensating controls when no fix exists,
  5. groups findings sharing one fix across assets, ranks actions by risk reduction per unit effort,
  6. attaches command template, rollback note and verification step.
Nothing is ever executed: every remediation starts as 'proposed' and needs human approval.
"""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import Finding, Remediation
from app.models.findings import OPEN_STATUSES
from app.remediation import nlp
from app.remediation.osv import OsvClient, affected_ranges, osv_ecosystem, vuln_matches
from app.remediation.versions import compare_versions, in_range, normalise_ecosystem, parse_fixed_list, sort_versions

log = logging.getLogger(__name__)
CLOSED = ("verified", "rejected")


@dataclass
class FixDecision:
    target: str | None
    confidence: str            # verified | scanner_only | partial | none
    sources: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    note: str | None = None


# ----------------------------------------------------------------------------- command templates
def command_template(ecosystem: str | None, package: str, version: str, asset_type: str | None) -> tuple[str, str]:
    eco = normalise_ecosystem(ecosystem)
    raw = (ecosystem or "").lower()
    if eco == "pypi":
        cmd = f'pip install "{package}=={version}"   # then pin {package}=={version} in requirements.txt'
    elif eco == "npm":
        cmd = f"npm install {package}@{version} --save-exact"
    elif eco == "maven":
        g, _, a = package.partition(":")
        cmd = f"Update pom.xml: <groupId>{g}</groupId><artifactId>{a}</artifactId><version>{version}</version>; mvn -U package"
    elif eco == "go":
        cmd = f"go get {package}@v{version.lstrip('v')} && go mod tidy"
    elif eco == "cargo":
        cmd = f"cargo update -p {package} --precise {version}"
    elif eco == "rubygems":
        cmd = f"bundle update {package} --conservative   # Gemfile: gem '{package}', '{version}'"
    elif eco == "nuget":
        cmd = f"dotnet add package {package} --version {version}"
    elif eco == "packagist":
        cmd = f"composer require {package}:{version}"
    elif eco == "debian":
        cmd = f"sudo apt-get update && sudo apt-get install --only-upgrade {package}={version}"
    elif eco == "alpine":
        cmd = f"apk update && apk add --upgrade {package}={version}"
    elif eco == "rpm":
        cmd = f"sudo dnf upgrade {package}-{version}" if "amazon" not in raw else f"sudo yum update {package}-{version}"
    else:
        cmd = f"Upgrade {package} to {version} using the vendor-supported update mechanism"
    rollback = {"pypi": f"pip install \"{package}==<previous version>\"", "npm": f"npm install {package}@<previous version>",
                "debian": f"sudo apt-get install {package}=<previous version>",
                "alpine": f"apk add {package}=<previous version>", "rpm": f"sudo dnf downgrade {package}"}.get(
        eco, f"Reinstall the previously deployed version of {package}")
    if asset_type == "container_image":
        cmd = f"Rebuild the image with: {cmd}"
        rollback = "Redeploy the previous image tag (keep it available until verification passes)"
    return cmd, rollback


def _effort(eco: str | None, installed: str | None, target: str | None) -> float:
    if not installed or not target:
        return 2.0
    major = lambda v: re.findall(r"\d+", v)[:1]  # noqa: E731
    if normalise_ecosystem(eco) in ("debian", "alpine", "rpm"):
        return 1.0
    return 1.0 if major(installed) == major(target) else 2.5


# ----------------------------------------------------------------------------- fix selection
def choose_fix(findings: list[Finding], osv: OsvClient | None) -> FixDecision:
    """Pick the lowest version that fixes every CVE of one package on one asset, verified against OSV ranges."""
    f0 = findings[0]
    eco, pkg, installed = f0.ecosystem, f0.package_name, f0.installed_version
    eco_osv = osv_ecosystem(eco)
    per_finding_fix: list[str] = []
    all_ranges: list[dict] = []
    sources: set[str] = set()
    unresolved: list[str] = []
    osv_vulns = osv.query(eco_osv, pkg, installed) if (osv and eco_osv and pkg and installed) else []
    for f in findings:
        fix = None
        matched = [v for v in osv_vulns if vuln_matches(v, f.cve_id, None) or
                   any(vuln_matches(v, a, None) for a in (f.evidence or {}).get("aliases", []))]
        for v in matched:
            rngs = affected_ranges(v, pkg, eco_osv)
            all_ranges.extend(rngs)
            for r in rngs:
                if in_range(installed, eco, introduced=r["introduced"], fixed=r["fixed"], last_affected=r["last_affected"]) and r["fixed"]:
                    fix = r["fixed"] if fix is None or compare_versions(r["fixed"], fix, eco) < 0 else fix
                    sources.add(f"OSV:{v['id']}")
        if fix is None:
            cands = [c for c in parse_fixed_list(f.fixed_version_scanner)
                     if not installed or compare_versions(c, installed, eco) > 0]
            if cands:
                fix = sort_versions(cands, eco)[0]
                sources.add(f"scanner:{f.scanner}")
        if fix is None:
            unresolved.append(f.cve_id or f.title)
        else:
            per_finding_fix.append(fix)
    if not per_finding_fix:
        return FixDecision(None, "none", sorted(sources), unresolved)
    target = sort_versions(per_finding_fix, eco)[-1]
    if not all_ranges:
        return FixDecision(target, "scanner_only", sorted(sources), unresolved,
                           "Fixed version taken from scanner data; not independently confirmed by OSV.")
    # verification: target must be outside every known affected range; otherwise bump to the next fixed version
    candidates = sort_versions([target] + [r["fixed"] for r in all_ranges if r["fixed"]], eco)
    candidates = [c for c in candidates if compare_versions(c, target, eco) >= 0]
    for cand in candidates:
        if not any(in_range(cand, eco, introduced=r["introduced"], fixed=r["fixed"], last_affected=r["last_affected"])
                   for r in all_ranges):
            return FixDecision(cand, "verified" if not unresolved else "partial", sorted(sources), unresolved,
                               None if cand == target else f"Raised from {target} to {cand} to clear all affected ranges.")
    return FixDecision(target, "partial", sorted(sources), unresolved,
                       "No single version clears every affected range; some CVEs have no released fix.")


# ----------------------------------------------------------------------------- compensating controls
def compensating_control(f: Finding) -> tuple[str, str, str]:
    """(title, action text, verification) when no patch exists or for configuration findings."""
    cwe = f.cwe_id or ""
    exposure = f.asset.exposure if f.asset else "internal"
    if f.solution:
        return (f"Apply configuration fix: {f.title}", f.solution.strip()[:2000],
                f"Re-run {f.scanner} against {f.asset.name if f.asset else 'the asset'} and confirm the finding is gone.")
    if cwe in ("CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-22", "CWE-918", "CWE-502") or (f.asset and f.asset.asset_type == "web_app"):
        action = ("No vendor fix available. Deploy a WAF rule (virtual patch) blocking the vulnerable request pattern, "
                  "validate and encode inputs, and monitor the vendor advisory for a release.")
    elif f.port:
        action = (f"No vendor fix available. Restrict {f.port}/{f.protocol or 'tcp'} to trusted networks only "
                  f"(firewall / security group) and enable EDR monitoring on the host.")
    elif exposure == "internet":
        action = ("No vendor fix available. Reduce exposure (place behind VPN/reverse proxy), enable a WAF/virtual patch "
                  "and increase monitoring until a fix is released.")
    else:
        action = ("No vendor fix available. Apply network segmentation, enable EDR monitoring, disable the affected feature "
                  "if not required, and track the vendor advisory.")
    return (f"Mitigate {f.cve_id or f.title} on {f.asset.name if f.asset else 'asset'} (no fix released)", action,
            "Confirm the control is active (rule hit logs / firewall policy) and record it under asset controls.")


# ----------------------------------------------------------------------------- generation
def generate_for_tenant(db: Session, tenant_id: int, use_osv: bool = True, asset_ids: set[int] | None = None) -> dict:
    """(Re)generate grouped remediation recommendations for all open findings of a tenant."""
    q = select(Finding).where(Finding.tenant_id == tenant_id, Finding.status.in_(OPEN_STATUSES))
    findings = list(db.execute(q).scalars())
    osv = OsvClient(db) if use_osv else None
    groups: dict[str, dict] = {}

    # 1) package findings -> per (asset, ecosystem, package) fix decision, then group by (ecosystem, package, target)
    by_pkg: dict[tuple, list[Finding]] = defaultdict(list)
    other: list[Finding] = []
    for f in findings:
        if f.package_name and f.installed_version:
            by_pkg[(f.asset_id, f.ecosystem or "", f.package_name, f.installed_version)].append(f)
        else:
            other.append(f)
    for (asset_id, eco, pkg, installed), fs in by_pkg.items():
        decision = choose_fix(fs, osv)
        if decision.target:
            key = f"upgrade|{normalise_ecosystem(eco)}|{eco.split(':')[0].lower()}|{pkg.lower()}|{decision.target}"
            g = groups.setdefault(key, {"kind": "upgrade", "eco": eco, "pkg": pkg, "target": decision.target,
                                        "findings": [], "installed": set(), "sources": set(), "confidence": [],
                                        "notes": set(), "asset_types": set(), "unresolved": []})
            g["findings"] += [f for f in fs if (f.cve_id or f.title) not in decision.unresolved]
            g["installed"].add(installed)
            g["sources"].update(decision.sources)
            g["confidence"].append(decision.confidence)
            g["asset_types"].add(fs[0].asset.asset_type)
            if decision.note:
                g["notes"].add(decision.note)
        for f in fs:
            if (f.cve_id or f.title) in decision.unresolved:
                other.append(f)

    # 2) non-package findings / no fix -> NLP extraction from advisory text, else configuration / compensating control
    for f in other:
        extracted = nlp.extract_fixed_version(f.solution or f.description or "")
        if extracted and f.package_name is None and f.scanner in ("openvas", "nessus"):
            key = f"vendor_patch|{f.title.lower()[:120]}|{extracted}"
            g = groups.setdefault(key, {"kind": "vendor_patch", "title": f"Update {f.title[:150]} to {extracted} or later",
                                        "findings": [], "action": f.solution or "", "target": extracted,
                                        "verify": f"Re-run {f.scanner} and confirm the finding is resolved."})
            g["findings"].append(f)
            continue
        title, action, verify = compensating_control(f)
        kind = "config_change" if f.solution else "compensating_control"
        key = f"{kind}|{(f.title or '').lower()[:150]}" if f.solution else f"{kind}|{f.asset_id}|{f.cve_id or f.title}"
        g = groups.setdefault(key, {"kind": kind, "title": title, "action": action, "verify": verify, "findings": []})
        g["findings"].append(f)

    # 3) persist (idempotent: one open remediation per group key)
    existing = {r.group_key: r for r in db.execute(select(Remediation).where(
        Remediation.tenant_id == tenant_id, Remediation.status.notin_(CLOSED))).scalars()}
    touched = set()
    for key, g in groups.items():
        fs = list({f.id: f for f in g["findings"]}.values())
        if not fs:
            continue
        rr = round(sum(f.risk_score for f in fs), 1)
        cves = sorted({f.cve_id for f in fs if f.cve_id})
        assets = sorted({f.asset.name for f in fs})
        rem = existing.get(key) or Remediation(tenant_id=tenant_id, group_key=key, status="proposed")
        if g["kind"] == "upgrade":
            installed = sort_versions(list(g["installed"]), g["eco"])
            cmd, rollback = command_template(g["eco"], g["pkg"], g["target"], next(iter(g["asset_types"])))
            conf_order = ["verified", "partial", "scanner_only"]
            confidence = next((c for c in reversed(conf_order) if c in g["confidence"]), "scanner_only")
            rem.action_type = "upgrade"
            rem.title = (f"Upgrade {g['pkg']} {', '.join(installed)} → {g['target']} "
                         f"(resolves {len(cves) or len(fs)} {'CVE' if cves else 'finding'}{'s' if (len(cves) or len(fs)) != 1 else ''} "
                         f"on {len(assets)} asset{'s' if len(assets) != 1 else ''})")[:500]
            rem.package_name, rem.ecosystem, rem.target_version = g["pkg"], g["eco"], g["target"]
            rem.command, rem.rollback = cmd, rollback
            rem.verification = (f"After deploying, rescan the affected asset(s) with the same scanner; IVMP closes the "
                                f"findings automatically when {g['pkg']} {g['target']} is detected.")
            rem.confidence = confidence
            rem.sources = sorted(g["sources"])
            rem.effort = max(_effort(g["eco"], v, g["target"]) for v in installed)
            rem.details = {"installed_versions": installed, "cves": cves, "assets": assets, "notes": sorted(g["notes"])}
        else:
            rem.action_type = g["kind"]
            rem.title = g["title"][:500]
            rem.command = g["action"]
            rem.rollback = "Revert the configuration change / remove the control (keep a backup of the previous configuration)."
            rem.verification = g["verify"]
            rem.target_version = g.get("target")
            rem.confidence = "nlp_extracted" if g["kind"] == "vendor_patch" else "heuristic" if g["kind"] == "compensating_control" else "scanner_advice"
            rem.effort = 1.5 if g["kind"] in ("config_change", "vendor_patch") else 2.0
            rem.sources = sorted({f"scanner:{f.scanner}" for f in fs})
            rem.details = {"cves": cves, "assets": assets}
        rem.risk_reduction = rr
        rem.priority = round(rr / rem.effort, 2)
        rem.assignee_team = fs[0].asset.owner_team
        rem.findings = fs
        rem.updated_at = utcnow()
        if rem.id is None:
            db.add(rem)
        touched.add(key)
    # remediations whose findings are all closed -> verified (verification loop) or stale proposals removed
    stats = {"groups": len(touched), "verified": 0, "obsolete": 0}
    for key, rem in existing.items():
        if key in touched:
            continue
        open_left = [f for f in rem.findings if f.status in OPEN_STATUSES]
        if open_left:
            continue
        if rem.findings and all(f.status == "fixed" for f in rem.findings):
            rem.status, rem.status_note = "verified", "All linked findings no longer detected by rescan."
            stats["verified"] += 1
        else:
            rem.status, rem.status_note = "rejected", "Superseded: linked findings closed or regrouped."
            stats["obsolete"] += 1
    db.flush()
    return stats


def script_text(rem: Remediation) -> str:
    """Approval-gated script TEXT for operations teams (synopsis Module 7). Never executed by IVMP."""
    if rem.status not in ("approved", "in_progress", "resolved", "verified"):
        raise PermissionError("script generation requires an approved remediation")
    hosts = ", ".join((rem.details or {}).get("assets", []))
    return "\n".join([
        "# Generated by IVMP for HUMAN REVIEW. IVMP never executes this script.",
        f"# Remediation #{rem.id}: {rem.title}",
        f"# Approved at {rem.approved_at:%Y-%m-%d %H:%M} UTC" if rem.approved_at else "",
        "- name: IVMP remediation (review before running)",
        f"  hosts: [{hosts}]",
        "  become: true",
        "  tasks:",
        f"    - name: {rem.title[:80]}",
        "      ansible.builtin.debug:",
        f"        msg: \"{(rem.command or '').replace(chr(34), chr(39))}\"",
        "      # Replace the debug task with the package/config module appropriate for your environment.",
        f"# Rollback: {rem.rollback}",
        f"# Verify:   {rem.verification}",
    ])
