"""Contextual risk scoring – synopsis section 6.5 (formula, components, overrides, aggregation).

Risk = 100 * min(1, max(0, w1*P + w2*S + w3*A + w4*E + w5*T - w6*C))

All functions here are pure (no database access) so they can be unit-tested
against the synopsis worked example and recomputed by hand by auditors.
"""
from __future__ import annotations

import math
from decimal import ROUND_HALF_UP, Decimal
from dataclasses import asdict, dataclass, field

DEFAULT_WEIGHTS: dict[str, float] = {"w1": 0.30, "w2": 0.15, "w3": 0.20, "w4": 0.15, "w5": 0.20, "w6": 0.15}
DEFAULT_SLA_DAYS: dict[str, float] = {"Critical": 2, "High": 7, "Medium": 30, "Low": 90}
BLEND_ML, BLEND_EPSS = 0.7, 0.3  # synopsis 6.5.1

EXPOSURE_VALUES = {"internet": 1.0, "dmz": 0.8, "internal": 0.5, "isolated": 0.2}
CONTROL_VALUES = {"waf": 0.3, "segmentation": 0.2, "edr": 0.1, "virtual_patch": 0.4}
THREAT_VALUES = {"kev": 1.0, "ransomware": 0.8, "public_poc": 0.6, "none": 0.0}
SCANNER_SEVERITY_S = {"critical": 0.95, "high": 0.8, "medium": 0.55, "low": 0.25, "info": 0.05, "informational": 0.05,
                      "unknown": 0.4, "negligible": 0.05}
BANDS = (("Critical", 85.0), ("High", 65.0), ("Medium", 40.0), ("Low", 0.0))
MEDIUM_CAP = 64.0
CRITICAL_FLOOR = 85.0


def round1(x: float) -> float:
    """Round half-up to one decimal (matches hand calculation, avoids float/banker's rounding surprises)."""
    return float(Decimal(repr(round(x, 9))).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def band_for(score: float) -> str:
    for name, lower in BANDS:
        if score >= lower:
            return name
    return "Low"


def blend_probability(p_ml: float | None, p_epss: float | None) -> tuple[float | None, str]:
    """P = 0.7 * P_ml + 0.3 * P_epss (ADR-002). Falls back to whichever component exists."""
    if p_ml is not None and p_epss is not None:
        return BLEND_ML * p_ml + BLEND_EPSS * p_epss, "model_blend"
    if p_ml is not None:
        return p_ml, "model_only"
    if p_epss is not None:
        return p_epss, "fallback_epss"
    return None, "none"


def severity_component(cvss_score: float | None, scanner_severity: str | None = None) -> float:
    if cvss_score is not None:
        return max(0.0, min(1.0, float(cvss_score) / 10.0))
    return SCANNER_SEVERITY_S.get((scanner_severity or "unknown").lower(), 0.4)


def criticality_component(criticality: int) -> float:
    c = min(5, max(1, int(criticality)))
    return c / 5.0


def exposure_component(exposure: str) -> float:
    return EXPOSURE_VALUES.get(exposure, EXPOSURE_VALUES["internal"])


def threat_component(in_kev: bool, ransomware: bool = False, public_poc: bool = False) -> tuple[float, str]:
    """Highest applicable threat-intelligence boost."""
    if in_kev:
        return THREAT_VALUES["kev"], "kev"
    if ransomware:
        return THREAT_VALUES["ransomware"], "ransomware"
    if public_poc:
        return THREAT_VALUES["public_poc"], "public_poc"
    return 0.0, "none"


def controls_component(verified_controls: list[str]) -> float:
    return min(1.0, sum(CONTROL_VALUES.get(c, 0.0) for c in set(verified_controls)))


@dataclass
class RiskInputs:
    p: float
    s: float
    a: float
    e: float
    t: float
    c: float
    in_kev: bool = False
    exposure: str = "internal"
    p_source: str = "unknown"
    threat_reason: str = "none"


@dataclass
class RiskResult:
    raw_score: float
    final_score: float
    band: str
    override_rule: str | None
    contributions: dict[str, float] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


def compute_risk(inp: RiskInputs, weights: dict[str, float] | None = None) -> RiskResult:
    w = {**DEFAULT_WEIGHTS, **(weights or {})}
    contrib = {
        "P": w["w1"] * inp.p, "S": w["w2"] * inp.s, "A": w["w3"] * inp.a,
        "E": w["w4"] * inp.e, "T": w["w5"] * inp.t, "C": -w["w6"] * inp.c,
    }
    raw = 100.0 * min(1.0, max(0.0, sum(contrib.values())))
    raw = round1(raw)
    final, rule = raw, None
    # Override rules (synopsis 6.5.2)
    if inp.in_kev and inp.exposure == "internet":
        if raw < CRITICAL_FLOOR:
            final, rule = CRITICAL_FLOOR, "kev_internet_facing_forced_critical"
        else:
            rule = "kev_internet_facing_forced_critical"
    elif inp.t == 0.0 and inp.exposure == "isolated" and raw > MEDIUM_CAP:
        final, rule = MEDIUM_CAP, "no_exploit_isolated_capped_medium"
    return RiskResult(raw_score=raw, final_score=final, band=band_for(final), override_rule=rule,
                      contributions={k: round(100 * v, 2) for k, v in contrib.items()})


def aggregate_risk(scores: list[float]) -> float:
    """R_asset = 100 * (1 - prod(1 - r_i/100)) – grows with count, never exceeds 100."""
    prod = 1.0
    for r in scores:
        prod *= 1.0 - max(0.0, min(100.0, r)) / 100.0
    return round1(100.0 * (1.0 - prod))


def non_cve_probability(cwe_id: str | None, scanner_severity: str | None) -> float:
    """Documented rule table for findings without a CVE (e.g. ZAP web findings, misconfigurations).

    Values are deliberately conservative and on the same probability scale as P for CVEs.
    """
    high_risk_cwes = {"CWE-89": 0.05, "CWE-78": 0.05, "CWE-94": 0.05, "CWE-502": 0.04, "CWE-22": 0.03,
                      "CWE-287": 0.03, "CWE-306": 0.03, "CWE-79": 0.02, "CWE-352": 0.01, "CWE-918": 0.03}
    if cwe_id in high_risk_cwes:
        return high_risk_cwes[cwe_id]
    return {"critical": 0.03, "high": 0.02, "medium": 0.005, "low": 0.001}.get((scanner_severity or "").lower(), 0.001)


def sla_due_hours(band: str, sla_days: dict[str, float] | None = None) -> float:
    days = {**DEFAULT_SLA_DAYS, **(sla_days or {})}[band]
    return days * 24.0


def validate_weights(weights: dict[str, float]) -> None:
    missing = set(DEFAULT_WEIGHTS) - set(weights)
    if missing:
        raise ValueError(f"missing weights: {sorted(missing)}")
    for k, v in weights.items():
        if not (0.0 <= float(v) <= 1.0) or math.isnan(float(v)):
            raise ValueError(f"weight {k} must be within [0, 1]")
    positive = sum(weights[k] for k in ("w1", "w2", "w3", "w4", "w5"))
    if abs(positive - 1.0) > 1e-6:
        raise ValueError(f"w1..w5 must sum to 1.0 (got {positive:.3f})")
