"""Risk engine tests – the synopsis worked example (section 6.5.3) is the golden reference."""
import pytest

from app.risk.scoring import (
    RiskInputs, aggregate_risk, band_for, blend_probability, compute_risk, controls_component,
    criticality_component, exposure_component, severity_component, threat_component, validate_weights,
)


def _inputs(p_ml, epss, cvss, crit, exposure, threat, controls, in_kev=False):
    p, _ = blend_probability(p_ml, epss)
    t, _ = threat
    return RiskInputs(p=p, s=severity_component(cvss), a=criticality_component(crit), e=exposure_component(exposure),
                      t=t, c=controls_component(controls), in_kev=in_kev, exposure=exposure)


def test_blend_matches_synopsis_examples():
    assert blend_probability(0.82, 0.90)[0] == pytest.approx(0.844)
    assert blend_probability(0.05, 0.02)[0] == pytest.approx(0.041)
    assert blend_probability(0.60, 0.55)[0] == pytest.approx(0.585)


def test_worked_example_vuln_a_critical():
    # KEV + internet-facing -> override also applies but raw is already 95.0
    r = compute_risk(_inputs(0.82, 0.90, 9.8, 5, "internet", threat_component(True), [], in_kev=True))
    assert r.raw_score == 95.0 and r.final_score == 95.0 and r.band == "Critical"


def test_worked_example_vuln_b_low():
    r = compute_risk(_inputs(0.05, 0.02, 9.8, 1, "isolated", threat_component(False), ["segmentation"]))
    assert r.raw_score == 19.9 and r.band == "Low" and r.override_rule is None


def test_worked_example_vuln_c_high():
    r = compute_risk(_inputs(0.60, 0.55, 6.5, 4, "internet", threat_component(False, public_poc=True), []))
    assert r.raw_score == 70.3 and r.band == "High"


def test_kev_internet_override_forces_critical():
    inp = RiskInputs(p=0.5, s=0.75, a=0.2, e=1.0, t=1.0, c=0.4, in_kev=True, exposure="internet")
    r = compute_risk(inp)
    assert r.raw_score == 59.3
    assert r.final_score == 85.0 and r.band == "Critical"
    assert r.override_rule == "kev_internet_facing_forced_critical"


def test_isolated_no_exploit_capped_at_medium():
    inp = RiskInputs(p=1.0, s=1.0, a=1.0, e=0.2, t=0.0, c=0.0, exposure="isolated")
    r = compute_risk(inp)
    assert r.raw_score == 68.0
    assert r.final_score == 64.0 and r.band == "Medium"


def test_score_is_clamped_to_0_100():
    assert compute_risk(RiskInputs(p=0, s=0, a=0.2, e=0.2, t=0, c=1.0)).raw_score == 0.0
    assert compute_risk(RiskInputs(p=1, s=1, a=1, e=1, t=1, c=0)).raw_score == 100.0


@pytest.mark.parametrize("score,band", [(100, "Critical"), (85, "Critical"), (84.9, "High"), (65, "High"),
                                        (64.9, "Medium"), (40, "Medium"), (39.9, "Low"), (0, "Low")])
def test_band_boundaries(score, band):
    assert band_for(score) == band


def test_component_scales():
    assert exposure_component("dmz") == 0.8 and exposure_component("internal") == 0.5
    assert controls_component(["waf", "segmentation", "edr", "virtual_patch"]) == 1.0  # capped
    assert threat_component(False, ransomware=True) == (0.8, "ransomware")
    assert severity_component(None, "high") == 0.8


def test_asset_aggregation():
    assert aggregate_risk([95.0, 70.3, 19.9]) == 98.8
    assert aggregate_risk([20.0] * 10) == 89.3  # documented saturation behaviour
    assert aggregate_risk([]) == 0.0


def test_weight_validation():
    validate_weights({"w1": 0.3, "w2": 0.15, "w3": 0.2, "w4": 0.15, "w5": 0.2, "w6": 0.15})
    with pytest.raises(ValueError):
        validate_weights({"w1": 0.5, "w2": 0.15, "w3": 0.2, "w4": 0.15, "w5": 0.2, "w6": 0.15})
