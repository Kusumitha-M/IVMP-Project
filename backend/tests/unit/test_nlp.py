from app.remediation.nlp import analyse, extract_fixed_version


def test_extract_fixed_version_patterns():
    assert extract_fixed_version("This issue is fixed in version 2.17.1.") == "2.17.1"
    assert extract_fixed_version("Users should upgrade to 3.0.14 or later") == "3.0.14"
    assert extract_fixed_version("Apache Log4j2 2.0-beta9 through 2.15.0 ... This is fixed in 2.16.0") == "2.16.0"
    assert extract_fixed_version("Jinja2 before 2.10.1 allows sandbox escape") == "2.10.1"
    assert extract_fixed_version("No fix information") is None


def test_analyse_structured_record():
    rec = analyse("A buffer overflow in OpenSSL versions 3.0.0 through 3.0.13 allows remote code execution. "
                  "Fixed in 3.0.14. As a workaround, disable the affected cipher suites. See USN-6854-1.")
    assert rec["fixed_version"] == "3.0.14"
    assert rec["attack_type"] == "remote code execution"
    assert {"upto": "3.0.13", "from": "3.0.0", "inclusive": True} in rec["affected"]
    assert rec["patch_ids"] == ["USN-6854-1"]
    assert rec["workaround"].lower().startswith("workaround")
