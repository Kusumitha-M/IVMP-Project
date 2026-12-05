import pytest

from app.remediation.versions import compare_versions, in_range, normalise_ecosystem, parse_fixed_list, sort_versions


@pytest.mark.parametrize("a,b,eco,expected", [
    ("1.10", "1.9", "pypi", 1),
    ("2.0.0rc1", "2.0.0", "pypi", -1),
    ("1.0.post1", "1.0", "pypi", 1),
    ("4.17.21", "4.17.4", "npm", 1),
    ("1.0.0-alpha", "1.0.0", "npm", -1),
    ("1.0.0-alpha.1", "1.0.0-alpha.beta", "npm", -1),
    ("v1.20.3", "v1.9.9", "go", 1),
    ("2.17.1", "2.15.0", "maven", 1),
    ("2.0-beta9", "2.0", "maven", -1),
    ("2.0-rc1", "2.0-beta9", "maven", 1),
    ("1.0-SNAPSHOT", "1.0", "maven", -1),
    ("1:1.0", "2.0", "debian", 1),                       # epoch wins
    ("3.0.2-0ubuntu1.15", "3.0.2-0ubuntu1.9", "ubuntu", 1),  # backported security release
    ("1.0~rc1", "1.0", "debian", -1),                    # tilde sorts before release
    ("2.36.1-8+deb11u1", "2.36.1-8", "debian", 1),
    ("1.2.3-4.el8", "1.2.3-10.el8", "rhel", -1),
    ("1:1.0-1", "2.0-1", "rpm", 1),
    ("1.1.1t-r0", "1.1.1s-r3", "alpine", 1),
    ("3.0.14-r0", "3.0.14-r1", "alpine", -1),
])
def test_compare(a, b, eco, expected):
    assert compare_versions(a, b, eco) == expected
    assert compare_versions(b, a, eco) == -expected


def test_in_range_osv_semantics():
    assert in_range("2.14.1", "maven", introduced="2.0-beta9", fixed="2.15.0")
    assert not in_range("2.15.0", "maven", introduced="2.0-beta9", fixed="2.15.0")
    assert not in_range("1.2", "maven", introduced="2.0-beta9", fixed="2.15.0")
    assert in_range("1.5", "pypi", introduced="0", last_affected="1.5")
    assert not in_range("1.6", "pypi", introduced="0", last_affected="1.5")


def test_sort_and_parse_fixed():
    assert sort_versions(["1.10.0", "1.9.0", "1.2.0"], "npm") == ["1.2.0", "1.9.0", "1.10.0"]
    assert parse_fixed_list("2.15.0, 2.12.2") == ["2.15.0", "2.12.2"]
    assert parse_fixed_list(">= 1.2.3") == ["1.2.3"]
    assert parse_fixed_list("") == []


def test_normalise_ecosystem():
    assert normalise_ecosystem("python-pkg") == "pypi"
    assert normalise_ecosystem("jar") == "maven"
    assert normalise_ecosystem("Ubuntu:22.04") == "debian"
    assert normalise_ecosystem("amazon") == "rpm"
