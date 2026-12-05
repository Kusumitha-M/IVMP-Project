"""Ecosystem-aware version comparison and range checks.

Naive string comparison is wrong ("1.10" > "1.9"; Debian epochs and backports;
Maven qualifiers). Each ecosystem uses its own published ordering rules:
  PyPI -> PEP 440 (packaging), npm/Go/crates -> SemVer 2.0, Maven -> ComparableVersion
  (simplified), Debian/Ubuntu -> dpkg algorithm, Alpine -> apk-style, RPM -> rpmvercmp.
"""
from __future__ import annotations

import re
from functools import cmp_to_key

from packaging.version import InvalidVersion, Version

# ----------------------------------------------------------------------------- helpers

def _cmp(a, b) -> int:
    return (a > b) - (a < b)


def normalise_ecosystem(eco: str | None) -> str:
    e = (eco or "").lower()
    if e in ("pip", "pypi", "python", "python-pkg", "poetry", "pipenv", "uv"):
        return "pypi"
    if e in ("npm", "node", "node-pkg", "yarn", "pnpm", "javascript"):
        return "npm"
    if e in ("maven", "jar", "gradle", "java", "pom", "sbt"):
        return "maven"
    if e in ("go", "gomod", "golang", "gobinary"):
        return "go"
    if e in ("cargo", "crates.io", "rust", "rustbinary"):
        return "cargo"
    if e in ("composer", "packagist", "php"):
        return "packagist"
    if e in ("rubygems", "gem", "bundler", "gemspec", "ruby"):
        return "rubygems"
    if e in ("nuget", "dotnet-core", "dotnet"):
        return "nuget"
    if e.startswith(("debian", "ubuntu", "deb")):
        return "debian"
    if e.startswith(("alpine", "apk", "wolfi", "chainguard")):
        return "alpine"
    if e.startswith(("redhat", "rhel", "centos", "rocky", "alma", "amazon", "fedora", "oracle", "suse",
                     "opensuse", "sles", "photon", "mariner", "azurelinux", "rpm")):
        return "rpm"
    return "generic"


# ----------------------------------------------------------------------------- dpkg (Debian/Ubuntu)

def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if not c:
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) else 0
            bc = _dpkg_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return _cmp(ac, bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = _cmp(a[i], b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _dpkg_split(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    upstream, _, revision = v.rpartition("-") if "-" in v else (v, "", "")
    return epoch, upstream, revision


def compare_dpkg(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return _cmp(ea, eb)
    return _dpkg_verrevcmp(ua, ub) or _dpkg_verrevcmp(ra, rb)


# ----------------------------------------------------------------------------- rpmvercmp

def compare_rpm_part(a: str, b: str) -> int:
    if a == b:
        return 0
    seg = re.compile(r"(\d+|[a-zA-Z]+|~|\^)")
    sa, sb = seg.findall(a), seg.findall(b)
    while sa or sb:
        if sa and sa[0] == "~" or sb and sb[0] == "~":
            if not (sa and sa[0] == "~"):
                return 1
            if not (sb and sb[0] == "~"):
                return -1
            sa.pop(0)
            sb.pop(0)
            continue
        if sa and sa[0] == "^" or sb and sb[0] == "^":
            if not sa:
                return -1
            if not sb:
                return 1
            if sa[0] != "^":
                return 1
            if sb[0] != "^":
                return -1
            sa.pop(0)
            sb.pop(0)
            continue
        if not sa or not sb:
            break
        x, y = sa.pop(0), sb.pop(0)
        if x.isdigit() and y.isdigit():
            r = _cmp(int(x), int(y))
        elif x.isdigit():
            return 1
        elif y.isdigit():
            return -1
        else:
            r = _cmp(x, y)
        if r:
            return r
    return _cmp(len(sa), len(sb))


def compare_rpm(a: str, b: str) -> int:
    def split(v):
        epoch = "0"
        if ":" in v:
            epoch, v = v.split(":", 1)
        ver, _, rel = v.partition("-")
        return epoch, ver, rel
    ea, va, ra = split(a)
    eb, vb, rb = split(b)
    return _cmp(int(ea or 0), int(eb or 0)) or compare_rpm_part(va, vb) or (
        compare_rpm_part(ra, rb) if ra and rb else 0)


# ----------------------------------------------------------------------------- semver

_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def _semver_key(v: str):
    m = _SEMVER.match(v.strip())
    if not m:
        raise ValueError(f"not semver: {v}")
    nums = tuple(int(x or 0) for x in m.groups()[:4])
    pre = m.group(5)
    return nums, pre


def compare_semver(a: str, b: str) -> int:
    (na, pa), (nb, pb) = _semver_key(a), _semver_key(b)
    if na != nb:
        return _cmp(na, nb)
    if pa == pb:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    for x, y in zip(pa.split("."), pb.split(".")):
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            return _cmp(int(x), int(y))
        if x.isdigit():
            return -1
        if y.isdigit():
            return 1
        return _cmp(x, y)
    return _cmp(len(pa.split(".")), len(pb.split(".")))


# ----------------------------------------------------------------------------- maven (simplified ComparableVersion)

_MAVEN_QUALIFIERS = {"alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4,
                     "snapshot": 5, "": 6, "ga": 6, "final": 6, "release": 6, "sp": 7}


def _maven_tokens(v: str) -> tuple[list[int], list]:
    tokens: list = []
    for part in re.split(r"[.\-_]", v.lower()):
        for t in re.findall(r"\d+|[a-z]+", part):
            tokens.append(int(t) if t.isdigit() else t)
    k = next((i for i, t in enumerate(tokens) if isinstance(t, str)), len(tokens))
    return tokens[:k], tokens[k:]


def compare_maven(a: str, b: str) -> int:
    (na, qa), (nb, qb) = _maven_tokens(a), _maven_tokens(b)
    width = max(len(na), len(nb))
    na, nb = na + [0] * (width - len(na)), nb + [0] * (width - len(nb))
    if na != nb:
        return _cmp(na, nb)
    rank = lambda t: _MAVEN_QUALIFIERS.get(t, 8)  # noqa: E731
    for i in range(max(len(qa), len(qb), 1)):
        x = qa[i] if i < len(qa) else None
        y = qb[i] if i < len(qb) else None
        if x == y:
            continue
        kx = (0, x) if isinstance(x, int) else (1, rank(x if x is not None else ""))
        ky = (0, y) if isinstance(y, int) else (1, rank(y if y is not None else ""))
        if isinstance(x, int) and y is None:
            return 1
        if isinstance(y, int) and x is None:
            return -1
        if kx[0] != ky[0]:
            return 1 if kx[0] == 0 else -1
        r = _cmp(kx[1], ky[1])
        if r:
            return r
        return _cmp(str(x), str(y))
    return 0


# ----------------------------------------------------------------------------- alpine apk

def compare_apk(a: str, b: str) -> int:
    def split(v):
        base, _, rel = v.partition("-r")
        return base, int(rel) if rel.isdigit() else 0
    (ba, ra), (bb, rb) = split(a), split(b)
    return _dpkg_verrevcmp(ba.replace("_", "~", 1) if "_alpha" in ba or "_beta" in ba or "_rc" in ba or "_pre" in ba else ba,
                           bb.replace("_", "~", 1) if "_alpha" in bb or "_beta" in bb or "_rc" in bb or "_pre" in bb else bb) or _cmp(ra, rb)


# ----------------------------------------------------------------------------- generic

def compare_generic(a: str, b: str) -> int:
    def key(v):
        return [(0, int(t)) if t.isdigit() else (1, t) for t in re.findall(r"\d+|[A-Za-z]+", v)]
    ka, kb = key(a), key(b)
    return _cmp(ka, kb)


def compare_versions(a: str, b: str, ecosystem: str | None) -> int:
    """Return -1, 0, 1 comparing version a with b under the ecosystem's ordering rules."""
    eco = normalise_ecosystem(ecosystem)
    a, b = str(a).strip(), str(b).strip()
    if a == b:
        return 0
    if eco == "pypi":
        try:
            return _cmp(Version(a), Version(b))
        except InvalidVersion:
            return compare_generic(a, b)
    if eco in ("npm", "go", "cargo", "nuget", "packagist"):
        try:
            return compare_semver(a, b)
        except ValueError:
            return compare_generic(a, b)
    if eco == "rubygems":
        try:
            return _cmp(Version(a), Version(b))
        except InvalidVersion:
            return compare_generic(a, b)
    if eco == "maven":
        return compare_maven(a, b)
    if eco == "debian":
        return compare_dpkg(a, b)
    if eco == "rpm":
        return compare_rpm(a, b)
    if eco == "alpine":
        return compare_apk(a, b)
    return compare_generic(a, b)


def sort_versions(versions: list[str], ecosystem: str | None) -> list[str]:
    return sorted(set(versions), key=cmp_to_key(lambda x, y: compare_versions(x, y, ecosystem)))


def in_range(version: str, ecosystem: str | None, *, introduced: str | None = None, fixed: str | None = None,
             last_affected: str | None = None) -> bool:
    """OSV-style range membership: introduced <= v < fixed (or v <= last_affected)."""
    if introduced and introduced != "0" and compare_versions(version, introduced, ecosystem) < 0:
        return False
    if fixed and compare_versions(version, fixed, ecosystem) >= 0:
        return False
    if last_affected and compare_versions(version, last_affected, ecosystem) > 0:
        return False
    return True


def parse_fixed_list(value: str | None) -> list[str]:
    """Scanner 'FixedVersion' fields can hold several versions: '2.15.0, 2.12.2' or '>= 1.2.3'."""
    if not value:
        return []
    out = []
    for part in re.split(r"[,|]\s*|\s+or\s+", value):
        part = part.strip().lstrip(">=<~^ ").strip()
        if part:
            out.append(part)
    return out
