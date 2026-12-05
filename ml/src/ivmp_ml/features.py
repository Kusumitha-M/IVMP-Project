"""Feature engineering shared by training (monthly snapshots) and serving (single CVE, as_of = now).

Static features depend only on the CVE record. Dynamic features depend on the observation
date t (age, exploit evidence known at t, vendor exploitation history known at t).
EPSS is deliberately NOT part of FEATURES (ADR-002); it is only used in variant "A" experiments.

Leakage notes (ADR-001): reference counts/tags and phrases such as "exploited in the wild"
are excluded because NVD adds them after exploitation becomes known.
"""
from __future__ import annotations

import re

import numpy as np
import pandas as pd

TOP_CWES = ["CWE-79", "CWE-787", "CWE-89", "CWE-352", "CWE-22", "CWE-125", "CWE-78", "CWE-416", "CWE-862",
            "CWE-434", "CWE-94", "CWE-20", "CWE-77", "CWE-287", "CWE-269", "CWE-502", "CWE-200", "CWE-863",
            "CWE-918", "CWE-119", "CWE-476", "CWE-798", "CWE-190", "CWE-400", "CWE-306", "CWE-284", "CWE-120",
            "CWE-601", "CWE-611", "CWE-1321", "CWE-843", "CWE-288"]

TEXT_PATTERNS = {
    "txt_rce": r"remote code execution|execute arbitrary (?:code|commands)|arbitrary code execution|code injection",
    "txt_unauth": r"unauthenticated|without authentication|unauthorized remote|remote attackers?\b|pre-auth",
    "txt_cmd_injection": r"command injection|os command|shell command|execute (?:arbitrary )?(?:os |system )?commands",
    "txt_sqli": r"sql injection",
    "txt_auth_bypass": r"authentication bypass|bypass (?:the )?authentication|bypass authorization",
    "txt_priv_esc": r"privilege escalation|escalate privileges|elevation of privilege|gain (?:root|administrator|system) privileges",
    "txt_deserialization": r"deserializ",
    "txt_path_traversal": r"path traversal|directory traversal|\.\./",
    "txt_memory": r"buffer overflow|heap overflow|out-of-bounds write|use[- ]after[- ]free|memory corruption|type confusion",
    "txt_dos": r"denial of service|\bdos\b|crash",
    "txt_xss": r"cross[- ]site scripting|\bxss\b",
    "txt_info_disclosure": r"information disclosure|sensitive information|obtain sensitive",
    "txt_ssrf": r"server-side request forgery|\bssrf\b",
    "txt_file_upload": r"file upload|upload arbitrary files",
    "txt_wp_plugin": r"plugin for wordpress|wordpress plugin",
}
_TEXT_RE = {k: re.compile(v, re.I) for k, v in TEXT_PATTERNS.items()}

CATEGORY_KEYWORDS = {
    "cat_edge": ["fortios", "fortigate", "fortiproxy", "fortiweb", "fortimanager", "pan-os", "globalprotect",
                 "connect_secure", "pulse_connect", "netscaler", "citrix_adc", "citrix_gateway", "big-ip", "sonicos",
                 "sma_100", "asa", "firepower", "ios_xe", "junos", "vpn", "firewall", "gateway", "router",
                 "zyxel", "draytek", "edge"],
    "cat_os": ["windows", "linux_kernel", "macos", "iphone_os", "ipados", "android", "ios"],
    "cat_browser": ["chrome", "firefox", "safari", "edge_chromium", "webkit", "v8"],
    "cat_server": ["exchange_server", "sharepoint", "confluence", "jira", "tomcat", "http_server", "nginx", "iis",
                   "weblogic", "jboss", "struts", "log4j", "spring_framework", "vcenter", "esxi", "solr"],
    "cat_cms": ["wordpress", "drupal", "joomla", "magento"],
    "cat_iot": ["camera", "nas", "dvr", "nvr", "printer", "qnap", "synology", "hikvision", "dahua", "d-link", "tp-link",
                "netgear", "tenda", "totolink"],
    "cat_office": ["office", "word", "excel", "outlook", "acrobat", "reader", "winrar", "7-zip"],
}
ORD = {"N": 0, "L": 1, "H": 2}
PR_ORD = {"N": 0, "L": 1, "H": 2}


def vendor_key(name: str | None) -> str:
    if not isinstance(name, str):
        return "unknown"
    return re.sub(r"[^a-z0-9]", "", name.lower()) or "unknown"


def _first(v):
    if isinstance(v, (list, tuple, np.ndarray)) and len(v):
        return v[0]
    return None


def _eq(series: pd.Series, value: str) -> pd.Series:
    """NA-safe equality returning int8 (works with numpy, object and Arrow-backed string dtypes)."""
    return series.astype(object).eq(value).fillna(False).astype("int8")


def _ord(series: pd.Series, mapping: dict) -> pd.Series:
    return series.astype(object).map(mapping).astype("float32")


def static_features(cves: pd.DataFrame) -> pd.DataFrame:
    """Features that depend only on the CVE record (computed once per CVE)."""
    out = pd.DataFrame(index=cves.index)
    score = pd.to_numeric(cves.get("cvss_score"), errors="coerce")
    version = cves.get("cvss_version").astype(object).fillna("").astype(str)
    out["cvss_score"] = score
    out["has_cvss"] = score.notna().astype("int8")
    out["cvss_v2_only"] = version.str.startswith("2").astype("int8")
    out["cvss_v4"] = version.str.startswith("4").astype("int8")
    av = cves.get("av")
    for v in ("N", "A", "L", "P"):
        out[f"av_{v}"] = _eq(av, v)
    out["ac_low"] = _eq(cves.get("ac"), "L")
    out["pr_level"] = _ord(cves.get("pr"), PR_ORD)
    out["ui_required"] = _eq(cves.get("ui"), "R")
    out["scope_changed"] = _eq(cves.get("scope"), "C")
    for k in ("c", "i", "a"):
        out[f"impact_{k}"] = _ord(cves.get(k), ORD)
    cwes = cves.get("cwe_ids").apply(lambda x: list(x) if isinstance(x, (list, tuple, np.ndarray)) else [])
    cwe_sets = cwes.apply(set)
    for cwe in TOP_CWES:
        out[cwe.lower().replace("-", "_")] = cwe_sets.apply(lambda s, c=cwe: c in s).astype("int8")
    out["cwe_other"] = cwe_sets.apply(lambda s: bool(s) and not (s & set(TOP_CWES))).astype("int8")
    out["cwe_missing"] = cwe_sets.apply(lambda s: not s).astype("int8")
    desc = cves.get("description").astype(object).fillna("").astype(str)
    for k, rx in _TEXT_RE.items():
        out[k] = desc.str.contains(rx).fillna(False).astype("int8")
    out["desc_len_log"] = np.log1p(desc.str.len()).astype("float32")
    vendors = cves.get("cpe_vendors").apply(lambda x: list(x) if isinstance(x, (list, tuple, np.ndarray)) else [])
    products = cves.get("cpe_products").apply(lambda x: list(x) if isinstance(x, (list, tuple, np.ndarray)) else [])
    blob = (vendors.apply(" ".join) + " " + products.apply(" ".join) + " " + desc.str.lower().str[:300])
    for cat, words in CATEGORY_KEYWORDS.items():
        rx = re.compile("|".join(re.escape(w) for w in words), re.I)
        out[cat] = blob.str.contains(rx).fillna(False).astype("int8")
    out["n_products"] = products.apply(lambda p: len(set(p))).astype("float32")
    out["cpe_missing"] = products.apply(lambda p: len(p) == 0).astype("int8")
    return out


def cve_vendor_keys(cves: pd.DataFrame) -> pd.Series:
    vendors = cves.get("cpe_vendors").apply(lambda x: _first(sorted(x)) if isinstance(x, (list, tuple, np.ndarray)) and len(x) else None)
    return vendors.apply(vendor_key)


def dynamic_features(published: pd.Series, as_of: pd.Timestamp | pd.Series, first_exploit: pd.Series,
                     exploit_count: pd.Series, vendor_kev_prior: pd.Series) -> pd.DataFrame:
    """Time-dependent features at observation date `as_of` (all inputs aligned on the same index).

    first_exploit: date of first public exploit (NaT if none) – values after as_of must already be masked.
    exploit_count: number of public exploits published on/before as_of.
    vendor_kev_prior: number of KEV entries for the CVE's vendor added before as_of.
    """
    pub = pd.to_datetime(published, utc=True)
    t = pd.to_datetime(as_of, utc=True)
    age = (t - pub).dt.total_seconds() / 86400.0
    out = pd.DataFrame(index=published.index)
    out["age_days_log"] = np.log1p(age.clip(lower=0)).astype("float32")
    out["age_lt_30d"] = (age < 30).astype("int8")
    fe = pd.to_datetime(first_exploit, utc=True)
    out["has_public_exploit"] = fe.notna().astype("int8")
    out["exploit_count"] = exploit_count.fillna(0).astype("float32")
    out["days_since_exploit_log"] = np.log1p(((t - fe).dt.total_seconds() / 86400.0).clip(lower=0)).astype("float32")
    out["vendor_kev_prior_log"] = np.log1p(vendor_kev_prior.fillna(0)).astype("float32")
    return out


def feature_columns(static: pd.DataFrame | None = None) -> list[str]:
    """Canonical model feature order (ADR-002: no EPSS)."""
    if static is None:
        dummy = pd.DataFrame({"cvss_score": [None], "cvss_version": [None], "av": [None], "ac": [None], "pr": [None],
                              "ui": [None], "scope": [None], "c": [None], "i": [None], "a": [None], "cwe_ids": [[]],
                              "description": [""], "cpe_vendors": [[]], "cpe_products": [[]]})
        static = static_features(dummy)
    dyn = ["age_days_log", "age_lt_30d", "has_public_exploit", "exploit_count", "days_since_exploit_log",
           "vendor_kev_prior_log"]
    return list(static.columns) + dyn


EPSS_FEATURES = ["epss", "epss_percentile"]

HUMAN_NAMES = {
    "cvss_score": "CVSS base score", "has_cvss": "CVSS available", "av_N": "Network attack vector",
    "av_L": "Local attack vector", "av_A": "Adjacent attack vector", "av_P": "Physical attack vector",
    "ac_low": "Low attack complexity", "pr_level": "Privileges required", "ui_required": "User interaction required",
    "scope_changed": "Scope changed", "impact_c": "Confidentiality impact", "impact_i": "Integrity impact",
    "impact_a": "Availability impact", "age_days_log": "Age of the CVE", "age_lt_30d": "Published < 30 days ago",
    "has_public_exploit": "Public exploit available", "exploit_count": "Number of public exploits",
    "days_since_exploit_log": "Time since first public exploit", "vendor_kev_prior_log": "Vendor's exploitation history (KEV)",
    "txt_rce": "Remote code execution", "txt_unauth": "Unauthenticated / remote attacker", "txt_cmd_injection": "Command injection",
    "txt_sqli": "SQL injection", "txt_auth_bypass": "Authentication bypass", "txt_priv_esc": "Privilege escalation",
    "txt_deserialization": "Deserialization", "txt_path_traversal": "Path traversal", "txt_memory": "Memory corruption",
    "txt_dos": "Denial of service", "txt_xss": "Cross-site scripting", "txt_info_disclosure": "Information disclosure",
    "txt_ssrf": "Server-side request forgery", "txt_file_upload": "Arbitrary file upload", "txt_wp_plugin": "WordPress plugin",
    "desc_len_log": "Description length", "cat_edge": "Edge/VPN/network device", "cat_os": "Operating system",
    "cat_browser": "Web browser", "cat_server": "Enterprise server software", "cat_cms": "CMS", "cat_iot": "IoT/consumer device",
    "cat_office": "Office/document software", "n_products": "Number of affected products", "cpe_missing": "No CPE data",
    "cwe_other": "Other weakness type", "cwe_missing": "Weakness type unknown", "cvss_v2_only": "Only CVSS v2 available",
    "cvss_v4": "CVSS v4 metrics", "epss": "EPSS score", "epss_percentile": "EPSS percentile",
}


def human_name(feature: str) -> str:
    if feature in HUMAN_NAMES:
        return HUMAN_NAMES[feature]
    if feature.startswith("cwe_"):
        return "Weakness " + feature.upper().replace("_", "-")
    return feature
