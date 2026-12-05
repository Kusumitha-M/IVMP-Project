"""Run the backend test-suite and write docs/testing/backend_test_results.md from the real JUnit output.

    python scripts/gen_test_report.py            (uses the SQLite test database unless IVMP_TEST_DATABASE_URL is set)
Each test case is listed with its outcome, duration and the first line of its docstring (the test's purpose).
"""
from __future__ import annotations

import ast
import os
import platform
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
OUT = ROOT / "docs" / "testing"


def docstrings() -> dict[tuple[str, str], str]:
    out = {}
    for f in (BACKEND / "tests").rglob("test_*.py"):
        mod = ".".join(f.relative_to(BACKEND).with_suffix("").parts)
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                doc = ast.get_docstring(node) or ""
                out[(mod, node.name)] = doc.strip().splitlines()[0] if doc else node.name[5:].replace("_", " ")
    return out


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    xml = OUT / "backend_junit.xml"
    env = {**os.environ, "PYTHONUTF8": "1"}
    proc = subprocess.run([sys.executable, "-m", "pytest", "-p", "no:warnings", f"--junitxml={xml}", "-o",
                           "junit_family=xunit1"], cwd=BACKEND, env=env, capture_output=True, text=True)
    tail = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else proc.stderr[-500:]
    suite = ET.parse(xml).getroot()
    suite = suite if suite.tag == "testsuite" else suite.find("testsuite")
    docs = docstrings()
    db = "PostgreSQL" if os.environ.get("IVMP_TEST_DATABASE_URL") else "SQLite"
    rows, counts = [], {"passed": 0, "failed": 0, "skipped": 0, "error": 0}
    for tc in suite.iter("testcase"):
        outcome = "passed"
        for tag, name in (("failure", "failed"), ("error", "error"), ("skipped", "skipped")):
            if tc.find(tag) is not None:
                outcome = name
        counts[outcome] += 1
        mod, name = tc.get("classname"), tc.get("name")
        base = name.split("[")[0]
        rows.append((mod.replace("tests.", ""), name, outcome, float(tc.get("time", 0)), docs.get((mod, base), "")))
    lines = ["# Backend test results", "",
             f"_Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC by `scripts/gen_test_report.py` from the "
             f"JUnit output of a real run (database: {db}, Python {platform.python_version()}, {platform.system()})._", "",
             f"**Summary:** {counts['passed']} passed, {counts['failed']} failed, {counts['error']} errors, "
             f"{counts['skipped']} skipped – pytest: `{tail}`", "",
             "| # | Module | Test case | Purpose | Result | Time (s) |", "|---|---|---|---|---|---|"]
    for i, (mod, name, outcome, t, doc) in enumerate(rows, 1):
        mark = {"passed": "✅ pass", "failed": "❌ FAIL", "error": "❌ ERROR", "skipped": "⏭ skip"}[outcome]
        lines.append(f"| {i} | {mod} | `{name}` | {doc.replace('|', '/')} | {mark} | {t:.2f} |")
    (OUT / "backend_test_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{counts} -> {OUT / 'backend_test_results.md'}")
    return 0 if counts["failed"] == counts["error"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
