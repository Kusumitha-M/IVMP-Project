"""Render a Markdown document (default: docs/report/FINAL_REPORT.md) to a print-ready PDF.

    python scripts/render_report_pdf.py [input.md] [output.pdf]
Markdown -> HTML (python-markdown: tables, fenced code, TOC) with print CSS, then Chromium (Playwright, via
scripts/print_pdf.mjs) prints it to A4 PDF. Images are resolved relative to the Markdown file.
"""
from __future__ import annotations

import html
import os
import re
import subprocess
import sys
from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parents[1]
CSS = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm; }
body { font-family: "Segoe UI", Calibri, Arial, sans-serif; font-size: 10.5pt; line-height: 1.45; color: #191919; }
h1 { font-size: 20pt; margin: 0 0 8pt; line-height: 1.2; }
h2 { font-size: 14.5pt; margin: 20pt 0 6pt; border-bottom: 1px solid #c2c2c2; padding-bottom: 3pt; break-after: avoid; }
h3 { font-size: 12pt; margin: 14pt 0 4pt; break-after: avoid; }
h2 { break-before: page; }
h2:first-of-type { break-before: auto; }
p, li { orphans: 3; widows: 3; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 10pt; font-size: 9pt; break-inside: auto; }
tr { break-inside: avoid; }
th, td { border: 1px solid #d0d0d0; padding: 3pt 5pt; vertical-align: top; text-align: left; }
th { background: #f2f2f2; }
code { font-family: Consolas, "Courier New", monospace; font-size: 8.8pt; background: #f4f4f4; padding: 0 2px; }
pre { background: #f4f4f4; padding: 6pt; font-size: 8.5pt; white-space: pre-wrap; break-inside: avoid; }
img { max-width: 100%; max-height: 235mm; display: block; margin: 6pt auto 10pt; break-inside: avoid; }
blockquote { border-left: 3px solid #c2c2c2; margin: 6pt 0; padding: 2pt 10pt; color: #444; }
hr { border: 0; border-top: 1px solid #e0e0e0; margin: 12pt 0; }
.toc { display: none; }
"""


def main() -> int:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs" / "report" / "FINAL_REPORT.md"
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else src.with_suffix(".pdf")
    text = src.read_text(encoding="utf-8")
    # GitHub-style lists may follow a paragraph line directly; python-markdown needs a blank line before them
    item = re.compile(r"^\s*(?:[-*]|\d+\.)\s")
    lines: list[str] = []
    in_code = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_code = not in_code
        prev = lines[-1] if lines else ""
        if (not in_code and item.match(line) and prev.strip() and not item.match(prev)
                and not prev.lstrip().startswith("|") and not prev.startswith(" ")):
            lines.append("")
        lines.append(line)
    text_md = "\n".join(lines)
    body = markdown.markdown(text_md, extensions=["tables", "fenced_code", "toc", "mdx_truly_sane_lists"],
                             extension_configs={"mdx_truly_sane_lists": {"nested_indent": 2, "truly_sane": True}})

    def absolutise(m: re.Match) -> str:  # file:// URLs so Chromium finds the images
        url = html.unescape(m.group(1))
        if re.match(r"^[a-z]+:", url):
            return m.group(0)
        return f'src="{(src.parent / url).resolve().as_uri()}"'

    body = re.sub(r'src="([^"]+)"', absolutise, body)
    title = re.search(r"^# (.+)$", text, re.M)
    doc = (f"<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(title.group(1) if title else src.stem)}"
           f"</title><style>{CSS}</style></head><body>{body}</body></html>")
    tmp = ROOT / ".tmp" / (src.stem + ".print.html")
    tmp.parent.mkdir(exist_ok=True)
    tmp.write_text(doc, encoding="utf-8")
    env = {**os.environ}
    r = subprocess.run(["node", str(ROOT / "scripts" / "print_pdf.mjs"), str(tmp), str(out)], env=env)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
