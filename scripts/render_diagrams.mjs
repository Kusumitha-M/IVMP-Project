// Render every ```mermaid block of docs/architecture/ARCHITECTURE.md (+ er_full.mmd) to PNG and SVG in docs/architecture/img.
//   node scripts/render_diagrams.mjs <path-to-mermaid.min.js>      (npm i mermaid@11 anywhere, e.g. .tools/mermaid)
// Uses the Playwright Chromium that the frontend E2E tests already install; no network access at render time.
import { createRequire } from "node:module";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { chromium } = createRequire(join(root, "frontend", "package.json"))("@playwright/test");
const mermaidJs = process.argv[2];
if (!mermaidJs) throw new Error("usage: node render_diagrams.mjs <mermaid.min.js>");
const arch = join(root, "docs", "architecture");
const out = join(arch, "img");
mkdirSync(out, { recursive: true });

const md = readFileSync(join(arch, "ARCHITECTURE.md"), "utf8");
const names = ["01_system_context", "02_layered_architecture", "03_deployment", "04_dfd_level0", "05_dfd_level1",
  "06_sequence_scan_to_verify", "07_state_finding", "08_state_remediation", "09_risk_computation", "10_er_core"];
const blocks = [...md.matchAll(/```mermaid\n([\s\S]*?)```/g)].map((m) => m[1]);
if (blocks.length !== names.length) throw new Error(`expected ${names.length} diagrams, found ${blocks.length}`);
const jobs = blocks.map((code, i) => ({ name: names[i], code }));
jobs.push({ name: "11_er_full", code: readFileSync(join(arch, "er_full.mmd"), "utf8") });

const browser = await chromium.launch();
const page = await browser.newPage({ deviceScaleFactor: 2, viewport: { width: 1600, height: 1200 } });
await page.setContent(`<!doctype html><html><body style="margin:0;background:#fff"><div id="c"></div></body></html>`);
await page.addScriptTag({ content: readFileSync(mermaidJs, "utf8") });
await page.evaluate(() => window.mermaid.initialize({
  startOnLoad: false, theme: "neutral", securityLevel: "strict", fontFamily: "Segoe UI, Arial, sans-serif",
  flowchart: { htmlLabels: true, curve: "basis" }, er: { layoutDirection: "TB" },
}));
let failed = 0;
for (const { name, code } of jobs) {
  let svg;
  try {
    svg = await page.evaluate(async ([id, src]) => {
      const { svg } = await window.mermaid.render(id, src);
      document.getElementById("c").innerHTML = svg;
      return svg;
    }, [`d${name.slice(0, 2)}`, code]);
  } catch (e) {
    failed += 1;
    console.error("FAILED", name, String(e.message).split(/\r?\n/).slice(0, 6).join(" | "));
    continue;
  }
  writeFileSync(join(out, `${name}.svg`), svg);
  const el = await page.$("#c svg");
  await el.screenshot({ path: join(out, `${name}.png`), omitBackground: false });
  console.log("rendered", name);
}
await browser.close();
process.exit(failed ? 1 : 0);
