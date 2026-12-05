// Print an HTML file to A4 PDF with the Playwright Chromium used by the frontend E2E tests.
//   node scripts/print_pdf.mjs <input.html> <output.pdf>
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { chromium } = createRequire(join(root, "frontend", "package.json"))("@playwright/test");
const [input, output] = process.argv.slice(2);
if (!input || !output) throw new Error("usage: node print_pdf.mjs <input.html> <output.pdf>");

const browser = await chromium.launch();
const page = await browser.newPage();
await page.goto(pathToFileURL(resolve(input)).href, { waitUntil: "load" });
await page.pdf({
  path: output, format: "A4", printBackground: true, displayHeaderFooter: true,
  headerTemplate: "<span></span>",
  footerTemplate: '<div style="font-size:8px;width:100%;text-align:center;color:#666">IVMP – Final project report · page <span class="pageNumber"></span> / <span class="totalPages"></span></div>',
  margin: { top: "16mm", bottom: "18mm", left: "16mm", right: "16mm" },
});
await browser.close();
console.log("wrote", output);
