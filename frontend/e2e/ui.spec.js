// Browser E2E against a running stack. Credentials only from the environment.
import { expect, test } from "@playwright/test";
import fs from "node:fs";

const EMAIL = process.env.IVMP_E2E_ANALYST_EMAIL || "analyst@ivmp.local";
const PASSWORD = process.env.IVMP_E2E_ANALYST_PASSWORD;
const SHOTS = process.env.IVMP_SCREENSHOT_DIR || "../docs/screenshots";
// sidebar entries live in the "Main" navigation landmark (the breadcrumb repeats the current page's name)
const sidebarOf = (page) => (name) => page.getByRole("navigation", { name: "Main" }).getByRole("link", { name, exact: true });

test.skip(!PASSWORD, "IVMP_E2E_ANALYST_PASSWORD not set");

test("analyst can use every dashboard page with live API data", async ({ page }) => {
  fs.mkdirSync(SHOTS, { recursive: true });
  const problems = [];
  page.on("console", (m) => { if (m.type() === "error") problems.push(`console: ${m.text()}`); });
  page.on("response", (r) => { if (r.url().includes("/api/") && r.status() >= 500) problems.push(`HTTP ${r.status()} ${r.url()}`); });
  const shot = (name) => page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true });
  const sidebar = sidebarOf(page);

  await page.goto("/");
  await expect(page.getByRole("form", { name: "Sign in" })).toBeVisible();
  await shot("01_login");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password", { exact: true }).fill("wrong-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("Invalid email or password");
  problems.length = 0; // the 401 above is expected
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
  await expect(page.getByText("Organisation risk").first()).toBeVisible();
  // the fix-first table lists real CVEs (which ones depends on how far the lab scenario has progressed)
  await expect(page.getByRole("link", { name: /^CVE-\d{4}-\d+$/ }).first()).toBeVisible();
  await page.waitForTimeout(500);
  await shot("02_overview");

  await sidebar("Risk Prioritisation").click();
  await expect(page.getByRole("heading", { name: "Risk prioritisation" })).toBeVisible();
  await shot("03_fix_first");

  // Log4Shell is open in the phase-1 data and verified-fixed after the rescan scenario: list all statuses
  await page.goto("/findings?search=CVE-2021-44228&status=all");
  await page.getByRole("link", { name: "CVE-2021-44228" }).first().click();
  await expect(page.getByRole("heading", { name: "Score breakdown" })).toBeVisible();
  await expect(page.getByText("Known exploited – added 2021-12-10")).toBeVisible();
  await expect(page.getByText("MITRE ATT&CK techniques")).toBeVisible();
  await page.waitForTimeout(400);
  await shot("04_finding_detail_log4shell");

  await sidebar("Vulnerabilities").click();
  await expect(page.getByRole("heading", { name: "Vulnerabilities", exact: true })).toBeVisible();
  await page.getByLabel("Search (CVE, title, package, asset)").fill("urllib3");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page.getByText("urllib3").first()).toBeVisible();
  // a model-scored CVE shows SHAP factors
  const model = page.locator("tbody tr").filter({ hasText: "urllib3" }).first().getByRole("link").first();
  await model.click();
  await expect(page.getByText("Why (SHAP")).toBeVisible();
  await page.waitForTimeout(400);
  await shot("05_finding_detail_shap");

  await sidebar("Asset Management").click();
  await page.getByRole("link", { name: "lab-app" }).first().click();
  await expect(page.getByText(/SBOM – cyclonedx/)).toBeVisible();
  await shot("06_asset_detail");

  await sidebar("Vulnerability Scanning").click();
  await expect(page.getByText("trivy_fs_lab-app_v1.json").first()).toBeVisible();
  await shot("07_scans");

  await sidebar("Recommendations").click();
  await expect(page.getByRole("heading", { name: "Remediation recommendations" })).toBeVisible();
  await page.locator("tbody input[type=checkbox]").first().check();
  await page.getByRole("button", { name: /What-if/ }).click();
  await expect(page.getByText(/Total open risk drops/)).toBeVisible();
  await shot("08_remediation_whatif");
  await page.locator("tbody a").first().click();
  await expect(page.getByRole("heading", { name: "Recommended action" })).toBeVisible();
  await page.getByRole("button", { name: "View approval-gated script text" }).click();
  await expect(page.getByText(/never executes this script/i)).toBeVisible();
  await shot("09_remediation_detail");

  for (const [link, heading, file] of [["SLA Monitoring", "SLA monitoring", "10_sla"], ["Threat Intelligence", "Threat intelligence", "11_intel"],
    ["ML Threat Analysis", "ML Threat Analysis", "12_ml_model"], ["Reports & Analytics", "Reports & analytics", "13_reports"],
    ["Risk Acceptance", "Risk acceptance", "14_risk_acceptance"]]) {
    await sidebar(link).click();
    await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
    await page.waitForTimeout(700);
    await shot(file);
  }
  await expect(page.getByText("Nothing here.")).toBeVisible();

  await sidebar("Audit Logs").click();
  await page.getByRole("button", { name: "Verify chain" }).click();
  await expect(page.getByText(/Chain intact/)).toBeVisible();
  await shot("15_audit");
  await page.getByRole("link", { name: "Risk configuration" }).click();
  await expect(page.getByText(/w1…w5 sum = 1.00/)).toBeVisible();
  await shot("16_risk_config");

  expect(problems, problems.join("\n")).toEqual([]);
});

test("admin sees user & role management", async ({ page }) => {
  const sidebar = sidebarOf(page);
  test.skip(!process.env.IVMP_BOOTSTRAP_ADMIN_PASSWORD, "admin password not set");
  await page.goto("/");
  await page.getByLabel("Email").fill(process.env.IVMP_BOOTSTRAP_ADMIN_EMAIL || "admin@ivmp.local");
  await page.getByLabel("Password", { exact: true }).fill(process.env.IVMP_BOOTSTRAP_ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await sidebar("User Management").click();
  await expect(page.getByText("analyst@ivmp.local", { exact: true })).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/17_admin_users.png`, fullPage: true });
  await page.getByRole("link", { name: "System", exact: true }).click();
  await expect(page.getByText("Task Backend")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/18_admin_system.png`, fullPage: true });

  await page.getByRole("button", { name: /^Notifications/ }).click();
  await page.getByRole("link", { name: "View all notifications" }).click();
  await expect(page.getByText("External deliveries (e-mail, Slack)")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/19_notifications.png`, fullPage: true });

  // self-service MFA: setup shows a QR code + key; not enabled here (that would need a TOTP generator)
  await page.getByRole("button", { name: "User menu" }).click();
  await page.getByTitle("My account: password and MFA").click();
  await expect(page.getByText("Multi-factor authentication (TOTP)")).toBeVisible();
  await page.getByRole("button", { name: "Set up MFA" }).click();
  await expect(page.getByAltText("QR code for the authenticator app")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/20_account_mfa_setup.png`, fullPage: true });
});
