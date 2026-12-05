// Browser E2E against a running stack. Credentials only from the environment.
import { expect, test } from "@playwright/test";
import fs from "node:fs";

const EMAIL = process.env.IVMP_E2E_ANALYST_EMAIL || "analyst@ivmp.local";
const PASSWORD = process.env.IVMP_E2E_ANALYST_PASSWORD;
const SHOTS = process.env.IVMP_SCREENSHOT_DIR || "../docs/screenshots";

test.skip(!PASSWORD, "IVMP_E2E_ANALYST_PASSWORD not set");

test("analyst can use every dashboard page with live API data", async ({ page }) => {
  fs.mkdirSync(SHOTS, { recursive: true });
  const problems = [];
  page.on("console", (m) => { if (m.type() === "error") problems.push(`console: ${m.text()}`); });
  page.on("response", (r) => { if (r.url().includes("/api/") && r.status() >= 500) problems.push(`HTTP ${r.status()} ${r.url()}`); });
  const shot = (name) => page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true });

  await page.goto("/");
  await expect(page.getByRole("form", { name: "Sign in" })).toBeVisible();
  await shot("01_login");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill("wrong-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("Invalid email or password");
  problems.length = 0; // the 401 above is expected
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
  await expect(page.getByText("Organisation risk").first()).toBeVisible();
  await expect(page.getByText("CVE-2021-44228").first()).toBeVisible();
  await page.waitForTimeout(500);
  await shot("02_overview");

  await page.getByRole("link", { name: "Fix First" }).click();
  await expect(page.getByText("Listed in CISA KEV (known exploited)").first()).toBeVisible();
  await shot("03_fix_first");

  await page.getByRole("link", { name: "CVE-2021-44228" }).first().click();
  await expect(page.getByRole("heading", { name: "Score breakdown" })).toBeVisible();
  await expect(page.getByText("Known exploited – added 2021-12-10")).toBeVisible();
  await expect(page.getByText("MITRE ATT&CK techniques")).toBeVisible();
  await page.waitForTimeout(400);
  await shot("04_finding_detail_log4shell");

  await page.getByRole("link", { name: "Vulnerabilities" }).click();
  await expect(page.getByRole("heading", { name: "Vulnerabilities" })).toBeVisible();
  await page.getByLabel("Search (CVE, title, package, asset)").fill("urllib3");
  await page.getByRole("button", { name: "Apply" }).click();
  await expect(page.getByText("urllib3").first()).toBeVisible();
  // a model-scored CVE shows SHAP factors
  const model = page.locator("tbody tr").filter({ hasText: "urllib3" }).first().getByRole("link");
  await model.click();
  await expect(page.getByText("Why (SHAP")).toBeVisible();
  await page.waitForTimeout(400);
  await shot("05_finding_detail_shap");

  await page.getByRole("link", { name: "Assets" }).click();
  await page.getByRole("link", { name: "lab-app" }).first().click();
  await expect(page.getByText(/SBOM – cyclonedx/)).toBeVisible();
  await shot("06_asset_detail");

  await page.getByRole("link", { name: "Scans" }).click();
  await expect(page.getByText("trivy_fs_lab-app_v1.json").first()).toBeVisible();
  await shot("07_scans");

  await page.getByRole("link", { name: "Remediation" }).click();
  await expect(page.getByRole("heading", { name: "Remediation" })).toBeVisible();
  await page.locator("tbody input[type=checkbox]").first().check();
  await page.getByRole("button", { name: /What-if/ }).click();
  await expect(page.getByText(/Total open risk drops/)).toBeVisible();
  await shot("08_remediation_whatif");
  await page.locator("tbody a").first().click();
  await expect(page.getByRole("heading", { name: "Recommended action" })).toBeVisible();
  await page.getByRole("button", { name: "View approval-gated script text" }).click();
  await expect(page.getByText(/never executes this script/i)).toBeVisible();
  await shot("09_remediation_detail");

  for (const [link, heading, file] of [["SLA monitoring", "SLA monitoring", "10_sla"], ["Threat intelligence", "Threat intelligence", "11_intel"],
    ["ML model", "ML exploit-likelihood model", "12_ml_model"], ["Reports", "Reports & analytics", "13_reports"],
    ["Risk acceptance", "Risk acceptance", "14_risk_acceptance"]]) {
    await page.getByRole("link", { name: link, exact: true }).click();
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
    await page.waitForTimeout(700);
    await shot(file);
  }
  await expect(page.getByText("Nothing here.")).toBeVisible();

  await page.getByRole("link", { name: "Administration" }).click();
  await page.getByRole("link", { name: "Audit log" }).click();
  await page.getByRole("button", { name: "Verify chain" }).click();
  await expect(page.getByText(/Chain intact/)).toBeVisible();
  await shot("15_audit");
  await page.getByRole("link", { name: "Risk configuration" }).click();
  await expect(page.getByText(/w1…w5 sum = 1.00/)).toBeVisible();
  await shot("16_risk_config");

  expect(problems, problems.join("\n")).toEqual([]);
});

test("admin sees user & role management", async ({ page }) => {
  test.skip(!process.env.IVMP_BOOTSTRAP_ADMIN_PASSWORD, "admin password not set");
  await page.goto("/");
  await page.getByLabel("Email").fill(process.env.IVMP_BOOTSTRAP_ADMIN_EMAIL || "admin@ivmp.local");
  await page.getByLabel("Password").fill(process.env.IVMP_BOOTSTRAP_ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("link", { name: "Administration" }).click();
  await expect(page.getByText("analyst@ivmp.local")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/17_admin_users.png`, fullPage: true });
  await page.getByRole("link", { name: "System" }).click();
  await expect(page.getByText("Task Backend")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/18_admin_system.png`, fullPage: true });

  await page.getByRole("link", { name: /^Notifications/ }).click();
  await expect(page.getByText("External deliveries (e-mail, Slack)")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/19_notifications.png`, fullPage: true });

  // self-service MFA: setup shows a QR code + key; not enabled here (that would need a TOTP generator)
  await page.getByTitle("My account: password and MFA").click();
  await expect(page.getByText("Multi-factor authentication (TOTP)")).toBeVisible();
  await page.getByRole("button", { name: "Set up MFA" }).click();
  await expect(page.getByAltText("QR code for the authenticator app")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/20_account_mfa_setup.png`, fullPage: true });
});
