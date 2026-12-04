// Admin "Test setup": runs the checks for the lab domain, sends one test
// message (outbound delivery is off in the lab, so it stays deferred) and
// shows its delivery row, without script errors or failed requests.
import { test, expect } from "@playwright/test";

test("admin test setup shows checks and the test message's delivery", async ({ page }) => {
  const errors = [];
  page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) errors.push(`console: ${message.text()}`);
  });
  page.on("response", (response) => {
    // Blocklist monitoring is not configured in the lab (no OUTBOUND_DNS_SERVER): 404 by design.
    if (response.status() >= 400 && !response.url().endsWith("/api/v1/admin/dnsbl")) {
      errors.push(`HTTP ${response.status()}: ${response.url()}`);
    }
  });
  await page.goto("/adm/");
  await page.fill("#adm-login-username", process.env.RMAIL_UI_ADMIN);
  await page.fill("#adm-login-password", process.env.RMAIL_UI_ADMIN_PASSWORD);
  await page.click("#adm-login-submit");
  // Let the dashboard finish loading before switching pages.
  await expect(page.locator(".adm-page .adm-tile").first()).toBeVisible();
  await page.goto("/adm/#/servers/dns");
  await expect(page.locator(".adm-page")).toContainText("records to publish");
  await page.getByRole("button", { name: "Test setup" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Send a test message to").fill("someone@example.com");
  await dialog.getByLabel("Sender").fill(process.env.RMAIL_UI_USER);
  await dialog.getByRole("button", { name: "Run test" }).click();
  // The checks connect to the lab's own listeners: slow on a busy runner.
  await expect(page.locator(".adm-page")).toContainText("TLS certificate", { timeout: 20_000 });
  await expect(page.locator(".adm-page")).toContainText("Test message", { timeout: 20_000 });
  // The lab has outbound delivery off: the poll reports the deferral.
  await expect(page.locator(".adm-page")).toContainText("outbound delivery is disabled", { timeout: 20_000 });
  expect(errors).toEqual([]);
});

test("admin doctor lists the server checks", async ({ page }) => {
  const failed = [];
  page.on("response", (response) => {
    if (response.url().endsWith("/api/v1/admin/doctor") && response.status() !== 200) failed.push(response.status());
  });
  await page.goto("/adm/");
  await page.fill("#adm-login-username", process.env.RMAIL_UI_ADMIN);
  await page.fill("#adm-login-password", process.env.RMAIL_UI_ADMIN_PASSWORD);
  await page.click("#adm-login-submit");
  await expect(page.locator(".adm-page .adm-tile").first()).toBeVisible();
  await page.getByRole("button", { name: "Run doctor" }).click();
  await expect(page.locator(".adm-page")).toContainText("Configuration", { timeout: 30_000 });
  await expect(page.locator(".adm-page")).toContainText("Queue");
  expect(failed).toEqual([]);
});
