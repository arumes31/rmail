// Smoke tests: both UIs load, sign in and show their main view without
// script errors, CSP violations or failed requests.
import { test, expect } from "@playwright/test";

function watchErrors(page) {
  const errors = [];
  page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    // Failed requests are reported below with their URL.
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) {
      errors.push(`console: ${message.text()}`);
    }
  });
  page.on("response", (response) => {
    if (response.status() >= 400) errors.push(`HTTP ${response.status()}: ${response.url()}`);
  });
  page.on("requestfailed", (request) => {
    const reason = request.failure()?.errorText || "";
    // A closed event stream or a superseded fetch is cancelled on purpose.
    if (reason !== "net::ERR_ABORTED") errors.push(`request failed (${reason}): ${request.url()}`);
  });
  return errors;
}

test("admin center signs in and shows the overview", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/adm/");
  await page.fill("#adm-login-username", process.env.RMAIL_UI_ADMIN);
  await page.fill("#adm-login-password", process.env.RMAIL_UI_ADMIN_PASSWORD);
  await page.click("#adm-login-submit");
  await expect(page.locator("#adm-login-form")).toBeHidden();
  // The overview has loaded: its tiles are drawn and "Loading..." is gone.
  await expect(page.locator(".adm-page .adm-tile").first()).toBeVisible();
  await expect(page.locator(".adm-page > .adm-listempty")).toHaveCount(0);
  await expect(page.locator("#adm-footer-version")).not.toBeEmpty();
  expect(errors).toEqual([]);
});

test("webmail signs in, shows the inbox and opens compose", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/web/");
  await page.getByLabel("Mailbox address").fill(process.env.RMAIL_UI_USER);
  await page.getByLabel("Password").fill(process.env.RMAIL_UI_PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator("#web-signin")).toHaveCount(0);
  await expect(page.locator("#web-me-name")).not.toHaveText("Not signed in");
  // Folders and the (empty) inbox have loaded.
  await expect(page.locator("#web-nav")).toContainText("Inbox");
  await expect(page.locator("#web-list-empty")).toContainText("Nothing in this folder");
  await page.locator('[data-action="compose"]').click();
  await expect(page.locator("#web-compose")).toBeVisible();
  expect(errors).toEqual([]);
});
