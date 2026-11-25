// Smoke tests: both UIs load, sign in and show their main view without
// script errors or CSP violations.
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
  return errors;
}

test("admin center signs in and shows the overview", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/adm/");
  await page.fill("#adm-login-username", process.env.RMAIL_UI_ADMIN);
  await page.fill("#adm-login-password", process.env.RMAIL_UI_ADMIN_PASSWORD);
  await page.click("#adm-login-submit");
  await expect(page.locator("#adm-login-form")).toBeHidden();
  await expect(page.getByRole("navigation").first()).toBeVisible();
  // The live event stream keeps a request open: wait for late errors instead.
  await page.waitForTimeout(2000);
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
  await page.locator('[data-action="compose"]').click();
  await expect(page.locator("#web-compose")).toBeVisible();
  await page.waitForTimeout(2000);
  expect(errors).toEqual([]);
});
