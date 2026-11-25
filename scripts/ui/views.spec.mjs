// Every webmail view opens without script errors (the client is split into
// ES modules; a missing import or a load-order bug shows up here).
import { test, expect } from "@playwright/test";

test("webmail views: calendar, contacts, To Do, settings, back to mail", async ({ page }) => {
  const errors = [];
  page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) errors.push(`console: ${message.text()}`);
  });
  page.on("response", (response) => {
    if (response.status() >= 400) errors.push(`HTTP ${response.status()}: ${response.url()}`);
  });
  await page.goto("/web/");
  await page.getByLabel("Mailbox address").fill(process.env.RMAIL_UI_USER);
  await page.getByLabel("Password").fill(process.env.RMAIL_UI_PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator("#web-nav")).toContainText("Inbox");

  for (const action of ["calendar", "people", "tasks"]) {
    await page.locator('[data-action="app-launcher"]').click();
    await page.locator(`#web-launcher [data-action="${action}"]`).click();
    await expect(page.locator("#web-view")).toBeVisible();
    await expect(page.locator("#web-view")).not.toBeEmpty();
  }
  await page.locator('[data-action="settings"]').first().click();
  await expect(page.locator("#web-settings")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.goto("/web/");
  await expect(page.locator("#web-nav")).toContainText("Inbox");
  // Keyboard shortcut handled by the shell module: "n" opens compose.
  await page.locator("#web-messages").focus();
  await page.keyboard.press("n");
  await expect(page.locator("#web-compose")).toBeVisible();
  expect(errors).toEqual([]);
});
