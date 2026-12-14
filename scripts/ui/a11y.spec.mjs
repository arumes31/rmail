// Keyboard accessibility: the app launcher reports its state, and Tab stays
// inside a modal dialog, whose close returns focus to its opener (WCAG 2.4.3, 4.1.2).
import { test, expect } from "@playwright/test";

test("webmail launcher state, dialog focus trap and focus return", async ({ page }) => {
  await page.goto("/web/");
  await page.getByLabel("Mailbox address").fill(process.env.RMAIL_UI_USER);
  await page.getByLabel("Password").fill(process.env.RMAIL_UI_PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator("#web-nav")).toContainText("Inbox");

  const launcher = page.locator('[data-action="app-launcher"]');
  await expect(launcher).toHaveAttribute("aria-expanded", "false");
  await launcher.click();
  await expect(launcher).toHaveAttribute("aria-expanded", "true");
  await expect(page.locator("#web-launcher a").first()).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(launcher).toHaveAttribute("aria-expanded", "false");
  await expect(launcher).toBeFocused();

  const opener = page.locator('[data-action="settings"]').first();
  await opener.focus();
  await page.keyboard.press("Enter");
  const dialog = page.locator("#web-settings");
  await expect(dialog).toBeVisible();
  for (let i = 0; i < 60; i += 1) {
    await page.keyboard.press(i % 2 ? "Shift+Tab" : "Tab");
    await page.keyboard.press("Tab");
    expect(await dialog.evaluate((node) => node.contains(document.activeElement))).toBe(true);
  }
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(opener).toBeFocused();
});

test("webmail dialog opened from Settings traps Tab and returns focus into Settings", async ({ page }) => {
  await page.goto("/web/");
  await page.getByLabel("Mailbox address").fill(process.env.RMAIL_UI_USER);
  await page.getByLabel("Password").fill(process.env.RMAIL_UI_PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator("#web-nav")).toContainText("Inbox");

  await page.locator('[data-action="settings"]').first().click();
  const settings = page.locator("#web-settings");
  await settings.getByRole("button", { name: "Inbox rules", exact: true }).click();
  await settings.getByRole("button", { name: "Add rule", exact: true }).click();
  const run = settings.getByRole("button", { name: "Run on Inbox now", exact: true });
  await run.focus();
  await page.keyboard.press("Enter");
  // The confirmation comes before Settings in the document but is on top.
  const confirm = page.locator("#web-dialog-host [aria-modal='true']");
  await expect(confirm).toBeVisible();
  for (let i = 0; i < 6; i += 1) {
    await page.keyboard.press(i % 3 ? "Tab" : "Shift+Tab");
    expect(await confirm.evaluate((node) => node.contains(document.activeElement))).toBe(true);
  }
  await page.keyboard.press("Escape");
  await expect(confirm).toBeHidden();
  await expect(settings).toBeVisible();
  await expect(run).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(settings).toBeHidden();
  await expect(page.locator('[data-action="settings"]').first()).toBeFocused();
});
