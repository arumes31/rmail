// README demo: a scripted webmail walkthrough recorded as 1920x1080 video.
// Run through scripts/record-demo.sh (device lab, synthetic data only).
import { test, expect } from "@playwright/test";

test.use({
  viewport: { width: 1920, height: 1080 },
  video: { mode: "on", size: { width: 1920, height: 1080 } },
  colorScheme: "light",
  // A still sign-in background keeps the GIF small.
  reducedMotion: "reduce",
});

// Playwright videos show no pointer: draw one that follows the mouse.
const CURSOR = `
  window.addEventListener("DOMContentLoaded", () => {
    const dot = document.createElement("div");
    dot.style.cssText = "position:fixed;z-index:2147483647;pointer-events:none;width:22px;height:22px;margin:-3px 0 0 -3px;" +
      "background:url(\\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M3 2l7 19 2.5-7.5L20 11z' fill='%23111' stroke='%23fff' stroke-width='1.5'/%3E%3C/svg%3E\\") no-repeat;left:-40px;top:-40px";
    document.body.appendChild(dot);
    addEventListener("mousemove", (e) => { dot.style.left = e.clientX + "px"; dot.style.top = e.clientY + "px"; }, true);
  });`;

const pause = (page, ms = 900) => page.waitForTimeout(ms);

// A demo step that fails is logged and skipped: the recording goes on.
async function step(name, body) {
  try {
    await body();
  } catch (error) {
    console.log(`demo step skipped: ${name}: ${error.message.split("\n")[0]}`);
    await page_.keyboard.press("Escape").catch(() => {});
  }
}
let page_;

// Glide to the element, then click it: the motion reads well in a GIF.
async function go(page, locator) {
  await locator.waitFor({ state: "visible", timeout: 10_000 });
  const box = await locator.boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 18 });
  await pause(page, 250);
  await locator.click();
}

async function type(page, locator, text) {
  await go(page, locator);
  await locator.pressSequentially(text, { delay: 45 });
}

test("webmail walkthrough", async ({ page }) => {
  test.setTimeout(480_000);
  page_ = page;
  await page.addInitScript(CURSOR);
  await page.goto("/web/");
  await pause(page);

  // Sign in.
  await type(page, page.getByLabel("Mailbox address"), process.env.RMAIL_UI_USER);
  await type(page, page.getByLabel("Password"), process.env.RMAIL_UI_PASSWORD);
  await go(page, page.getByRole("button", { name: "Sign in", exact: true }));
  await expect(page.locator("#web-nav")).toContainText("Inbox");
  await pause(page, 1500);

  // Read: open messages in the reading pane.
  const rows = page.locator("#web-messages [role='option']");
  await go(page, rows.nth(0));
  await pause(page, 2200);
  await go(page, rows.nth(2));
  await pause(page, 2000);

  // Reply, then send a new message to ourselves.
  await go(page, page.locator('[data-action="compose"]').first());
  const compose = page.locator("#web-compose");
  await expect(compose).toBeVisible();
  await type(page, compose.getByLabel("To", { exact: true }), process.env.RMAIL_UI_USER);
  await page.keyboard.press("Escape").catch(() => {});
  await type(page, compose.getByLabel("Subject"), "Demo: sent from the rmail webmail");
  await type(page, compose.getByLabel("Message body").first(), "Hi! This message goes out over SMTP and lands right back in the inbox.");
  await pause(page, 600);
  await go(page, compose.locator(".web-send"));
  await pause(page, 2500);
  // The new message arrives: open it.
  await expect(rows.filter({ hasText: "Demo: sent from the rmail webmail" }).first()).toBeVisible({ timeout: 30_000 });
  await go(page, rows.filter({ hasText: "Demo: sent from the rmail webmail" }).first());
  await pause(page, 2200);

  // Search.
  await step("search", async () => {
    const search = page.locator("#web-search");
    await type(page, search, "invoice");
    await page.keyboard.press("Enter");
    await pause(page, 2000);
    await go(page, page.locator('[data-action="clear-search"]'));
    await pause(page);
  });

  // Calendar: create an event.
  await step("calendar", async () => {
  await go(page, page.locator('[data-action="app-launcher"]'));
  await pause(page, 600);
  await go(page, page.locator('#web-launcher [data-action="calendar"]'));
  await pause(page, 1500);
  await go(page, page.getByRole("button", { name: "New event" }).first());
  const dialog = page.locator("[role='dialog'][aria-modal='true']").last();
  await type(page, dialog.getByPlaceholder("Add a title"), "Team standup");
  await type(page, dialog.getByPlaceholder("Room, address or call link"), "Room 2");
  await go(page, dialog.getByRole("button", { name: "Save" }));
  await pause(page, 1500);
  await go(page, page.locator('[data-cal-view="month"]'));
  await pause(page, 2000);
  await page.screenshot({ path: "/out/calendar.png" });
  });

  // Contacts: add one.
  await step("contacts", async () => {
  await go(page, page.locator('[data-action="app-launcher"]'));
  await go(page, page.locator('#web-launcher [data-action="people"]'));
  await pause(page, 1200);
  await go(page, page.getByRole("button", { name: "New contact" }).first());
  const editor = page.locator("form.web-ct__editor");
  await type(page, editor.locator("input").nth(0), "Ada");
  await type(page, editor.locator("input").nth(1), "Lovelace");
  await type(page, editor.getByPlaceholder("name@example.org").first(), "ada@lab.test");
  await go(page, editor.getByRole("button", { name: "Save" }));
  await pause(page, 1500);
  });

  // To Do: add tasks.
  await step("tasks", async () => {
  await go(page, page.locator('[data-action="app-launcher"]'));
  await go(page, page.locator('#web-launcher [data-action="tasks"]'));
  await pause(page, 1200);
  for (const task of ["Renew the TLS certificate", "Review the DMARC report"]) {
    await type(page, page.getByLabel("Add a task").first(), task);
    await page.keyboard.press("Enter");
    await pause(page, 700);
  }
  await pause(page, 1200);
  });

  // Settings, then back to the inbox in dark mode.
  await step("settings", async () => {
    await go(page, page.locator('[data-action="settings"]').first());
    await pause(page, 2000);
    await page.keyboard.press("Escape");
  });
  await page.emulateMedia({ colorScheme: "dark" });
  await go(page, page.locator('[data-action="app-launcher"]'));
  await go(page, page.locator("#web-launcher a").first());
  await expect(page.locator("#web-nav")).toContainText("Inbox");
  await go(page, rows.nth(0));
  await pause(page, 2500);
});
