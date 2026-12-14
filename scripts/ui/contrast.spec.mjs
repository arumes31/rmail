// Non-text contrast (WCAG 1.4.11): the favorite star stays at 3:1 or better
// on plain and selected contact rows, in the light and the dark theme.
import { test, expect } from "@playwright/test";

test("contact favorite star keeps 3:1 contrast in both themes", async ({ page }) => {
  await page.goto("/web/");
  await page.getByLabel("Mailbox address").fill(process.env.RMAIL_UI_USER);
  await page.getByLabel("Password").fill(process.env.RMAIL_UI_PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator("#web-nav")).toContainText("Inbox");

  const ratios = await page.evaluate(() => {
    const luminance = (color) => {
      const [r, g, b] = color.match(/[\d.]+/g).slice(0, 3).map((v) => {
        const c = Number(v) / 255;
        return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const row = document.createElement("div");
    row.className = "web-ct__row";
    const star = document.createElement("button");
    star.className = "web-ct__star is-on";
    row.appendChild(star);
    document.body.appendChild(row);
    const out = {};
    for (const dark of [false, true]) {
      document.body.classList.toggle("is-dark", dark);
      for (const selected of [false, true]) {
        row.setAttribute("aria-selected", String(selected));
        // A plain row is transparent: it shows the surface behind it.
        row.style.background = selected ? "" : "var(--mt-surface)";
        const [a, b] = [getComputedStyle(star).color, getComputedStyle(row).backgroundColor].map(luminance);
        out[`${dark ? "dark" : "light"} ${selected ? "selected" : "plain"}`] = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      }
    }
    return out;
  });
  for (const [where, ratio] of Object.entries(ratios)) expect(ratio, where).toBeGreaterThanOrEqual(3);
});
