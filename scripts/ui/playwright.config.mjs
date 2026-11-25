import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.mjs",
  timeout: 60_000,
  retries: 1,
  reporter: "list",
  use: {
    baseURL: process.env.RMAIL_UI_BASE,
    // The device lab uses a throwaway CA.
    ignoreHTTPSErrors: true,
    // Service workers ignore ignoreHTTPSErrors and fail on the lab CA.
    serviceWorkers: "block",
    trace: "off",
  },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
});
