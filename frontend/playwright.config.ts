import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  timeout: 120_000,
  expect: {
    timeout: 15_000,
  },
  use: {
    viewport: { width: 1366, height: 768 },
    headless: true,
    acceptDownloads: true,
  },
  reporter: [["list"]],
});
