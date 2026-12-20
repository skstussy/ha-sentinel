import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "tests",
  testMatch: "**/*.spec.mjs",
  workers: 1,
  retries: 0,
  timeout: 30000,
  use: {
    baseURL: "http://127.0.0.1:18099",
    channel: process.env.BROWSER_CHANNEL || undefined,
    viewport: { width: 1440, height: 960 },
  },
  webServer: {
    command: "node server.mjs --demo",
    url: "http://127.0.0.1:18099",
    env: {
      PORT: "18099",
      HOST: "127.0.0.1",
      ADMIN_PASSWORD: "",
      SUPERVISOR_TOKEN: "",
    },
  },
});
