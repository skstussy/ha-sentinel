import { chromium } from "@playwright/test";
import { makeApp } from "../server.mjs";
import { once } from "node:events";
import { mkdirSync } from "node:fs";
const b = await makeApp({}, ["--demo"]);
if (!b.demo) throw Error("Simulation required");
const server = b.app.listen(0, "127.0.0.1");
await once(server, "listening");
const browser = await chromium.launch({
  channel: process.env.BROWSER_CHANNEL || undefined,
});
const page = await browser.newPage({
  viewport: { width: 1440, height: 1060 },
  timezoneId: "UTC",
  colorScheme: "light",
  locale: "en-GB",
});
mkdirSync("../docs", { recursive: true });
try {
  await page.goto("http://127.0.0.1:" + server.address().port);
  await page.locator(".metric").first().waitFor();
  const shot = async (name) => {
    await page.waitForTimeout(1000);
    await page.screenshot({ path: "../docs/" + name + ".png" });
  };
  await shot("overview");
  await page.getByTitle("Settings", { exact: true }).click();
  await page.getByText("Midnight Sentinel", { exact: true }).click();
  await page.getByTitle("Overview", { exact: true }).click();
  await shot("midnight");
  await page.setViewportSize({ width: 390, height: 890 });
  await shot("mobile");
  await page.setViewportSize({ width: 1440, height: 1060 });
  await page.getByTitle("Expand map").click();
  await page.getByLabel("Map style").selectOption("Globe");
  await page.getByText("Day / night").click();
  await shot("globe");
  await page.getByTitle("Command Center", { exact: true }).click();
  await page.locator(".atmosphere").waitFor();
  await shot("command");
} finally {
  await browser.close();
  server.close();
  b.close();
}
