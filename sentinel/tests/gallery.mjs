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
const gallery = process.env.SENTINEL_PREVIEWS || "../docs";
mkdirSync(gallery, { recursive: true });
try {
  await page.goto("http://127.0.0.1:" + server.address().port);
  await page.locator(".metric").first().waitFor();
  const shot = async (name) => {
    await page.waitForTimeout(1000);
    await page.screenshot({ path: gallery + "/" + name + ".png" });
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
  if (process.env.SENTINEL_PREVIEWS) {
    await page.locator(".radarWrap").scrollIntoViewIfNeeded();
    await shot("radar");
    await page.getByTitle("Investigation Centre", { exact: true }).click();
    await shot("case");
    await page.getByTitle("System Health", { exact: true }).click();
    await shot("health");
    await page.getByTitle("Command Center", { exact: true }).click();
    await page.getByRole("button", { name: "Replay", exact: true }).click();
    await page.getByText("Explore & compare").click();
    await page.locator(".duo2").scrollIntoViewIfNeeded();
    await shot("explore");
  }
} finally {
  await browser.close();
  server.close();
  b.close();
}
