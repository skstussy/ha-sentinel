import { test, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
test.afterEach(async ({ page }) => {
  await page.unrouteAll({ behavior: "wait" });
});
test.beforeEach(async ({ page: p }) => {
  p.on("pageerror", (e) => {
    throw e;
  });
  await p.goto("/");
  await expect(p.locator(".metric")).toHaveCount(5);
});
const nav = (p, name) => p.getByTitle(name, { exact: true }).click();
test("case history, device label, attachment, redacted PDF and privacy", async ({
  page: p,
}) => {
  await nav(p, "Investigation Centre");
  const first = await p.locator(".caseGrid article h2").innerText();
  await p.getByLabel("Case status").selectOption("Investigating");
  await p.getByLabel("Investigation note").fill("Confidential sample");
  await p.getByLabel("Attach plain text").setInputFiles({
    name: "sample.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("local attachment sample"),
  });
  await p.getByText("Save case").click();
  await expect(p.locator(".caseGrid article")).toContainText(
    "Confidential sample",
  );
  await p.getByText("Text attachment").click();
  await expect(p.getByText("local attachment sample")).toBeVisible();
  const [download] = await Promise.all([
    p.waitForEvent("download"),
    p.getByText("Redacted PDF").click(),
  ]);
  const pdf = (await readFile(await download.path())).toString();
  expect(pdf.startsWith("%PDF-1.4")).toBeTruthy();
  expect(pdf).toContain("Investigating");
  expect(pdf).not.toContain(first);
  expect(pdf).not.toMatch(/Confidential|attachment sample|sample.txt/);
  await p.getByLabel("Local label").fill("Fixture tablet");
  await p.getByText("Add entry").click();
  await expect(p.locator(".clues").first()).toContainText("Fixture tablet");
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator("body")).not.toContainText("Fixture tablet");
  await expect(p.locator("body")).not.toContainText("Confidential sample");
  await p.getByTitle("Screenshot privacy").click();
  await p.setViewportSize({ width: 360, height: 820 });
  await expect(p.getByText("Redacted PDF")).toBeVisible();
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
});
test("command layout, country filters, inspection and low resource controls", async ({
  page: p,
}) => {
  await nav(p, "Command Center");
  await expect(p.locator(".radarWrap")).toBeVisible();
  expect(
    (await p.locator(".radarWrap svg").boundingBox()).height,
  ).toBeGreaterThan(100);
  await p.getByLabel("Trend period").selectOption("168");
  await expect(p.locator(".compareBars>div")).toHaveCount(24);
  await p
    .locator(".studioCell")
    .filter({ has: p.getByRole("heading", { name: "Countries", exact: true }) })
    .locator("button.row2")
    .first()
    .click();
  await expect(p.getByText(/Clear country/)).toBeVisible();
  await p.locator("#command-review-rows button").first().click();
  await expect(p.getByRole("dialog")).toBeVisible();
  await p.keyboard.press("Escape");
  await p.getByText("Arrange widgets").click();
  await p.getByText("Hide Radar").click();
  await expect(p.locator(".radarWrap")).toHaveCount(0);
  await p.getByLabel("Full width Sources", { exact: true }).click();
  await p.getByLabel("Move up Sources", { exact: true }).click();
  await expect(p.locator(".studioCell").first()).toHaveClass(/spanBoth/);
  await p.reload();
  await nav(p, "Command Center");
  await expect(
    p.locator(".studioCell").first().locator(".watchList"),
  ).toBeVisible();
  await p.getByLabel("Command layout").selectOption("Tablet");
  await expect(p.locator(".radarWrap")).toBeVisible();
  await nav(p, "Settings");
  await p.getByLabel("Low resource mode").check();
  await nav(p, "Command Center");
  await expect(p.locator(".sweep2")).toHaveCount(0);
  await expect(p.getByText("Flat map", { exact: true })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
});
test("calendar, period comparison, filters, cinematic mode and annotated replay restore", async ({
  page: p,
}) => {
  const enter = async () => {
    await nav(p, "Command Center");
    await p.getByRole("button", { name: "Replay", exact: true }).click();
    await p.getByText("Explore & compare").click();
  };
  await enter();
  await expect(p.locator(".duo2 svg")).toHaveCount(2);
  expect(
    (await p.locator(".duo2 svg").first().boundingBox()).height,
  ).toBeGreaterThan(100);
  for (const k of ["country", "network", "provider", "risk"]) {
    const select = p.getByLabel("Replay " + k, { exact: true });
    await select.selectOption({ index: 1 });
    await expect(p.locator(".replayFocus")).toBeVisible();
    await select.selectOption({ index: 0 });
  }
  await p.locator(".calendar2 button:enabled").first().click();
  await p.getByLabel("Replay position").press("End");
  const original = await p
    .locator(".replayFocus time")
    .getAttribute("datetime");
  await p.getByLabel("Session annotation").fill("Synthetic point");
  await p.getByText("Save replay session").click();
  await p.reload();
  await enter();
  await p.getByText("Synthetic point").click();
  await expect(p.locator(".replayFocus time")).toHaveAttribute(
    "datetime",
    original,
  );
  await p.getByText("Remove session").click();
  await p.getByText("Cinema view").click();
  await expect(p.locator(".cinema2 .atlas")).toBeVisible();
  await p.getByText("Exit cinema").click();
  await expect(p.locator(".cinema2")).toHaveCount(0);
  await p.setViewportSize({ width: 390, height: 844 });
  await p.getByText("Explore & compare").click();
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
});
test("installed versions are honest about missing, stale or mismatched signals", async ({
  page: p,
}) => {
  await nav(p, "System Health");
  await expect(p.getByText("Snapshots disabled")).toBeVisible();
  for (const [version, age, expected] of [
    ["1.9.0", 0, "Version mismatch"],
    ["2.2.0", 180000, "No recent version signal"],
    ["2.2.0", 0, "Versions match"],
  ]) {
    await p.route("**/api/state?*", async (route) => {
      const response = await route.fetch(),
        json = await response.json();
      if (json.all) {
        json.config.companion = true;
        json.health.companionSeen = json.now - age;
        json.health.companionVersion = version;
      }
      await route.fulfill({ response, json });
    });
    await p.reload();
    await nav(p, "System Health");
    await expect(p.getByText(expected, { exact: false })).toBeVisible();
    await p.unroute("**/api/state?*");
  }
  await nav(p, "Notifications");
  await expect(p.getByLabel("Hide addresses on mobile alerts")).toBeChecked();
  await expect(p.getByText("Send delivery test")).toBeDisabled();
});

test("provider status, storage, case organizer, in-memory drafts and globe tour", async ({
  page: p,
}) => {
  await nav(p, "Command Center");
  await p.getByText("Investigation brief").click();
  await expect(p.getByText("Possible campaigns")).toBeVisible();
  await p
    .locator(".revStrip button")
    .filter({ hasText: "need attention" })
    .click();
  await expect(
    p.locator(".revProvider").filter({ hasText: "CollecTor" }),
  ).toContainText("On demand");
  await expect(
    p.locator(".revProvider").first().locator(".revBars span"),
  ).toHaveCount(7);
  await p.setViewportSize({ width: 390, height: 844 });
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  await p.setViewportSize({ width: 1440, height: 960 });
  await nav(p, "System Health");
  await expect(p.getByText("Verify forwarding")).toBeDisabled();
  await expect(p.getByText("Run maintenance")).toBeDisabled();
  await nav(p, "Investigation Centre");
  const note = p.getByLabel("Investigation note");
  await note.fill("Temporary demo draft");
  const cases = p.locator(".caseList button");
  const first = await p.locator(".caseGrid article h2").innerText();
  await cases.nth(1).click();
  await expect(note).toHaveValue("");
  await cases.filter({ hasText: first.trim() }).first().click();
  await expect(note).toHaveValue("Temporary demo draft");
  await p.getByText("Discard draft").click();
  await expect(note).toHaveValue("");
  await p.getByText(/Organize cases/).click();
  await p.locator(".revPick input").first().check();
  await p.getByLabel("Case tag").fill("demo tag");
  await p.getByRole("button", { name: "Add tag", exact: true }).click();
  await expect(cases.first()).toContainText("demo tag");
  await p.getByLabel("Filter case sources").fill("demo tag");
  await expect(cases).toHaveCount(1);
  await nav(p, "Command Center");
  await p.getByRole("button", { name: "Replay", exact: true }).click();
  await p.getByText("Globe tour", { exact: true }).click();
  await expect(p.locator(".replay .sphere")).toBeVisible();
  await expect(p.getByText("Activity heat")).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await p.getByText("Leave globe tour").click();
  await p.getByText("Review this source").click();
  await expect(p.locator(".caseGrid article h2")).toBeVisible();
});

test("response queue groups sources, saves a decision and respects privacy on mobile", async ({
  page: p,
}) => {
  await nav(p, "Response Centre");
  const root = p.locator(".rxWrap");
  await expect(root).toContainText("sources");
  await expect(root.locator(".rxEntry")).toHaveCount(8);
  const entries = await root
    .locator(".rxEntry span")
    .evaluateAll((rows) => rows.map((r) => r.firstChild.textContent));
  expect(new Set(entries).size).toBe(8);
  await root.getByLabel("Decision reason").fill("Verified test fixture");
  await root.getByText("Save decision").click();
  await expect(p.getByText("Decision saved")).toBeVisible();
  await root.getByRole("button", { name: "Decided", exact: true }).click();
  await expect(root.locator(".rxDecision")).toContainText("Event reviewed");
  await p.getByTitle("Screenshot privacy").click();
  await expect(root).not.toContainText(entries[0]);
  await expect(root.getByText("Investigate", { exact: true })).toHaveCount(0);
  await p.setViewportSize({ width: 360, height: 820 });
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
});
test("weekly report switches weeks and downloads only redacted aggregates", async ({
  page: p,
}) => {
  await nav(p, "Reports");
  const r = p.locator(".rxWeekly");
  await expect(r).toContainText("Recurring");
  await r.getByText("Previous 7 days").click();
  const [download] = await Promise.all([
    p.waitForEvent("download"),
    r.getByText("Redacted weekly PDF").click(),
  ]);
  const data = (await readFile(await download.path())).toString();
  expect(data).toContain("WEEKLY INTELLIGENCE");
  expect(data).not.toMatch(/\d+\.\d+\.\d+\.\d+|Verified test fixture|https?:/);
});
test("linked sources support keyboard navigation, narrow viewports and reduced motion", async ({
  page: p,
}) => {
  await p.emulateMedia({ reducedMotion: "reduce" });
  await nav(p, "Investigation Centre");
  const graph = p.locator(".rxOrbit");
  await expect(graph).toBeVisible();
  const node = graph.getByLabel("Inspect source 2", { exact: true });
  expect(
    (await graph.locator(":scope > svg").boundingBox()).height,
  ).toBeGreaterThan(100);
  await node.press("Enter");
  await expect(node).toHaveAttribute("data-active", "true");
  await expect(node.locator("line")).toHaveCSS("animation-name", "none");
  await p.setViewportSize({ width: 360, height: 820 });
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  await graph.getByText("Open linked case").click();
});

test("campaign groups protect identifiers, navigate to dossiers and replay on mobile", async ({
  page: p,
}) => {
  await nav(p, "Campaign Intelligence");
  await expect(p.locator(".ciGraph")).toBeVisible();
  const node = p.locator(".ciGraph button").nth(1);
  const ip = await node.getAttribute("title");
  expect(
    (await p.locator(".ciGraph>svg").boundingBox()).height,
  ).toBeGreaterThan(150);
  await node.click();
  await expect(p.locator(".ciFocus .ciDetail")).toContainText(ip);
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator(".ciGraph")).toHaveCount(0);
  await expect(p.locator("body")).not.toContainText(ip);
  await p.getByTitle("Screenshot privacy").click();
  await p
    .getByRole("button", { name: "Open investigation", exact: true })
    .click();
  await expect(p.locator(".ciCase")).toBeVisible();
  await p.locator(".ciCase").getByText("90 days", { exact: true }).click();
  await p.locator(".ciCase summary").first().click();
  await p.evaluate(() =>
    Object.defineProperty(globalThis, "LanguageModel", {
      value: undefined,
      configurable: true,
    }),
  );
  await p.getByText("Summarise on device", { exact: true }).click();
  await expect(p.locator(".ciCase")).toContainText("No ready on-device model");
  await p.evaluate(() =>
    Object.defineProperty(globalThis, "LanguageModel", {
      configurable: true,
      value: {
        availability: async () => "available",
        create: async () => ({
          prompt: async (input) => {
            globalThis.testPrompt = input;
            return "Fixture summary";
          },
          destroy() {},
        }),
      },
    }),
  );
  await p.getByText("Summarise on device", { exact: true }).click();
  await expect(p.locator(".ciCase")).toContainText("Fixture summary");
  expect(await p.evaluate(() => globalThis.testPrompt)).not.toContain(ip);
  await p.getByRole("button", { name: "Explore campaigns" }).click();
  await p.setViewportSize({ width: 360, height: 800 });
  await p.emulateMedia({ reducedMotion: "reduce" });
  await expect(p.locator(".ciGraph .ciActive")).toHaveCSS(
    "animation-name",
    "none",
  );
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  await p.getByRole("button", { name: "Replay group" }).click();
  await expect(p.locator(".replay .ciSummary")).toContainText("Campaign");
  await expect(p.locator(".replayFocus")).toBeVisible();
});
