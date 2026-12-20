import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";
test.beforeEach(async ({ page }) => {
  page.on("pageerror", (err) => {
    throw err;
  });
  await page.goto("/");
  await expect(page.locator(".health")).toBeVisible();
});
test("HA palette is the default and follows changing parent theme", async ({
  page: p,
}) => {
  // The standalone host intentionally forbids framing. Serve the same bundle with Ingress's same-origin embedding policy.
  await p.route("**/ingress-test", (r) =>
    r.fulfill({
      contentType: "text/html",
      headers: { "Content-Security-Policy": "frame-ancestors 'self'" },
      body: readFileSync("dist/index.html", "utf8"),
    }),
  );
  await p.route("**/frame-test", (r) =>
    r.fulfill({
      contentType: "text/html",
      body: '<home-assistant style="--primary-color:#ff8800;--primary-background-color:#f1f1f1;--card-background-color:white"></home-assistant><iframe src="/ingress-test"></iframe>',
    }),
  );
  await p.goto("/frame-test");
  const frame = p.frameLocator("iframe");
  await expect(frame.locator("html")).toHaveAttribute("data-theme", "ha");
  await expect(frame.locator("body")).toHaveCSS(
    "background-color",
    "rgb(241, 241, 241)",
  );
  await expect(frame.locator(".logo span")).toHaveCSS(
    "color",
    "rgb(255, 136, 0)",
  );
  await p
    .locator("home-assistant")
    .evaluate((el) => el.style.setProperty("--primary-color", "#7711aa"));
  await expect(frame.locator(".logo span")).toHaveCSS(
    "color",
    "rgb(119, 17, 170)",
  );
});
test("theme switching, device persistence, masking and layout presets", async ({
  page: p,
}) => {
  await expect(p.locator("body")).toHaveCSS("color", "rgb(23, 38, 52)");
  await p.locator("nav").getByText("Settings").click();
  for (const [name, id] of [
    ["Carbon", "carbon"],
    ["OLED Black", "oled"],
    ["Light", "light"],
    ["Midnight Sentinel", "midnight"],
  ]) {
    await p.getByText(name, { exact: true }).click();
    await expect(p.locator("html")).toHaveAttribute("data-theme", id);
  }
  await p.getByLabel("Reduce motion").check();
  await p.reload();
  await expect(p.locator("html")).toHaveAttribute("data-theme", "midnight");
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator(".address").first()).toHaveCSS("font-size", "0px");
  await expect(p.locator(".home")).toHaveCount(0);
  await p.getByTitle("Customize dashboard").click();
  await p.locator(".arrange").getByText("Live monitoring").click();
  await expect(p.locator(".widget")).toHaveCount(3);
  await p.getByTitle("Move down Attack map").click();
  await expect(p.locator(".widget").first().locator(".feed")).toBeVisible();
  await p.locator(".arrange").getByText("Overview").click();
  await p.getByLabel("Time period").selectOption("-2");
  await expect(p.locator("input[type=date]")).toHaveCount(2);
});
test("map, incident history, comparison, activity log and global search", async ({
  page: p,
}) => {
  await p.getByTitle("Expand map").click();
  await p.getByLabel("Map style").selectOption("Globe");
  await p.getByText("Day / night").click();
  await p.getByText("Country labels").click();
  await expect(p.locator(".pin text").first()).toBeVisible();
  await p.getByLabel("Map severity").selectOption("High");
  await p.getByLabel("Map status").selectOption("Unblocked");
  await p.getByLabel("Investigate country").selectOption({ index: 1 });
  await expect(p.locator("h1")).toHaveText("Event History");
  await p.locator("nav").getByText("Incidents").click();
  await p.locator(".case button").first().click();
  await p.getByPlaceholder("Assign investigator").fill("Reviewer");
  await p.getByLabel("Incident status").selectOption("Investigating");
  await p.getByPlaceholder("Investigation update").fill("Checked signals");
  await p.getByText("Update incident").click();
  await expect(p.locator(".caseForm")).toContainText("Checked signals");
  await p.locator("nav").getByText("Activity Log").click();
  await expect(p.locator(".log")).toContainText("Investigating");
  await p.locator("nav").getByText("IP Intelligence").click();
  await expect(p.getByLabel("Compare source 1")).toBeVisible();
  await p.getByTitle("Global search").click();
  await p.locator(".global input").fill("China");
  await p.locator(".global button").click();
  await expect(p.locator("tbody tr").first()).toContainText("China");
});
test("seven Lovelace cards render aggregates, missing states and untrusted labels as text", async ({
  page: p,
}) => {
  // Use a clean browser document without Sentinel's script policy to model a Lovelace view.
  await p.goto("about:blank");
  await p.addScriptTag({
    content: readFileSync(
      "../custom_components/ha_sentinel/www/cards.js",
      "utf8",
    ),
  });
  const rendered = await p.evaluate(() =>
    window.customCards.map(({ type }) => {
      const node = document.createElement(type);
      node.setConfig({});
      node.hass = { states: {} };
      const wait = node.shadowRoot.textContent.includes("Waiting");
      const attrs = {
        countries: [{ name: "<script>", n: 3, lon: 1, lat: 2 }],
        last: [{ time: 1000, type: "Failed", country: "UK", score: 20 }],
      };
      node.hass = {
        states: new Proxy(
          {},
          { get: () => ({ state: "4", attributes: attrs }) },
        ),
      };
      return (
        wait &&
        !!node.shadowRoot.querySelector("ha-card") &&
        !node.shadowRoot.querySelector("script")
      );
    }),
  );
  expect(rendered).toEqual(Array(7).fill(true));
});
test("notification deep link always waits for admin confirmation", async ({
  page: p,
}) => {
  const id = await p
    .locator(".feed .event")
    .first()
    .locator("code")
    .innerText();
  const response = await p.request.get("/api/state");
  const data = await response.json();
  const item = data.all.find((e) => e.ip === id);
  await p.goto("/?sentinel=" + item.id + "-block");
  await expect(
    p.getByRole("button", { name: "Confirm", exact: true }),
  ).toBeVisible();
  await p.getByText("Cancel", { exact: true }).click();
  await expect(p.getByText("Block IP")).toBeVisible();
});
