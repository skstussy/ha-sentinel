import { test, expect } from "@playwright/test";
test("investigation dossier, draft edits, approval, mobile layout and privacy", async ({
  page: p,
}) => {
  p.on("pageerror", (e) => {
    throw e;
  });
  let attempts = 0;
  const now = Date.now();
  await p.route("**/api/dossier?*", async (route) =>
    route.fulfill({
      json: {
        network: [
          {
            at: now,
            expires: now + 3600000,
            service: "Reverse DNS",
            kind: "A",
            names: [{ name: "sample.example.org", status: "Confirmed" }],
          },
          {
            at: now - 86400000,
            service: "Reverse DNS",
            noPtr: true,
            names: [],
          },
          {
            at: now,
            expires: now + 3600000,
            service: "RDAP",
            registrant: "Test Registry",
            abuseContact: "abuse@example.org",
            owner: "NET-EXAMPLE",
          },
        ],
        history: [],
        reason: "",
        evidence: { total: 3, last: now, first: now - 1000 },
      },
    }),
  );
  await p.route("**/api/abuse/preview", async (route) => {
    const body = route.request().postDataJSON();
    await route.fulfill({
      json: {
        token: "fixture",
        expires: now + 300000,
        payload: {
          ip: body.ip,
          categories: "18",
          timestamp: new Date(now).toISOString(),
          comment: body.includeCount
            ? "3 failed web login attempts"
            : "Repeated failed web login attempts",
        },
      },
    });
  });
  await p.route("**/api/abuse/submit", async (route) => {
    attempts++;
    expect(route.request().postDataJSON()).toMatchObject({
      confirmed: true,
      token: "fixture",
    });
    await route.fulfill({ json: { status: "Submitted" } });
  });
  await p.goto("/");
  await p.getByTitle("Investigation Centre", { exact: true }).click();
  await p.getByRole("button", { name: "Intelligence", exact: true }).click();
  const tab = p.locator(".netCase");
  await expect(tab).toContainText("Test Registry");
  await expect(tab).toContainText("abuse@example.org");
  await expect(tab).toContainText("Hostname history changed");
  await tab.getByText(/Evidence timeline/).click();
  await expect(tab).toContainText("No PTR record");
  await tab.getByText("Prepare abuse report").click();
  const send = tab.getByText("Send to AbuseIPDB");
  await expect(send).toBeDisabled();
  await tab.getByText("Edit or cancel").click();
  await tab.getByLabel("Include count").uncheck();
  await tab.getByText("Prepare abuse report").click();
  await expect(tab.locator("pre")).toContainText("Repeated failed");
  await p.setViewportSize({ width: 360, height: 800 });
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  await tab.getByLabel(/I verified/).check();
  expect(attempts).toBe(0);
  await send.click();
  await expect(tab).toContainText("Submitted to AbuseIPDB.");
  expect(attempts).toBe(1);
  await p.getByTitle("Screenshot privacy").click();
  await expect(tab).toHaveCount(0);
  await expect(p.locator("body")).not.toContainText("abuse@example.org");
});
test("simulated sources have no submission path", async ({ page: p }) => {
  await p.goto("/");
  await p.getByTitle("Investigation Centre", { exact: true }).click();
  await p.getByRole("button", { name: "Intelligence", exact: true }).click();
  await expect(p.locator(".netCase")).toContainText("Reporting is disabled");
  await expect(p.getByText("Prepare abuse report")).toHaveCount(0);
});
