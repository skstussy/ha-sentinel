import { test, expect } from "@playwright/test";
// The live poll can still be inside a route handler at the last assertion.
test.afterEach(async ({ page }) => {
  await page.unrouteAll({ behavior: "wait" });
});
test.beforeEach(async ({ page }) => {
  page.on("pageerror", (e) => {
    throw e;
  });
  await page.goto("/");
  await expect(page.locator(".metric")).toHaveCount(5);
});
test("standalone authenticated empty state, private metadata and logout", async ({
  page: p,
}) => {
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { once } = await import("node:events");
  const { makeApp } = await import("../server.mjs");
  const dir = mkdtempSync(join(tmpdir(), "sentinel-browser-"));
  const env = {
    ADMIN_PASSWORD: "test-only-password-1234",
    INGEST_KEY: "z".repeat(32),
    DATA_DIR: dir,
  };
  const backend = await makeApp(env, []);
  const server = backend.app.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const base = "http://127.0.0.1:" + server.address().port;
    await p.goto(base);
    await p.getByPlaceholder("Administrator password").fill(env.ADMIN_PASSWORD);
    await p.getByText("Sign in").click();
    await expect(p.locator(".feed")).toContainText("Waiting for events");
    await expect(p.locator(".demo")).toHaveCount(0);
    const result = await p.request.post(base + "/ingest", {
      headers: { "X-Sentinel-Key": env.INGEST_KEY },
      data: { ip: "fd00::4", method: "Web login", user: "home" },
    });
    expect(result.status()).toBe(202);
    await p.getByTitle("Refresh data").click();
    await p.locator(".feed .event").first().click();
    await expect(p.locator(".panel")).toContainText("Unavailable");
    await expect(p.locator(".panel")).toContainText("fd00::4");
    await expect(p.getByText("Block IP")).toBeDisabled();
    await expect(p.getByText("Archive test")).toHaveCount(0);
    await p.keyboard.press("Escape");
    const simulated = backend.store.record({
      ip: "203.0.113.15",
      method: "Web login",
    });
    await p.getByTitle("Refresh data").click();
    await p.locator(".feed .event").filter({ hasText: simulated.ip }).click();
    await expect(p.locator(".panel")).toContainText(
      "reserved for documentation",
    );
    await expect(p.getByText("Refresh latest source intelligence")).toHaveCount(
      0,
    );
    await p.getByText("Archive test", { exact: true }).click();
    await p.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(p.locator(".panel")).toBeVisible();
    await p.getByText("Archive test", { exact: true }).click();
    await p.getByRole("button", { name: "Confirm", exact: true }).click();
    await expect(p.locator(".panel")).toHaveCount(0);
    await expect(p.locator(".feed")).not.toContainText(simulated.ip);
    await expect(p.locator(".feed")).toContainText("fd00::4");
    await p.locator("nav").getByText("Activity Log").click();
    await p.getByRole("button", { name: "Restore test" }).click();
    await p.getByRole("button", { name: "Confirm", exact: true }).click();
    await expect(p.getByText("Archived tests", { exact: true })).toHaveCount(0);
    await p.locator("nav").getByText("Overview").click();
    await expect(p.locator(".feed")).toContainText(simulated.ip);
    await p.locator("nav").getByText("IP Intelligence").click();
    const before = backend.store.sensors();
    await p.getByLabel("Test scenario").selectOption("1");
    await p.getByRole("button", { name: "Run simulation" }).click();
    await expect(p.locator(".lab .brief")).toContainText("8 retained attempts");
    await expect(p.locator(".lab .brief")).toContainText("Corroborated");
    await expect(p.locator(".lab .pin")).toHaveCount(1);
    await p.getByLabel("Test scenario").selectOption("2");
    await p.getByRole("button", { name: "Run simulation" }).click();
    await expect(p.locator(".lab .brief")).toContainText(
      "Conflicting evidence",
    );
    await p.getByText("Clear simulation").click();
    await expect(p.locator(".lab .brief")).toHaveCount(0);
    expect(backend.store.sensors()).toEqual(before);
    await p.locator("nav").getByText("Settings").click();
    await p.getByText("Sign out").click();
    await expect(p.getByText("Sign in")).toBeVisible();
  } finally {
    server.close();
    backend.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
test("provider buttons use saved settings and cache without recording failures", async ({
  page: p,
}) => {
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { once } = await import("node:events");
  const { makeApp } = await import("../server.mjs");
  const root = mkdtempSync(join(tmpdir(), "sentinel-providers-"));
  const env = {
    ADMIN_PASSWORD: "test-only-password-1234",
    DATA_DIR: root,
    ABUSEIPDB_KEY: "mock-only",
  };
  await p.locator("nav").getByText("Settings").click();
  const buttons = p.getByRole("button", { name: /^Test Provider/ });
  await expect(buttons).toHaveCount(13);
  await expect(p.locator(".providerRow button:enabled")).toHaveCount(0);
  const result = await p.request.post("/api/action", {
    headers: { "X-Sentinel": "1" },
    data: { action: "test-provider", provider: "AbuseIPDB" },
  });
  expect(result.status()).toBe(400);
  const app = await makeApp(env, []);
  const server = app.app.listen(0, "127.0.0.1");
  const realFetch = globalThis.fetch;
  let calls = 0;
  try {
    await once(server, "listening");
    globalThis.fetch = async (url) => {
      if (new URL(url).hostname !== "api.abuseipdb.com")
        throw Error("Unexpected host");
      calls++;
      return Response.json({ data: { abuseConfidenceScore: 0 } });
    };
    await p.goto("http://127.0.0.1:" + server.address().port);
    await p.getByPlaceholder("Administrator password").fill(env.ADMIN_PASSWORD);
    await p.getByText("Sign in").click();
    await p.locator("nav").getByText("Settings").click();
    const button = p.getByRole("button", { name: "Test Provider · AbuseIPDB" });
    const row = p.locator(".providerRow").filter({ has: button });
    await expect(button).toBeDisabled();
    await expect(p.getByLabel("Investigation mode")).toHaveValue("passive");
    await p.getByLabel("Investigation mode").selectOption("active");
    await p.getByLabel("Provider cache lifetime").fill("6");
    await p.getByRole("checkbox", { name: "AbuseIPDB", exact: true }).check();
    await expect(row).toContainText("Save changes before testing");
    await p.getByText("Save changes", { exact: true }).click();
    await expect(button).toBeEnabled();
    expect(app.store.config.cacheHours).toBe(6);
    await button.click();
    await expect(row).toContainText("Checked");
    await expect(p.locator(".rateSettings")).toContainText(
      "AbuseIPDB · 1 / 1000",
    );
    await p.setViewportSize({ width: 360, height: 780 });
    await button.click();
    await expect(row).toContainText("Cached");
    await expect(row).toContainText("No new request");
    await p.getByRole("button", { name: "Test all enabled providers" }).click();
    await expect(p.locator(".workTests")).toContainText(
      "1 reusable result · up to 0 external requests",
    );
    await p.getByRole("button", { name: "Run provider tests" }).click();
    await expect(p.locator(".workTests")).toContainText("AbuseIPDB · Cached");
    expect(calls).toBe(1);
    expect(await row.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await p.setViewportSize({ width: 1280, height: 860 });
    await p.getByTitle("IP Tools", { exact: true }).click();
    const { providerTestIP } = await import("../shared.mjs");
    await p.getByLabel("IP address to investigate").fill(providerTestIP);
    await p.getByRole("button", { name: "Run local tools" }).click();
    await expect(p.locator(".toolsPage")).toContainText("0% abuse confidence");
    expect(app.store.reputation(providerTestIP)).toEqual([]);
    await p.getByLabel("Check AbuseIPDB").check();
    p.once("dialog", (dialog) => dialog.accept());
    await p.getByText("Queue selected checks").click();
    await expect(p.locator(".toolsPage")).toContainText("AbuseIPDB · Cached");
    await expect(p.locator(".toolsPage")).toContainText("Cache expires");
    await expect(p.locator(".toolsPage")).toContainText("IP Tools · Saved");
    await p.getByRole("button", { name: "Open case file" }).click();
    const timeline = p.locator(".verdicts");
    await expect(timeline).toContainText("Reputation timeline · 1 check");
    await timeline.locator("summary").click();
    await expect(timeline).toContainText("IP Tools · Saved");
    await expect(timeline).toContainText("0% abuse confidence");
    app.store.db.exec("DELETE FROM provider_cache");
    await p.getByRole("button", { name: "Open IP Tools" }).click();
    await expect(p.locator(".toolsPage")).toContainText("IP Tools · Saved");
    await p.getByText("Manage saved verdicts").click();
    p.once("dialog", (dialog) => dialog.accept());
    await p.getByText("Clear saved verdicts for this IP").click();
    await expect(p.locator(".toolsPage")).toContainText(
      "No retained provider verdicts",
    );
    expect(app.store.reputation(providerTestIP)).toEqual([]);
    // Simulate an upgrade with reviewed sources and a newer cache observation.
    const now = Date.now();
    for (let i = 1; i <= 12; i++) {
      const source = "1.1.1." + i;
      app.store.db.prepare("INSERT INTO ban_reviews VALUES(?,?,?,?)").run(
        source,
        now - 60000,
        now - 40000,
        JSON.stringify({
          AbuseIPDB: { evidence: { at: now - 40000, abuse: 20 } },
        }),
      );
      app.store.db
        .prepare("INSERT INTO provider_cache VALUES(?,?,?,?,?)")
        .run(
          "AbuseIPDB",
          source,
          now - 10000,
          now + 300000,
          JSON.stringify({ abuse: 12, reports: 6 }),
        );
    }
    await p.getByTitle("Refresh data").click();
    await expect(p.locator(".toolsPage")).toContainText(
      "12 newer cached verdicts",
    );
    p.once("dialog", (dialog) => dialog.accept());
    await p.getByText("Save cached verdicts for reviewed bans").click();
    await expect(
      p.getByText("Save cached verdicts for reviewed bans"),
    ).toHaveCount(0);
    app.store.db.exec("DELETE FROM provider_cache");
    await p.locator("nav").getByText("Investigation Centre").click();
    await expect(p.locator(".caseList button")).toHaveCount(12);
    await timeline.locator("summary").click();
    await expect(timeline).toContainText("Recovered cache · Saved");
    await expect(timeline).toContainText("12% abuse confidence · 6 reports");
    expect(calls).toBe(1);
    expect(app.store.sensors().failed_logins).toBe(0);
    {
      const config = {
        ...app.store.config,
        reviewAuto: true,
        reviewServices: ["AbuseIPDB"],
      };
      expect(
        app.store.action({ action: "settings", config }, "test"),
      ).toBeUndefined();
      await p.getByTitle("Refresh data").click();
      await p.locator("nav").getByText("System Health").click();
      const panel = p.locator(".workActivity");
      await expect(panel).toContainText("Investigation activity");
      await expect(
        p.locator(".workGauge").filter({ hasText: "lookups avoided" }).first(),
      ).toContainText("cache hit rate");
      await panel.getByText("Pause reviews").click();
      await panel.getByText("Resume reviews").click();
      await expect(panel).toContainText("Pause reviews");
      await panel.getByText(/Manual investigation history/).click();
      await expect(panel).toContainText("1 cached");
      expect(calls).toBe(1);
    }
  } finally {
    globalThis.fetch = realFetch;
    server.close();
    app.close();
    rmSync(root, { recursive: true, force: true });
  }
});
test("bulk investigations, privacy, trends, filtered links and local comparison", async ({
  page: p,
}) => {
  const { mkdtempSync, rmSync, readFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { once } = await import("node:events");
  const { makeApp } = await import("../server.mjs");
  const dir = mkdtempSync(join(tmpdir(), "sentinel-batch-"));
  const env = {
    ADMIN_PASSWORD: "test-only-password-1234",
    DATA_DIR: dir,
    ABUSEIPDB_KEY: "fixture-only",
    IPINFO_TOKEN: "fixture-only",
  };
  const app = await makeApp(env, []),
    server = app.app.listen(0, "127.0.0.1");
  const original = globalThis.fetch;
  let calls = 0;
  try {
    await once(server, "listening");
    globalThis.fetch = async (url) => {
      calls++;
      if (new URL(url).hostname === "metrics.torproject.org") {
        const u = new URL(url);
        return new Response(
          "Result is negative We did not find IP address " +
            u.searchParams.get("ip") +
            " on or within a day of " +
            u.searchParams.get("timestamp") +
            ".",
        );
      }
      if (new URL(url).hostname === "api.ipinfo.io")
        return Response.json({
          anonymous: {
            is_vpn: true,
            is_proxy: false,
            is_relay: false,
            is_tor: true,
            name: "Sample service",
          },
          as: { asn: "AS64500", name: "Example Networks" },
        });
      if (new URL(url).hostname !== "api.abuseipdb.com")
        throw Error("Unexpected host");
      return Response.json({
        data: {
          abuseConfidenceScore: 64,
          totalReports: 112,
          isTor: false,
          usageType: "Mobile ISP",
        },
      });
    };
    const ips = ["1.1.1.1", "1.0.0.1"];
    for (const ip of ips) {
      app.store.record({
        ip,
        source: "Home Assistant log",
        agent: "Mobile test",
        asn: 64500,
        org: "Example Networks",
      });
      app.store.remember(ip, {
        AbuseIPDB: { at: Date.now() - 5 * 86400000, abuse: 32, reports: 12 },
      });
    }
    const at = Date.now() - 4 * 86400000;
    app.store.db
      .prepare("UPDATE events SET time=?,data=json_set(data,'$.time',?)")
      .run(at, at);
    const before = app.store.sensors();
    await p.goto("http://127.0.0.1:" + server.address().port);
    await p.getByPlaceholder("Administrator password").fill(env.ADMIN_PASSWORD);
    await p.getByText("Sign in").click();
    await p.locator("nav").getByText("Settings").click();
    await p.getByLabel("Investigation mode").selectOption("active");
    await p.getByLabel("Use IPinfo Plus").check();
    await p.getByRole("checkbox", { name: "ExoneraTor", exact: true }).check();
    await p.getByLabel("ProxyCheck · anonymous cache").fill("8");
    await p.getByLabel("Warn when evidence").fill("48");
    for (const name of ["IPinfo", "AbuseIPDB"])
      await p.getByRole("checkbox", { name, exact: true }).check();
    await p.getByText("Save changes", { exact: true }).click();
    await expect.poll(() => app.store.config.staleHours).toBe(48);
    await p.getByTitle("IP Tools", { exact: true }).click();
    const tools = p.locator(".toolsPage");
    await p.getByLabel("IP address to investigate").fill(ips[0]);
    await p.getByRole("button", { name: "Run local tools" }).click();
    await expect(tools).toContainText("Stale");
    await p.getByText(/Bulk investigation ·/).click();
    for (const name of [...ips, "Bulk · IPinfo", "Bulk · AbuseIPDB"])
      await p.getByRole("checkbox", { name, exact: true }).check();
    p.once("dialog", (d) => d.accept());
    await expect(p.locator(".bulkTools .workEstimate")).toContainText(
      "up to 4 external requests",
    );
    await p.getByText("Queue 2 sources").click();
    await expect(tools).toContainText("Batch · 2 of 2 finished", {
      timeout: 10000,
    });
    await expect(p.locator(".privacyMatrix")).toContainText("Disputed");
    await expect(tools).toContainText("Sample service");
    await expect(tools).toContainText("Device correlation");
    await expect(tools.locator(".verdictTrend")).toHaveCount(2);
    await expect(tools).toContainText("+32 pts");
    await p.getByRole("button", { name: "Provider · 1", exact: true }).click();
    await p.getByText("Compare two addresses").click();
    await p.getByLabel("Second IP address").fill(ips[1]);
    await p.getByText("Compare locally").click();
    await expect(tools.locator(".evidencePair>div")).toHaveCount(2);
    const [file] = await Promise.all([
      p.waitForEvent("download"),
      p.getByText("Redacted comparison report").click(),
    ]);
    const body = readFileSync(await file.path(), "utf8");
    expect(JSON.parse(body).sources).toHaveLength(2);
    expect(body).not.toMatch(
      /1\.1\.1\.1|1\.0\.0\.1|Example Networks|Sample service|Mobile test|64500|fixture-only/,
    );
    await p.setViewportSize({ width: 360, height: 790 });
    expect(
      await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
    ).toBeLessThanOrEqual(1);
    expect(app.store.config.proxyMinutes).toBe(8);
    await expect(p.getByText("Bulk · ExoneraTor")).toHaveCount(0);
    await expect(p.getByLabel("Search date (UTC)")).toHaveValue(
      new Date(at).toISOString().slice(0, 10),
    );
    expect(calls).toBe(4);
    p.once("dialog", (d) => d.accept());
    await p.getByText("Check ExoneraTor", { exact: true }).click();
    await expect(
      tools.locator(".evidenceLine").filter({ hasText: "ExoneraTor" }),
    ).toContainText("No relay found");
    await p.getByTitle("Screenshot privacy").click();
    await expect(tools).toHaveCount(0);
    expect(calls).toBe(5);
    expect(app.store.sensors()).toEqual(before);
  } finally {
    globalThis.fetch = original;
    server.close();
    app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
test("local IP investigation, diagnostics and private report", async ({
  page: p,
}) => {
  test.skip(!process.env.TEST_MMDB_DIR, "Public MaxMind test files required");
  const { mkdtempSync, rmSync, readFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { once } = await import("node:events");
  const { makeApp } = await import("../server.mjs");
  const root = mkdtempSync(join(tmpdir(), "sentinel-offline-"));
  const { writeFileSync } = await import("node:fs");
  const bans = join(root, "ip_bans.yaml");
  const contents =
    "89.160.20.128:\n  banned_at: 2025-02-01T01:02:03Z\n192.0.2.9: {}\n";
  writeFileSync(bans, contents);
  const env = {
    ADMIN_PASSWORD: "test-only-password-1234",
    DATA_DIR: root,
    HA_BAN_FILE: bans,
    GEOLITE_CITY: join(process.env.TEST_MMDB_DIR, "GeoIP2-City-Test.mmdb"),
    GEOLITE_ASN: join(process.env.TEST_MMDB_DIR, "GeoLite2-ASN-Test.mmdb"),
  };
  const app = await makeApp(env, []);
  const server = app.app.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const event = app.store.record({
      ip: "89.160.20.128",
      method: "Web login",
    });
    await p.goto("http://127.0.0.1:" + server.address().port);
    await p.getByPlaceholder("Administrator password").fill(env.ADMIN_PASSWORD);
    await p.getByText("Sign in").click();
    await p.locator("nav").getByText("Settings").click();
    await expect(p.locator(".localData")).toContainText("GeoLite2 City");
    const vt = p
      .locator(".rateSettings summary")
      .filter({ hasText: "VirusTotal" });
    await vt.click();
    const minute = p.getByLabel("VirusTotal per minute");
    await expect(minute).toHaveAttribute("max", "4");
    await minute.fill("2");
    await p.getByLabel("VirusTotal per day").fill("0");
    await p.getByText("Check databases", { exact: true }).click();
    await expect(p.locator(".localData")).toContainText("Last database check");
    await p.getByRole("checkbox", { name: "GeoLite2", exact: true }).check();
    await p.getByText("Save changes", { exact: true }).click();
    await expect.poll(() => app.store.config.providers).toEqual(["GeoLite2"]);
    await expect.poll(() => app.store.config.quotas.VirusTotal.minute).toBe(2);
    await expect(vt).toContainText("Paused");
    await p.getByRole("button", { name: "Test Provider · GeoLite2" }).click();
    await expect(p.locator(".providerStatus").first()).toContainText(
      /City .* · ASN /,
    );
    expect(app.store.sensors().failed_logins).toBe(1);
    await p.locator("nav").getByText("Overview").click();
    await p.getByText("Review existing bans").click();
    await expect(p.locator(".banReview")).toContainText("2 listed · 1 public");
    await expect(p.locator(".banReview")).toContainText("unknown time");
    await p.getByText("Import and investigate 1 IP", { exact: true }).click();
    await expect
      .poll(
        () =>
          app.store.db.prepare("SELECT count(*) n FROM ban_reviews").get().n,
      )
      .toBe(1);
    await p.getByTitle("Refresh data").click();
    await p
      .locator(".banReview summary")
      .filter({ hasText: "89.160.20.128" })
      .click();
    await expect(p.locator(".banEvidence")).toContainText("Linköping");
    await expect(p.locator(".banEvidence")).toContainText("AS29518");
    await p
      .getByText("Unban in Home Assistant")
      .filter({ visible: true })
      .click();
    await expect(p.locator(".unban[open]")).toContainText(
      "Restart Home Assistant",
    );
    const wizard = p.locator(".unban[open]");
    await expect(wizard.getByText("Record review")).toBeDisabled();
    await wizard.getByRole("checkbox").first().check();
    await wizard.getByRole("checkbox").last().check();
    await wizard.getByText("Record review").click();
    await expect(wizard).toContainText("No policy changed");
    await p.getByText("Replay on attack map").click();
    await expect(p.locator(".replayFocus")).toContainText("HA ban");
    await expect(p.locator(".replayFocus time")).toHaveAttribute(
      "datetime",
      "2025-02-01T01:02:03.000Z",
    );
    await expect(p.locator(".banPin.currentPin")).toHaveCount(1);
    await expect(p.locator(".replayFacts")).toContainText("AS29518");
    await p.getByTitle("Next record").click();
    await expect(p.locator(".replayFocus")).toContainText("Login attempt");
    await p.getByTitle("Previous record").click();
    await p.getByLabel("Replay source").selectOption("attempts");
    await expect(p.locator(".banPin")).toHaveCount(0);
    await expect(p.locator(".replayFocus")).toContainText("Login attempt");
    await p.getByLabel("Replay source").selectOption("bans");
    await expect(
      p.getByRole("button", { name: "Play", exact: true }),
    ).toBeDisabled();
    await p.getByTitle("Screenshot privacy").click();
    await expect(p.locator(".replay")).not.toContainText(event.ip);
    await expect(p.locator(".banPin")).not.toHaveAttribute(
      "aria-label",
      new RegExp(event.ip),
    );
    await p.getByTitle("Screenshot privacy").click();
    await p.getByText("View ban", { exact: true }).click();
    await expect(
      p.locator(".banReview details[open] .banEvidence"),
    ).toContainText("AS29518");
    await p.getByText("Compare device activity").click();
    await expect(p.locator(".sourceProfile")).toContainText("AS29518");
    await expect(p.locator(".sourceProfile")).toContainText("HA ban");
    await p.getByLabel("Known session IP").fill(event.ip);
    await expect(p.locator(".deviceCheck")).toContainText("Same IP");
    await p.getByLabel("Known session IP").fill("192.0.2.44");
    await expect(p.locator(".deviceCheck")).toContainText("Different IP");
    expect(readFileSync(bans, "utf8")).toBe(contents);
    expect(app.store.sensors().failed_logins).toBe(1);
    await p.locator("nav").getByText("Overview").click();
    await p.locator(".feed .event").first().click();
    await p
      .getByRole("button", { name: "Investigate IP", exact: true })
      .click();
    await expect(p.locator(".panel")).toContainText("Linköping");
    await expect(p.locator(".panel")).toContainText("29518");
    await p.getByText("Lookup diagnostics").click();
    await expect(p.locator(".diagnostics")).toContainText("Local");
    const downloaded = p.waitForEvent("download");
    await p
      .getByRole("button", { name: "Download report", exact: true })
      .click();
    const data = JSON.parse(
      readFileSync(await (await downloaded).path(), "utf8"),
    );
    expect(data.network.asn).toBe(29518);
    expect(data.selectedEvent).toBe(event.id);
    expect(data.evidence.label).toBe("Single source");
    expect(data.steps.length).toBeGreaterThan(0);
    expect(data.policy).toBeUndefined();
    expect(app.store.sensors().failed_logins).toBe(1);
  } finally {
    server.close();
    app.close();
    rmSync(root, { recursive: true, force: true });
  }
});
test("drill down, notes, confirmation, temporary block and rollback", async ({
  page: p,
}) => {
  await p.locator(".feed .event").first().click();
  const panel = p.locator(".panel");
  await expect(panel).toBeVisible();
  await expect(panel.locator(".pin")).toHaveCount(1);
  await panel.locator("textarea").fill("Reviewed by test");
  await panel.getByText("Save note").click();
  await expect(panel.getByText(/Reviewed by test/)).toBeVisible();
  await panel.getByText("Review", { exact: true }).click();
  await expect(panel.getByText(/Simulated · reviewed/)).toBeVisible();
  await panel.getByText("Block IP").click();
  await p.getByLabel("Block duration").selectOption("15");
  await p.getByRole("button", { name: "Confirm", exact: true }).click();
  await panel.getByText("Unblock").click();
  await p.getByRole("button", { name: "Confirm", exact: true }).click();
  await expect(panel.getByText("Block IP")).toBeVisible();
  const file = p.waitForEvent("download");
  await panel.getByTitle("Export incident").click();
  expect((await file).suggestedFilename()).toMatch(/incident/);
  await panel.getByText("View activity").click();
  await expect(p.locator("table tbody tr").first()).toBeVisible();
});
test("historical replay, pause, seek, dates and mobile layout", async ({
  page: p,
}) => {
  await p.getByTitle("Expand map").click();
  await p
    .getByRole("button", { name: "Historical replay", exact: true })
    .click();
  const slider = p.getByLabel("Replay position");
  await expect(slider).toHaveValue("1");
  await p.getByLabel("Replay speed").selectOption("4");
  await p.getByRole("button", { name: "Play", exact: true }).click();
  await expect(slider).not.toHaveValue("1");
  await p.getByRole("button", { name: "Pause", exact: true }).click();
  await p.getByLabel("Replay speed").selectOption("0");
  await p.getByRole("button", { name: "Play", exact: true }).click();
  await expect
    .poll(async () => Number(await slider.inputValue()))
    .toBeGreaterThan(10);
  await p.getByRole("button", { name: "Pause", exact: true }).click();
  await slider.press("End");
  await expect(
    p.getByRole("button", { name: "Replay", exact: true }),
  ).toBeVisible();
  await p.getByTitle("Restart replay").click();
  await expect(slider).toHaveValue("1");
  await p.getByLabel("Replay source").selectOption("bans");
  await expect(p.locator(".replay")).toContainText("No dated records");
  await p.getByText("All history", { exact: true }).click();
  const start = await p.locator(".period input").first().inputValue();
  await p.locator(".period input").last().fill(start);
  await expect(slider).toHaveValue("1");
  await p.getByText("View event", { exact: true }).click();
  await expect(p.locator(".panel")).toBeVisible();
  await p.keyboard.press("Escape");
  await p.setViewportSize({ width: 390, height: 844 });
  await expect(slider).toBeVisible();
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  await p.getByRole("button", { name: "Event map", exact: true }).click();
  await expect(p.getByLabel("Historical playback")).toBeVisible();
});
async function loadReviews(p, count = 12, amend = () => {}, extra = {}) {
  // Synthetic saved reviews isolate the dashboard from live HA and external services.
  const items = Array.from({ length: count }, (_, i) => ({
    ip: "192.0.2." + (i + 1),
    eligible: true,
    banned: Date.UTC(2025, 0, i + 1, 12),
    review: {
      GeoLite2: {
        status: "Local",
        evidence: {
          lat: 48,
          lon: i < 4 ? 0 : i < 8 ? 6 : 80,
          cc: "FR",
          city: "Test location",
          asn: 64500,
        },
      },
    },
  }));
  amend(items);
  await p.route("**/api/state?*", async (route) => {
    const response = await route.fetch();
    const state = await response.json();
    await route.fulfill({
      response,
      json: state.all
        ? { ...state, ...extra, demo: false, all: [], bans: { items } }
        : state,
    });
  });
  await p.reload();
  await p.getByTitle("Command Center", { exact: true }).click();
  await expect(p.locator(".commandMap")).toContainText("Reviewed HA bans");
  return items.map((item) => item.ip).reverse();
}
test("cached reviews populate both timelines and expose geography without provider actions", async ({
  page: p,
}) => {
  const at = Date.UTC(2025, 3, 10);
  const actions = [];
  p.on("request", (r) => {
    if (r.url().includes("/api/action")) actions.push(r.method());
  });
  await p.route("**/api/reputation?*", (route) => route.fulfill({ json: [] }));
  await p.route("**/api/source?*", (route) => route.fulfill({ json: [] }));
  await p.route("**/api/file?*", (route) => route.fulfill({ json: {} }));
  const ips = await loadReviews(p, 12, (items) =>
    items.forEach((b, i) => {
      b.review.AbuseIPDB = {
        status: "Cached",
        checked: at + 10000,
        evidence: {
          at,
          cc: i % 5 === 0 ? "CA" : "FR",
          reports: i,
          abuse: 0,
          networkType:
            i === 0 ? "Data Center/Web Hosting/Transit" : "Fixed Line ISP",
        },
      };
      if (i === 5 || i === 1)
        b.review.IPinfo = {
          status: "Cached",
          evidence: { at, vpn: true, proxy: false },
        };
    }),
  );
  await p.getByRole("button", { name: "Show all 12" }).click();
  const list = p.locator("#command-review-rows");
  await expect(list.locator(".geoBadge")).toHaveCount(3);
  await expect(list.locator(".networkSummary")).toHaveText([
    "VPN",
    "VPN",
    "Hosting",
  ]);
  await p.getByTitle("Screenshot privacy").click();
  await expect(list.locator(".geoBadge")).toHaveCount(0);
  await expect(list.locator(".networkSummary")).toHaveCount(0);
  await p.getByTitle("Screenshot privacy").click();
  await list.getByText(ips.at(-1) + " ·").click();
  const dialog = p.getByRole("dialog", { name: "Source inspection" });
  await expect(dialog.locator(".geoNotice")).toContainText(
    "GeoLite2 · France (FR) / AbuseIPDB · Canada (CA)",
  );
  await expect(dialog.locator(".networkRow")).toContainText(
    "Data Center/Web Hosting/Transit",
  );
  await expect(dialog.locator(".networkDetails")).toContainText(
    "VPN and Proxy · Unknown in saved evidence",
  );
  await expect(dialog.locator(".networkDetails")).not.toContainText(
    "VPN · Reported",
  );
  await dialog.getByText("Open case file").click();
  const cases = p.locator(".caseList button");
  await expect(cases).toHaveCount(12);
  await p.getByRole("button", { name: "Country conflicts · 3" }).click();
  await expect(cases).toHaveCount(3);
  await p.getByRole("button", { name: "Country conflicts · 3" }).click();
  const timeline = p.locator(".verdicts");
  await timeline
    .getByText("Reputation timeline · 1 check", { exact: true })
    .click();
  for (const ip of ips) {
    await cases
      .filter({
        hasText: new RegExp("^" + ip.replaceAll(".", "\\.") + "(?![0-9])"),
      })
      .click();
    await expect(p.locator(".caseGrid article h2")).toHaveText(ip);
    if (ip === ips.at(-6) || ip === ips.at(-2)) {
      const evidence = p.locator(".caseGrid article .networkDetails");
      await expect(evidence).toContainText("IPinfo");
      await expect(evidence).toContainText("VPN · Reported");
      await expect(evidence).toContainText("Proxy · No signal");
      await expect(evidence).not.toContainText("Unknown in saved evidence");
      await expect(timeline.locator("summary")).toHaveText(
        "Reputation timeline · 2 checks",
      );
      await timeline.locator("summary").click();
      await expect(timeline.locator(".evidenceLine")).toHaveCount(2);
      await expect(timeline).toContainText("VPN detected · No proxy signal");
      await expect(timeline).toContainText("0% abuse confidence");
      continue;
    }
    await expect(timeline.locator("summary")).toHaveText(
      "Reputation timeline · 1 check",
    );
  }
  await timeline.locator("summary").click();
  await expect(timeline.locator(".evidenceLine")).toHaveCount(1);
  await expect(timeline).toContainText("0% abuse confidence · 0 reports");
  await p.setViewportSize({ width: 390, height: 844 });
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  await p.getByText("Open IP workspace", { exact: true }).click();
  await expect(p.locator(".sourceProfile .geoNotice")).toContainText(
    "Country conflict",
  );
  await expect(p.locator(".sourceProfile")).toContainText(
    "0% abuse confidence · 0 reports",
  );
  await p.setViewportSize({ width: 1400, height: 900 });
  await p.locator("nav").getByText("Overview").click();
  await p.getByTitle("Expand map").click();
  await p
    .getByRole("button", { name: "Historical replay", exact: true })
    .click();
  const slider = p.getByLabel("Replay position");
  await expect(slider).toHaveAttribute("max", "12");
  await p.getByText("Explore & compare").click();
  await p
    .getByLabel("Replay geography")
    .selectOption({ label: "Country conflict" });
  await expect(slider).toHaveAttribute("max", "3");
  await expect(p.locator(".replay .geoNotice")).toContainText("Canada (CA)");
  await expect(p.locator(".replay .networkDetails")).toContainText(
    "Data Center/Web Hosting/Transit",
  );
  await slider.press("ArrowRight");
  await expect(p.locator(".replay .networkDetails")).toContainText(
    "VPN · Reported",
  );
  await p.getByLabel("Replay signals").selectOption("Hosting");
  await expect(slider).toHaveAttribute("max", "1");
  await expect(p.locator(".replay .networkDetails")).toContainText("Hosting");
  await p.getByLabel("Replay signals").selectOption("VPN");
  await expect(slider).toHaveAttribute("max", "1");
  await expect(p.locator(".replay .networkDetails")).toContainText(
    "VPN · Reported",
  );
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator(".replay .geoNotice")).toHaveCount(0);
  await expect(p.locator(".replay .networkDetails")).toHaveCount(0);
  await p.getByText("All history", { exact: true }).click();
  await expect(slider).toHaveAttribute("max", "12");
  expect(actions).toEqual([]);
});
test("history errors preserve saved evidence, case notes and source filters", async ({
  page: p,
}) => {
  const at = Date.UTC(2025, 3, 10);
  await p.route("**/api/reputation?*", (route) =>
    route.fulfill({ status: 503, json: { error: "Unavailable" } }),
  );
  await p.route("**/api/source?*", (route) => route.fulfill({ json: [] }));
  await p.route("**/api/file?*", (route) =>
    route.fulfill({
      json: {
        initial: { event: { observations: { Tor: { at, tor: false } } } },
      },
    }),
  );
  await loadReviews(p, 2, (items) => {
    items[0].review.AbuseIPDB = {
      checked: at,
      evidence: { abuse: 5, reports: 1, cc: "FR" },
    };
    items[1].review.IPinfo = { checked: at, evidence: { cc: "AU" } };
  });
  await p.getByTitle("Investigation Centre", { exact: true }).click();
  await p.locator(".caseList").getByText("192.0.2.1", { exact: false }).click();
  const article = p.locator(".caseGrid article");
  await expect(article.getByRole("alert")).toContainText(
    "Counts may be incomplete",
  );
  await article
    .getByText("Reputation timeline · 2 checks", { exact: true })
    .click();
  await expect(article.locator(".verdicts")).toContainText(
    "5% abuse confidence · 1 report",
  );
  await expect(article.locator(".verdicts")).toContainText("No Tor signal");
  const note = p.getByLabel("Investigation note");
  await note.fill("Draft decision");
  await p.getByRole("button", { name: "Country conflicts · 1" }).click();
  await expect(p.locator(".caseList button")).toHaveCount(1);
  await expect(note).toHaveValue("Draft decision");
});
test("recent ban reviews expand by ban time, mask and open the oldest IP", async ({
  page: p,
}) => {
  const expected = await loadReviews(p);
  const list = p.locator(".watchList");
  const rows = list.locator("#command-review-rows button");
  const toggle = list.getByRole("button", { name: "Show all 12" });
  await expect(list).toContainText("7 of 12 IPs");
  await expect(rows).toHaveCount(7);
  await toggle.press("Enter");
  await expect(list).toContainText("12 of 12 IPs");
  await expect(rows).toHaveCount(12);
  await expect(rows).toContainText(expected);
  const collapse = list.getByRole("button", { name: "Show fewer" });
  await expect(collapse).toHaveAttribute("aria-expanded", "true");
  await p.getByTitle("Screenshot privacy").click();
  await expect(list).not.toContainText("192.0.2.");
  await expect(rows.last()).toBeDisabled();
  await p.getByTitle("Screenshot privacy").click();
  await collapse.click();
  await expect(rows).toHaveCount(7);
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await p.setViewportSize({ width: 390, height: 844 });
  await toggle.click();
  await expect(rows).toHaveCount(12);
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  await rows.last().click();
  await p
    .getByRole("dialog", { name: "Source inspection" })
    .getByText("Open IP workspace")
    .click();
  await expect(p.locator(".sourceProfile code").first()).toHaveText(
    expected.at(-1),
  );
});
test("seven reviews fit without an expansion control", async ({ page: p }) => {
  await loadReviews(p, 7);
  await expect(p.locator("#command-review-rows button")).toHaveCount(7);
  await expect(p.locator(".watchList [aria-expanded]")).toHaveCount(0);
});
test("replay clusters pause, split, mask, seek and open a specific reviewed IP", async ({
  page: p,
}) => {
  await loadReviews(p);
  await p.getByText("Flat map", { exact: true }).click();
  await expect(p.locator(".commandMap .mapReadout")).toContainText(
    "12 IPs mapped",
  );
  await expect(p.locator(".commandMap .trail")).toHaveCount(0);
  await p.locator("nav").getByText("Overview").click();
  await p.getByTitle("Expand map").click();
  await p
    .getByRole("button", { name: "Historical replay", exact: true })
    .click();
  const slider = p.getByLabel("Replay position");
  await expect(slider).toHaveAttribute("max", "12");
  await slider.press("End");
  await expect(p.locator(".ipBadge text")).toHaveText(["4", "8"]);
  await p
    .getByRole("button", { name: /Zoom into cluster of 8 IPs/ })
    .press("Enter");
  await expect(p.locator(".clusterMember")).toHaveCount(8);
  await expect(p.locator(".clusterHead")).toContainText("8 records");
  await expect(p.locator(".ipBadge text")).toHaveText(["4", "4"]);
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator(".clusterPanel")).not.toContainText("192.0.2.");
  await expect(p.getByLabel("Search cluster")).toHaveCount(0);
  await expect(p.locator(".clusterAction").first()).toBeDisabled();
  await p.getByTitle("Screenshot privacy").click();
  await p.getByLabel("Search cluster").fill("192.0.2.5");
  await expect(p.locator(".clusterMember")).toHaveCount(1);
  await p.getByTitle("Show on timeline").click();
  await expect(slider).toHaveValue("5");
  await expect(p.locator(".clusterPanel")).toHaveCount(0);
  await expect(p.locator(".zoomValue")).toHaveText("1.0×");
  await p.getByLabel("Replay speed").selectOption("0.5");
  await p.getByRole("button", { name: "Play", exact: true }).click();
  await p.locator(".clusterPin").first().click();
  await expect(
    p.getByRole("button", { name: "Play", exact: true }),
  ).toBeVisible();
  await expect(p.locator(".clusterPanel")).toBeVisible();
  await p.getByTitle("Close cluster").press("Escape");
  await expect(p.locator(".clusterPanel")).toHaveCount(0);
  await slider.press("End");
  await expect(p.locator(".zoomValue")).toHaveText("1.0×");
  await p.getByRole("button", { name: /Zoom into cluster of 4 IPs/ }).click();
  await expect(p.locator(".clusterHead")).toContainText("Shared location");
  await p
    .locator(".clusterMember")
    .filter({ hasText: "192.0.2.11" })
    .getByText("View ban")
    .click();
  await expect(p.getByLabel("Find banned IP")).toHaveValue("192.0.2.11");
  await expect(p.locator(".banReview details[open]")).toContainText("AS64500");
});
test("overview and mobile globe clusters support reduced motion and keyboard controls", async ({
  page: p,
}) => {
  await p.emulateMedia({ reducedMotion: "reduce" });
  await p.locator(".clusterPin").first().press("Space");
  await expect(p.locator(".clusterPanel")).toBeVisible();
  await expect(p.locator(".clusterPanel")).toHaveCSS("animation-name", "none");
  await p.getByTitle("Close cluster").click();
  await p.getByTitle("Expand map").click();
  await p.getByLabel("Map style").selectOption("Globe");
  await p.setViewportSize({ width: 390, height: 844 });
  await p.locator(".clusterPin").first().click();
  await expect(p.locator(".clusterPanel")).toBeVisible();
  await expect(p.locator(".zoomValue")).not.toHaveText("1.0×");
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  const bounds = await p.locator(".mapSurface").boundingBox();
  expect(
    (await p.locator(".clusterPanel").boundingBox()).y,
  ).toBeGreaterThanOrEqual(bounds.y + bounds.height - 1);
  await p.getByTitle("Recenter map").click();
  await expect(p.locator(".clusterPanel")).toHaveCount(0);
  await expect(p.locator(".zoomValue")).toHaveText("1.0×");
});
test("command center rotates masked wall scenes and keeps live controls out of the display", async ({
  page: p,
}) => {
  await p.getByTitle("Command Center", { exact: true }).click();
  await expect(p.locator(".opsStat")).toHaveCount(5);
  await expect(p.locator(".commandMap .atmosphere")).toBeVisible();
  await p.getByRole("button", { name: "Stop rotation" }).click();
  await p.getByTitle("Country heatmap").click();
  await expect(p.locator(".heatCells circle").first()).toBeVisible();
  await p.getByLabel("Briefing date").selectOption("1");
  await expect(p.locator(".briefing")).toContainText("Full day");
  await p.getByRole("button", { name: "Wall display" }).click();
  const wall = p.locator(".wallDisplay");
  await expect(wall).toBeVisible();
  await expect(wall.locator(".home")).toHaveCount(0);
  await p.getByLabel("Display interval").selectOption("10");
  await expect(wall.locator(".trendCard")).toBeVisible({ timeout: 13000 });
  await p.getByTitle("Pause rotation").click();
  await p.getByTitle("Next display").click();
  await expect(wall.locator(".briefing")).toBeVisible();
  await expect(wall).not.toContainText(
    /203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|2001:db8/,
  );
  await p.getByRole("button", { name: "Exit display" }).click();
  await expect(wall).toHaveCount(0);
  await p.setViewportSize({ width: 390, height: 844 });
  await expect(p.locator(".commandMap")).toBeVisible();
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
});
test("network drill-down, private comparison, profile and event workspace links", async ({
  page: p,
}) => {
  await p.getByTitle("IP Intelligence", { exact: true }).click();
  await p.getByLabel("Group network activity").selectOption("prefix");
  await p.locator(".netLine>button").first().click();
  await p.locator(".netMembers button").first().click();
  await expect(p.locator(".sourceProfile")).toContainText("Reputation history");
  const address = await p.locator(".sourceProfile code").first().innerText();
  await p.getByLabel("Known session IP").fill(address);
  await expect(p.locator(".deviceCheck")).toContainText("Same IP");
  await p.getByLabel("Session time (optional)").fill("2020-01-01T10:00");
  await expect(p.locator(".deviceCheck")).toContainText("outside");
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator(".sourceProfile")).toHaveCount(0);
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.getByLabel("Known session IP")).toHaveValue("");
  await p.getByText("Latest event", { exact: true }).click();
  await p.getByRole("button", { name: "IP workspace", exact: true }).click();
  await expect(p.locator(".sourceProfile code").first()).toHaveText(address);
  await p.setViewportSize({ width: 390, height: 844 });
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
});
test("histogram, persistent bookmarks, heat and globe following", async ({
  page: p,
}) => {
  const enter = async () => {
    await p.getByTitle("Expand map").click();
    await p
      .getByRole("button", { name: "Historical replay", exact: true })
      .click();
  };
  await enter();
  await p.locator(".timeBuckets button:enabled").nth(1).click();
  const slider = p.getByLabel("Replay position");
  const index = await slider.inputValue();
  expect(Number(index)).toBeGreaterThan(1);
  await expect(p.locator(".timeBuckets strong").first()).toBeVisible();
  await p.getByText("☆ Bookmark", { exact: true }).click();
  await p.reload();
  await enter();
  await p.getByLabel("Replay bookmarks").selectOption({ index: 1 });
  await expect(slider).toHaveValue(index);
  await p.getByText("★ Remove bookmark", { exact: true }).click();
  await p.getByLabel("Map style").selectOption("Globe");
  await expect(p.getByText("Follow replay")).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await expect(p.locator(".currentPin")).toBeVisible();
  await p.getByTitle("Country heatmap").click();
  await expect(p.locator(".heatCells")).toBeVisible();
  await p.getByTitle("Next record").click();
  await expect(p.locator(".currentPin")).toBeVisible();
  await p.getByText("Follow replay").click();
  await expect(p.getByText("Follow replay")).toHaveAttribute(
    "aria-pressed",
    "false",
  );
});
test("map playback, zoom, marker, ranking, table filters and chart", async ({
  page: p,
}) => {
  await p.getByTitle("Expand map").click();
  await p.getByTitle("Country heatmap").click();
  await p.locator(".play").click();
  await expect(p.locator(".switch")).toHaveText("Go live");
  await p.locator(".switch").click();
  await p.getByTitle("Zoom in").click();
  await p.getByTitle("Recenter map").click();
  const cluster = p.locator(".clusterPin").first();
  const count = Number(await cluster.locator(".ipBadge text").textContent());
  expect(count).toBeGreaterThan(1);
  await cluster.click();
  await expect(p.locator(".clusterMember")).toHaveCount(count);
  await expect(p.locator(".zoomValue")).not.toHaveText("1.0×");
  const member = p.locator(".clusterMember").first();
  const ip = await member.locator("code").innerText();
  await p.getByLabel("Search cluster").fill(ip);
  await member.hover();
  await expect(p.locator(".linkedPin").first()).toBeVisible();
  await member.locator(".clusterAction").first().click();
  await expect(p.locator(".panel")).toContainText(ip);
  await expect(p.locator(".panel")).toBeVisible();
  await p.keyboard.press("Escape");
  await p.getByTitle("Overview", { exact: true }).click();
  await p.locator(".rank").first().click();
  await expect(p.getByLabel("Country", { exact: true })).not.toHaveValue("");
  await p.getByLabel("Severity", { exact: true }).selectOption("High");
  await p.getByText("Clear filters").click();
  await p.locator("th button").nth(1).click();
  await p.getByTitle("Next page").click();
  await p.getByPlaceholder("Search events…").fill("nowhereeeee");
  await expect(p.getByText("No matching events")).toBeVisible();
  await p.getByTitle("Overview", { exact: true }).click();
  await p.getByLabel("Time period").selectOption("1");
  await p.locator(".plot button").last().click();
  await expect(p.locator("h1")).toHaveText("Event History");
});
test("all navigation and saved settings, tablet and mobile layout", async ({
  page: p,
}) => {
  for (const label of ["Detection Rules", "Notifications", "Settings"]) {
    await p.locator("nav").getByText(label, { exact: true }).click();
    if (label === "Settings") await p.getByLabel("Latitude").fill("33");
    await p.getByText("Save changes").click();
    await expect(p.locator(".toast")).toHaveText("Saved · settings");
  }
  await p.locator("nav").getByText("Reports").click();
  await p.locator("nav").getByText("Settings").click();
  await expect(p.getByLabel("Latitude")).toHaveValue("33");
  await p.locator("nav").getByText("Overview").click();
  for (const width of [1024, 768, 390, 320]) {
    await p.setViewportSize({ width, height: 880 });
    expect(
      await p.evaluate(() => document.body.scrollWidth),
    ).toBeLessThanOrEqual(width);
  }
  for (const label of [
    "Live Monitor",
    "IP Intelligence",
    "Blocklist",
    "Detection Rules",
    "Notifications",
    "Reports",
    "Settings",
  ]) {
    await p.getByTitle("Menu").click();
    await p.locator("nav").getByText(label, { exact: true }).click();
    await expect(p.locator("h1")).toHaveText(label);
    expect(
      await p.evaluate(() => document.body.scrollWidth),
    ).toBeLessThanOrEqual(320);
  }
});

test("IP Tools local checks, address validation, privacy, mobile and redacted export", async ({
  page: p,
}) => {
  await p.getByTitle("IP Tools", { exact: true }).click();
  const address = p.getByLabel("IP address to investigate");
  const button = p.getByRole("button", { name: "Run local tools" });
  await address.fill("https://example.invalid");
  await expect(button).toBeDisabled();
  await address.fill("2001:db8::27");
  await button.click();
  const tools = p.locator(".toolsPage");
  await expect(tools).toContainText("2001:db8::/48");
  await expect(tools).toContainText("documentation");
  await expect(tools).not.toContainText("Queue selected checks");
  const [download] = await Promise.all([
    p.waitForEvent("download"),
    p.getByText("Redacted report", { exact: true }).click(),
  ]);
  const { readFile } = await import("node:fs/promises");
  const report = JSON.parse(await readFile(await download.path(), "utf8"));
  expect(report.attempts).toBe(0);
  expect(JSON.stringify(report)).not.toContain("2001:db8");
  await p.setViewportSize({ width: 360, height: 800 });
  await p.getByText("Re-evaluate locally").click();
  await expect(tools).toContainText("IPv6");
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator("body")).not.toContainText("2001:db8");
  await expect(address).toHaveCount(0);
  const denied = await p.request.post("/api/tools", {
    data: { ip: "192.0.2.1" },
  });
  expect(denied.status()).toBe(403);
});

test("anonymity votes and service names expand in the command view, case and replay", async ({
  page: p,
}) => {
  const at = Date.UTC(2025, 0, 1);
  await loadReviews(p, 1, ([item]) => {
    item.review.ProxyCheck = {
      evidence: { at, vpn: true, proxy: false, privacyService: "Example VPN" },
    };
    item.review["ipapi.is"] = { evidence: { at, vpn: true, proxy: true } };
  });
  const check = async (area) => {
    const score = area.locator(".signalScore");
    await expect(score.locator("summary")).toContainText("VPN · Confirmed");
    await expect(score.locator("summary")).toContainText("Proxy · Conflicting");
    await score.locator("summary").click();
    await expect(score.locator(".signalGrid")).toContainText("2 of 2 positive");
    await expect(area).toContainText("Example VPN");
  };
  await p.locator("#command-review-rows button").click();
  const dialog = p.getByRole("dialog", { name: "Source inspection" });
  await check(dialog);
  await dialog.getByText("Open case file").click();
  await check(p.locator(".caseGrid article"));
  await p.locator("nav").getByText("Overview").click();
  await p.getByTitle("Expand map").click();
  await p
    .getByRole("button", { name: "Historical replay", exact: true })
    .click();
  await check(p.locator(".replay"));
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator(".replay")).not.toContainText("Example VPN");
});

test("keyless feed settings, manual cooldown, offline investigation and mobile health", async ({
  page: p,
}) => {
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { once } = await import("node:events");
  const { makeApp } = await import("../server.mjs");
  const { providerTestIP } = await import("../shared.mjs");
  const dir = mkdtempSync(join(tmpdir(), "fixture-feed-"));
  const env = { ADMIN_PASSWORD: "test-only-password-1234", DATA_DIR: dir };
  const original = globalThis.fetch;
  const requests = [];
  let app, server;
  try {
    globalThis.fetch = async (url) => {
      requests.push(url);
      if (!url.includes("MISP/misp-warninglists"))
        throw Error("Unexpected host");
      const list = Array.from({ length: 8 }, (_, i) => "192.0.2." + i);
      if (url.includes("censys")) list.push(providerTestIP);
      return Response.json({ type: "cidr", version: 20261014, list });
    };
    app = await makeApp(env, []);
    server = app.app.listen(0, "127.0.0.1");
    await once(server, "listening");
    await p.goto("http://127.0.0.1:" + server.address().port);
    await p.getByPlaceholder("Administrator password").fill(env.ADMIN_PASSWORD);
    await p.getByText("Sign in").click();
    await p.locator("nav").getByText("Settings").click();
    await p.getByText("API keys and free plans").click();
    await expect(p.locator(".keyGuide a")).toHaveCount(7);
    await expect(p.locator(".keyGuide")).toContainText("proxy_key");
    await expect(
      p.getByLabel("Automatically recheck reviewed public bans"),
    ).not.toBeChecked();
    await expect(p.getByLabel("Commercial VPN server lists")).not.toBeChecked();
    await p.getByLabel("Addresses per 24h").fill("5");
    await p.getByLabel("MISP Warning Lists").check();
    await p.getByLabel("Automatically refresh selected feeds").uncheck();
    await p.getByLabel("Feed refresh interval").fill("36");
    await p.getByText("Save changes", { exact: true }).click();
    await expect.poll(() => app.store.config.feedHours).toBe(36);
    expect(app.store.config.reviewDaily).toBe(5);
    await p.getByTitle("System Health", { exact: true }).click();
    expect(requests).toEqual([]);
    const run = p.getByRole("button", { name: "Refresh due feeds" });
    await run.click();
    await expect(run).toBeDisabled();
    await p.getByTitle("Refresh data").click();
    await expect(p.locator(".feedBoard")).toContainText("MISP Censys · Ready");
    await expect(p.locator(".cacheStrip")).toContainText("No results yet");
    await p.getByRole("button", { name: "Cache and quota guide" }).click();
    await expect(p.locator(".guideDialog[open] details[open]")).toContainText(
      "Cached, fresh and outbound",
    );
    await p.keyboard.press("Escape");
    await p.setViewportSize({ width: 360, height: 760 });
    expect(
      await p
        .locator(".feedBoard")
        .evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
    ).toBe(true);
    await p.setViewportSize({ width: 1400, height: 900 });
    await p.getByTitle("IP Tools", { exact: true }).click();
    await p.getByLabel("IP address to investigate").fill(providerTestIP);
    await p.getByRole("button", { name: "Run local tools" }).click();
    await expect(p.locator(".threatEvidence")).toContainText(
      "Suspected automated scanning · Censys",
    );
    expect(requests.length).toBe(2);
    expect(requests.join()).not.toContain(providerTestIP);
    expect(app.store.sensors().failed_logins).toBe(0);
  } finally {
    globalThis.fetch = original;
    server?.close();
    app?.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("current intelligence in clusters, case filters and replay stays separate from historical events", async ({
  page: p,
}) => {
  const at = Date.UTC(2025, 1, 2),
    priorAt = at - 86400000;
  const info = {
    hits: [
      { feed: "MISP", operator: "Shodan", at },
      { feed: "DROP", at },
    ],
    changes: [{ feed: "IPsum", prior: 4, score: 0, at, priorAt }],
    coverage: 3,
    complete: 3,
  };
  await p.emulateMedia({ reducedMotion: "reduce" });
  await loadReviews(
    p,
    2,
    (items) => {
      items[1].review.ProxyCheck = { evidence: { at, vpn: true, proxy: true } };
    },
    {
      threats: { "192.0.2.1": info },
      feedHealth: { files: [{ id: "MISP Shodan" }] },
    },
  );
  const map = p.locator(".commandMap");
  await expect(map.locator(".intelRing")).toHaveCount(4);
  await expect(map.locator(".rotatingIntel")).toHaveCount(0);
  await map.getByTitle("Current intelligence overlays").click();
  await expect(map.locator(".intelRing")).toHaveCount(0);
  await p.locator("nav").getByText("Investigation Centre").click();
  await p.getByLabel("Local feed evidence").selectOption("changes");
  await expect(p.locator(".caseList button")).toHaveCount(1);
  await p.locator(".caseList button").click();
  await expect(p.locator(".threatEvidence")).toContainText(
    "IPsum · 4 → 0 lists",
  );
  await expect(p.locator(".threatEvidence")).toContainText("Shodan");
  await p.locator("nav").getByText("Overview").click();
  await p.getByTitle("Expand map").click();
  await p
    .getByRole("button", { name: "Historical replay", exact: true })
    .click();
  await expect(p.locator(".replay .intelRing").first()).toBeVisible();
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator(".replay .intelRing")).toHaveCount(0);
  await expect(p.locator(".replay")).not.toContainText("Shodan");
});

test("VPN disputes, evidence playback, related sources, reduced motion and privacy", async ({
  page: p,
}) => {
  const at = Date.now() - 5000;
  const { vpnProfile } = await import("../shared.mjs");
  const signals = {
    "ipapi.is": {
      vpn: true,
      vpnKind: "vpn_server",
      privacyService: "Example VPN",
      at,
    },
    ProxyCheck: { vpn: false, at: at + 1 },
    X4BNet: { vpn: false, at: at + 2 },
  };
  const profile = { ...vpnProfile(signals), abuse: 8, abuseAt: at };
  const profiles = Object.fromEntries(
    [1, 2, 3, 4].map((i) => ["192.0.2." + i, profile]),
  );
  const updates = [
    {
      ip: "192.0.2.1",
      name: "ProxyCheck",
      label: "VPN",
      at,
      from: "Detected",
      to: "Negative",
    },
  ];
  await loadReviews(
    p,
    12,
    (items) => {
      for (const b of items.slice(0, 4))
        for (const [name, evidence] of Object.entries(signals))
          b.review[name] = { evidence, checked: evidence.at, status: "Cached" };
    },
    {
      profiles,
      updates,
      feedHealth: {
        files: [
          { feed: "Commercial", usable: true, stale: false },
          { feed: "Commercial", usable: true, stale: true },
        ],
      },
      threats: {
        "192.0.2.1": { complete: 2, coverage: 2, hits: [], changes: [] },
      },
    },
  );
  await p.locator(".evChanges summary").click();
  await expect(p.locator(".evChanges")).toContainText("Detected → Negative");
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator(".evChanges")).toHaveCount(0);
  await p.getByTitle("Screenshot privacy").click();
  await p.getByRole("button", { name: "4 VPN disputes" }).click();
  await expect(p.locator(".caseList button")).toHaveCount(4);
  await expect(p.locator(".evHero")).toContainText("VPN disputed");
  await expect(p.locator(".evSignals")).toContainText("No range match");
  await expect(p.locator(".evSignals")).toContainText("1/2 current");
  await expect(p.locator(".evSignals")).toContainText("ipapi.is flagged a VPN");
  await p.getByRole("button", { name: "Explain VPN results" }).click();
  const guide = p.getByRole("dialog", { name: "Investigation guide" });
  await expect(guide).toContainText("At least one current source");
  await expect(guide).not.toContainText("192.0.2.");
  await p.keyboard.press("Escape");
  await expect(guide).toHaveCount(0);
  await expect(p.locator(".evGuide")).toContainText("Ownership unconfirmed");
  expect((await p.locator(".evRadar").boundingBox()).height).toBeGreaterThan(
    110,
  );
  await p.getByRole("button", { name: "Play checks" }).click();
  await expect(p.locator(".evFrame")).toContainText("HA ban");
  await p.getByRole("button", { name: "Pause checks" }).click();
  await p.getByLabel("Evidence checkpoint").press("End");
  await expect(p.locator(".evFrame")).toContainText("No range match");
  await p
    .locator(".evBranches")
    .getByText("192.0.2.2", { exact: true })
    .click();
  await expect(p.locator(".caseGrid article h2").first()).toContainText(
    "192.0.2.2",
  );
  await p.emulateMedia({ reducedMotion: "reduce" });
  await expect(p.locator(".evSweep")).toBeHidden();
  await p.setViewportSize({ width: 360, height: 780 });
  expect(
    await p.evaluate(() => document.documentElement.scrollWidth - innerWidth),
  ).toBeLessThanOrEqual(1);
  await p.setViewportSize({ width: 1440, height: 960 });
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.locator(".evCase")).toHaveCount(0);
});
test("page help offers searchable explanations without losing settings or exposing data", async ({
  page: p,
}) => {
  await p.getByRole("button", { name: "Help for Overview" }).click();
  const guide = p.getByRole("dialog");
  await expect(guide).toContainText("Start with the event");
  expect((await guide.boundingBox()).width).toBeGreaterThan(540);
  const search = guide.getByRole("searchbox");
  await search.fill("ASN");
  await expect(guide).toContainText("autonomous system");
  await search.fill("negative");
  await expect(guide).toContainText("X4BNet");
  await search.fill("no_such_term");
  await expect(guide).toContainText("No matching explanation");
  await guide.getByRole("button", { name: "Lists & cache" }).click();
  await expect(search).toHaveValue("");
  await expect(guide).toContainText("Separate local checks");
  await p.setViewportSize({ width: 360, height: 740 });
  await expect(guide.getByRole("button", { name: "Close help" })).toBeVisible();
  expect(
    await guide.evaluate((e) => e.scrollWidth - e.clientWidth),
  ).toBeLessThanOrEqual(1);
  await p.keyboard.press("Escape");
  await expect(
    p.getByRole("button", { name: "Help for Overview" }),
  ).toBeFocused();
  await p.setViewportSize({ width: 1440, height: 960 });
  await p.getByTitle("Settings", { exact: true }).click();
  await p.getByRole("button", { name: "How scheduling works" }).click();
  await expect(guide).toContainText("Active with nothing due");
  await guide.getByRole("button", { name: "Close help" }).click();
  await expect(p.getByText("Save changes", { exact: true })).toBeVisible();
});

test("guided setup, paged case comparison, evidence mode, saved selection and replay scope", async ({
  page: p,
}) => {
  await loadReviews(p, 27, (items) => {
    items[0].review.GeoLite2.evidence.org = "Example Test Operator";
    items[0].review.AbuseIPDB = {
      evidence: { at: Date.now(), networkType: "Mobile ISP", abuse: 18 },
    };
  });
  const nav = (name) =>
    p.locator("nav").getByText(name, { exact: true }).click();
  await nav("Overview");
  const guide = p.locator(".workStart");
  await guide.getByRole("button", { name: "Advanced", exact: true }).click();
  await guide.getByRole("button", { name: "Next step" }).click();
  await expect(guide).toContainText("Verify log forwarding");
  await nav("Investigation Centre");
  const cases = p.locator(".caseList button");
  await expect(cases).toHaveCount(25);
  const draft = p.getByLabel("Investigation note");
  await draft.fill("Example draft");
  await p.getByLabel("Filter case sources").fill("192.0.2.27");
  await expect(draft).toHaveValue("Example draft");
  await p.getByLabel("Filter case sources").fill("");
  await p.getByRole("button", { name: "Next page" }).click();
  await expect(cases).toHaveCount(2);
  await p.getByLabel("Filter case sources").fill("AS64500");
  await expect(cases).toHaveCount(25);
  await p.getByLabel("Filter case sources").fill("test operator");
  await expect(cases).toHaveCount(1);
  await cases.first().click();
  await p.getByRole("button", { name: "Advanced evidence" }).click();
  await expect(p.locator(".workReason")).toHaveCount(4);
  await p.getByLabel("Compare with another source").selectOption("192.0.2.2");
  await expect(p.locator(".workCompare section")).toHaveCount(2);
  await nav("Overview");
  await expect(guide).toContainText("Verify log forwarding");
  await nav("Investigation Centre");
  await expect(p.getByLabel("Filter case sources")).toHaveValue(
    "test operator",
  );
  await p.getByLabel("Filter case sources").fill("");
  await p.getByRole("button", { name: "Next case", exact: true }).click();
  await expect(p.locator(".caseGrid article h2").first()).toContainText(
    "192.0.2.2",
  );
  await p.setViewportSize({ width: 375, height: 812 });
  expect(
    await p.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    ),
  ).toBeLessThanOrEqual(1);
  await p.setViewportSize({ width: 1440, height: 960 });
  await nav("Attack Map");
  await p
    .getByRole("button", { name: "Historical replay", exact: true })
    .click();
  await p.getByRole("button", { name: "Current review", exact: true }).click();
  await p.getByRole("button", { name: "Highlight shared ASN" }).click();
  await expect(p.locator(".workChips")).toContainText(["", "AS64500"]);
  await p.getByTitle("Screenshot privacy").click();
  await expect(p.getByText("Highlight shared ASN")).toHaveCount(0);
});

test("historical Tor archive compares locally and requires explicit confirmation before any download", async ({
  page: p,
}) => {
  let requests = 0,
    downloads = 0;
  const checked = Date.now();
  await p.route("**/api/collector", async (route) => {
    const body = route.request().postDataJSON();
    requests++;
    expect(body.date).toBe("2025-01-01");
    if (body.download) {
      expect(body.confirmed).toBe(true);
      downloads++;
    }
    await route.fulfill({
      json: {
        date: body.date,
        checked: downloads ? checked : 0,
        match: downloads ? true : null,
        snapshots: downloads ? 30 : 0,
        next: downloads ? checked + 86400000 : 0,
      },
    });
  });
  await loadReviews(
    p,
    1,
    (items) => {
      items[0].ip = "8.8.8.8";
    },
    { collector: { phase: "Idle", archives: [] } },
  );
  await p.getByTitle("Investigation Centre", { exact: true }).click();
  await p.getByText(/Historical Tor exit archive · local comparison/).click();
  const download = p.getByRole("button", { name: "Download 2025-01 index" });
  await expect(download).toBeEnabled();
  expect(requests).toBe(1);
  expect(downloads).toBe(0);
  p.once("dialog", (d) => d.dismiss());
  await download.click();
  expect(downloads).toBe(0);
  p.once("dialog", (d) => d.accept());
  await download.click();
  await expect(p.locator(".revArchive")).toContainText(
    "Observed exit on this UTC day",
  );
  await expect(download).toBeDisabled();
  expect(downloads).toBe(1);
  await expect(p.locator(".revMatrix")).toContainText("At ban");
});
