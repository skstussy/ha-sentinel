import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { setTimeout as wait } from "node:timers/promises";
import { ipTools } from "../iptools.mjs";
import { database } from "../store.mjs";
import { intelligence } from "../intel.mjs";
import { requestBudget } from "../limits.mjs";
import { providerTestIP as address, day } from "../shared.mjs";
import { connect } from "../home.mjs";
import { geoDatabases } from "../geo.mjs";

const provider = "AbuseIPDB",
  request = { ip: address, confirmed: true, providers: [provider] };
function configure(s, overrides = {}) {
  const config = {
    ...s.config,
    osintMode: "active",
    providers: [provider],
    ...overrides,
  };
  assert.equal(s.action({ action: "settings", config }, "tester"), undefined);
}
function temporary(t, cleanup) {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-cache-"));
  t.after(() => {
    cleanup();
    rmSync(dir, { recursive: true, force: true });
  });
  return join(dir, "test.db");
}
async function settled(tools, id) {
  for (let i = 0; i < 100; i++) {
    const job = tools.list().find((j) => j.id === id);
    if (job?.end) return job;
    await wait(5);
  }
  assert.fail("Missing job completion");
}
const response = {
  data: {
    countryCode: "CA",
    abuseConfidenceScore: 0,
    totalReports: 4,
    isTor: false,
    usageType: "Data Center/Web Hosting/Transit",
    discard: "unused-field",
  },
};
function service(s, transport) {
  const budget = requestBudget(s.db, () => s.config.quotas);
  const intel = intelligence(
    { ABUSEIPDB_KEY: "fixture-only" },
    {},
    {},
    transport,
    { lookup: () => ({ cc: "FR", asn: 64500 }) },
    undefined,
    budget,
    s,
  );
  const tools = ipTools(s, intel, () => [], budget.usage);
  return { tools, budget, intel };
}
test("manual jobs persist only verdicts across restarts, cache expiry and retention without events or alerts", async (t) => {
  let s;
  const path = temporary(t, () => {
    if (s?.db.isOpen) s.db.close();
  });
  s = database(path);
  let calls = 0;
  const fetcher = async () => {
    calls++;
    return response;
  };
  const a = service(s, fetcher);
  let alerts = 0;
  s.observeVerdicts(() => alerts++);
  assert.equal(s.config.osintMode, "passive");
  assert.ok((await a.tools.run(request)).error);
  const quotas = structuredClone(s.config.quotas);
  quotas.AbuseIPDB.day = 1;
  configure(s, { providers: [provider, "GeoLite2"], quotas });
  const before = s.sensors([]);
  const local = await a.tools.evaluate(address);
  assert.equal(local.asn, 64500);
  assert.equal(calls, 0);
  for (const body of [
    null,
    { ip: "bad" },
    { ip: address, providers: [provider] },
    { ...request, force: true },
    { ...request, ip: "192.0.2.1" },
    { ...request, ip: "::1" },
    { ...request, providers: ["Tor"] },
    { ...request, providers: ["unknown"] },
  ]) {
    assert.ok((await a.tools.run(body)).error);
  }
  const { job } = await a.tools.run(request);
  assert.equal((await settled(a.tools, job)).status[provider], "Checked");
  const result = await a.tools.evaluate(address);
  assert.equal(result.analysis.evidence.label, "Conflicting evidence");
  assert.equal(result.history[0].score, 0);
  assert.equal(
    result.services.find((x) => x.name === provider).expires,
    result.history[0].at + day,
  );
  assert.deepEqual(result.analysis.flags, ["hosting"]);
  assert.equal(result.redacted.checks, 1);
  assert.ok(!JSON.stringify(result.redacted).includes(address));
  assert.deepEqual(s.sensors([]), before);
  assert.equal(alerts, 0);
  assert.deepEqual(s.reputation(address, false), []);
  assert.deepEqual(s.reputation(address), [
    {
      provider,
      at: result.history[0].at,
      origin: "IP Tools",
      abuse: 0,
      reports: 4,
      tor: false,
    },
  ]);
  assert.deepEqual(s.state({}).manualSources, [address]);
  assert.equal(result.history[0].origin, "IP Tools");
  assert.equal(result.hasManual, true);
  assert.equal(result.history.length, 1);
  assert.equal(s.hub.file(address), null);
  assert.doesNotMatch(
    s.db.prepare("SELECT data FROM provider_cache").get().data,
    /fixture-only|unused-field/,
  );
  a.tools.stop();
  s.db.close();
  s = database(path);
  const b = service(s, fetcher);
  const next = await b.tools.run(request);
  assert.equal((await settled(b.tools, next.job)).status[provider], "Cached");
  assert.equal(
    (await b.tools.evaluate(address)).history[0].at,
    result.history[0].at,
  );
  assert.equal(b.budget.usage()[provider].used.day, 1);
  assert.equal(s.reputation(address).length, 1);
  assert.equal(
    (await b.intel(address, [provider], true)).diagnostics[provider],
    "Rate limited",
  );
  assert.equal(calls, 1);
  s.db.exec("UPDATE provider_cache SET observed=observed-7200000");
  configure(s, { cacheHours: 1 });
  assert.deepEqual((await b.tools.evaluate(address)).history, result.history);
  assert.equal(
    s.db.prepare("SELECT COUNT(*) n FROM provider_cache").get().n,
    0,
  );
  assert.equal(calls, 1);
  s.db.exec("UPDATE manual_verdicts SET at=1");
  s.purge();
  assert.equal(s.reputation(address)[0].at, 1);
  assert.equal(
    s.action(
      {
        action: "case-file",
        ip: address,
        stage: "Investigating",
        note: "Review",
        reason: "",
        attachment: "",
        revision: 0,
      },
      "test",
    ),
    undefined,
  );
  const clear = { action: "clear-manual-history", ip: address };
  assert.ok(s.action(clear, "test"));
  assert.equal(s.reputation(address).length, 1);
  assert.equal(s.action({ ...clear, confirmed: true }, "test"), undefined);
  assert.equal(s.reputation(address).length, 0);
  assert.equal(s.hub.file(address).stage, "Investigating");
  assert.deepEqual(s.sensors([]), before);
});
test("legacy review recovery needs current confirmation and excludes service tests, expired cache and other metadata", async (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  const now = Date.now(),
    active = "1.1.1.1";
  function populate(a, at, expires) {
    s.db
      .prepare("INSERT INTO ban_reviews VALUES(?,?,?,?)")
      .run(a, now - 50000, now - 20000, "{}");
    s.db
      .prepare("INSERT INTO provider_cache VALUES(?,?,?,?,?)")
      .run(
        provider,
        a,
        at,
        expires,
        JSON.stringify({ abuse: 0, reports: 8, isp: "discard", vpn: true }),
      );
  }
  populate(active, now - 5000, now + 50000);
  populate(address, now - 5000, now + 50000);
  populate("1.0.0.1", now - 5000, now - 100);
  populate("9.9.9.9", now - 40000, now + 50000);
  populate("192.0.2.1", now - 5000, now + 50000);
  const batch = s.state({}).recoverable;
  assert.equal(batch.count, 1);
  const body = { action: "save-reviewed-cache", token: batch.token };
  assert.ok(s.action(body, "test"));
  assert.ok(s.action({ ...body, confirmed: true, token: "stale" }, "test"));
  assert.deepEqual(s.reputation(active), []);
  assert.equal(s.action({ ...body, confirmed: true }, "test"), undefined);
  assert.equal(s.state({}).recoverable, undefined);
  assert.deepEqual(s.state({}).manualSources, [active]);
  assert.deepEqual(s.reputation(active), [
    {
      provider,
      at: now - 5000,
      origin: "Recovered cache",
      reports: 8,
      abuse: 0,
    },
  ]);
  assert.equal(s.sensors().failed_logins, 0);
});
test("only explicit network verdicts enter the permanent timeline and cancelled jobs do not pin in-flight checks", async (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  configure(s);
  const at = Date.now();
  assert.equal(
    s.saveManual(address, "IPinfo", { at, vpn: "yes", org: "VPN" }),
    false,
  );
  assert.equal(
    s.saveManual(address, "IPinfo", {
      at,
      vpn: false,
      proxy: true,
      host: "discard",
    }),
    true,
  );
  assert.equal(s.saveManual("127.0.0.1", provider, { at, abuse: 10 }), false);
  let resolve;
  const tools = ipTools(s, async () => new Promise((r) => (resolve = r)));
  const { job } = await tools.run(request);
  await tools.run({ cancel: job });
  resolve({
    diagnostics: { [provider]: "Checked" },
    observations: { [provider]: { at, abuse: 10 } },
  });
  await wait(0);
  assert.deepEqual(s.reputation(address), [
    { provider: "IPinfo", at, vpn: false, proxy: true, origin: "IP Tools" },
  ]);
  const summary = await ipTools(s).evaluate(address);
  assert.equal(summary.history[0].label, "No VPN signal · Proxy detected");
  assert.equal(summary.history.length, 1);
});
test("local correlation matches retained HA logs, subnet, ASN and device labels with no external access", async (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  configure(s, { osintMode: "passive", providers: ["GeoLite2", provider] });
  const at = Date.now(),
    e = s.record({
      ip: address,
      agent: "Example",
      source: "Home Assistant log",
    });
  s.record({ ip: "192.0.2.2", source: "Home Assistant log" });
  s.record({ ip: "192.0.2.3", asn: 64500 });
  assert.equal(
    s.action(
      {
        action: "registry",
        kind: "Device",
        target: address,
        label: "Example label",
        days: 0,
        provider: "",
      },
      "test",
    ),
    undefined,
  );
  const review = {
    AbuseIPDB: { evidence: { at, abuse: 42, cc: "CA", tor: false } },
  };
  let calls = 0;
  const { intel } = service(s, async () => {
    calls++;
    return response;
  });
  const tools = ipTools(s, intel, () => [
    { ip: address, banned: e.time, review },
  ]);
  const r = await tools.evaluate(address);
  assert.deepEqual(
    [r.attempts, r.forwarded, r.nearBan, r.analysis.devices, r.relatedCount],
    [1, 1, 1, 1, 1],
  );
  assert.ok(r.related.some((x) => x.sameASN));
  assert.ok(
    (await tools.evaluate("192.0.2.2")).related.some((x) => x.sameRange),
  );
  assert.equal(r.history[0].score, 42);
  assert.doesNotMatch(
    JSON.stringify(r.redacted),
    /Example|8\.8\.|192\.0\.|64500/,
  );
  assert.equal(
    (await tools.run({ ip: "::ffff:192.0.2.1" })).result.kind,
    "documentation",
  );
  assert.equal(
    (await tools.run({ ip: "2001:db8::1" })).result.subnet,
    "2001:db8::/48",
  );
  assert.equal(
    (await intel(address, [provider], true)).diagnostics[provider],
    "Passive mode",
  );
  assert.equal(calls, 0);
});
test(
  "both licensed database editions read local flags without inventing negative results",
  { skip: !process.env.TEST_MMDB_DIR },
  async (t) => {
    for (const [envKey, edition] of [
      ["GEOIP_ANONYMOUS_IP", "GeoIP2-Anonymous-IP"],
      ["GEOIP_ANONYMOUS_PLUS", "GeoIP-Anonymous-Plus"],
    ]) {
      const health = {},
        dir = process.env.TEST_MMDB_DIR;
      const geo = await geoDatabases(
        { DATA_DIR: dir, [envKey]: join(dir, edition + "-Test.mmdb") },
        {},
        health,
        () => assert.fail("offline only"),
      );
      t.after(() => geo.stop());
      assert.ok(health["Network privacy"].includes(edition));
      const r = geo.lookup("81.2.69.142");
      assert.equal(r.privacySource, edition);
      for (const k of ["vpn", "tor", "cloud", "proxy", "residentialProxy"])
        assert.equal(r[k], true);
      assert.equal(geo.lookup("1.2.3.4").proxy, undefined);
      assert.equal(geo.lookup("89.160.20.128").vpn, undefined);
      assert.ok(geo.testFiles(address).includes(edition));
    }
  },
);
test("IPinfo API modes share quotas and cache by mode, disagreements and unknowns are preserved", async (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  const providers = ["GeoLite2", "IPinfo"];
  configure(s, { providers });
  const budget = requestBudget(s.db, () => s.config.quotas);
  let calls = 0;
  const intel = intelligence(
    { IPINFO_TOKEN: "fixture-only" },
    {},
    {},
    async (url, headers) => {
      assert.equal(headers.Authorization, "Bearer fixture-only");
      assert.ok(!url.includes("fixture-only"));
      calls++;
      return url.startsWith("https://api.ipinfo.io/lookup/")
        ? {
            geo: { country_code: "CA" },
            as: { asn: "AS64500" },
            anonymous: {
              name: "Example service",
              is_vpn: false,
              is_proxy: true,
              is_tor: "yes",
              is_relay: true,
            },
            is_hosting: true,
          }
        : { privacy: { vpn: true } };
    },
    { lookup: () => ({ vpn: true, privacySource: "GeoIP-Anonymous-Plus" }) },
    undefined,
    budget,
    s,
  );
  assert.equal((await intel(address, providers)).vpn, true);
  configure(s, { providers, ipinfoPlus: true });
  const r = await intel(address, providers);
  assert.equal(r.asn, "64500");
  assert.equal(r.observations.IPinfo.vpn, false);
  assert.equal(r.proxy, true);
  assert.equal(r.relay, true);
  assert.equal(r.tor, undefined);
  assert.ok(r.confidence.disagreement.includes("VPN"));
  assert.equal((await intel(address, providers)).diagnostics.IPinfo, "Cached");
  assert.equal(budget.usage().IPinfo.used.day, 2);
  assert.equal(calls, 2);
});
test("bulk jobs validate the entire selection, pause on a rolling budget, reuse cache and resume", async (t) => {
  const s = database(":memory:"),
    ips = [address, "1.1.1.1", "1.0.0.1"],
    body = { ips, providers: [provider], confirmed: true };
  const quotas = structuredClone(s.config.quotas);
  quotas.AbuseIPDB.minute = 2;
  configure(s, { quotas });
  let calls = 0;
  const { intel, budget } = service(s, async () => {
    calls++;
    return response;
  });
  const reviews = ips.map((ip) => ({ ip, review: {} }));
  const tools = ipTools(s, intel, () => reviews, budget.usage);
  t.after(() => {
    tools.stop();
    s.db.close();
  });
  assert.ok((await tools.run({ ...body, confirmed: false })).error);
  assert.ok((await tools.run({ ...body, ips: [address, "192.0.2.44"] })).error);
  assert.ok((await tools.run({ ...body, ips: [address, "9.9.9.9"] })).error);
  assert.ok((await tools.run({ ...body, ips: Array(25).fill(address) })).error);
  assert.equal(calls, 0);
  await intel(ips[2], [provider]);
  s.db.prepare("UPDATE provider_calls SET at=?").run(Date.now() - 59600);
  const batch = await tools.run({ ...body, ips: [...ips, address] });
  assert.equal(batch.jobs.length, 3);
  assert.equal(
    (await settled(tools, batch.jobs[2])).status[provider],
    "Cached",
  );
  assert.equal(
    tools.list().find((j) => j.ip === ips[1]).phase,
    "Waiting for quota",
  );
  assert.equal(calls, 2);
  assert.ok((await tools.run(body)).error);
  await wait(600);
  assert.equal(
    (await settled(tools, batch.jobs[1])).status[provider],
    "Checked",
  );
  assert.equal(calls, 3);
  assert.equal(budget.usage().AbuseIPDB.used.minute, 2);
  assert.equal(s.state({}).manualSources.length, 3);
  const second = await tools.run(body);
  for (const id of second.jobs)
    assert.equal((await settled(tools, id)).status[provider], "Cached");
  assert.equal(calls, 3);
  s.db.exec("DELETE FROM provider_cache");
  const last = await tools.run(body);
  await wait(20);
  assert.equal((await tools.run({ cancelBatch: last.batch })).ok, true);
  for (const id of last.jobs)
    assert.equal((await settled(tools, id)).phase, "Stopped");
  assert.equal(calls, 3);
  assert.equal(s.sensors().failed_logins, 0);
});
test("mobile clues require a client match plus a related address and omit identifying details from reports", async (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  const known = "1.1.1.1";
  s.record({
    ip: address,
    agent: "Mobile sample",
    source: "Home Assistant log",
    asn: 64500,
  });
  s.record({ ip: known, asn: 64500, org: "Example Networks" });
  assert.equal(
    s.action(
      {
        action: "registry",
        kind: "Device",
        target: known,
        label: "Test phone",
        agent: "Mobile sample",
        days: 0,
        provider: "",
      },
      "test",
    ),
    undefined,
  );
  const review = {
    AbuseIPDB: {
      evidence: {
        at: Date.now(),
        isp: "Example Networks",
        networkType: "Mobile ISP",
      },
    },
  };
  const tools = ipTools(s, null, () => [
    { ip: address, banned: Date.now(), review },
  ]);
  const r = await tools.evaluate(address);
  assert.equal(r.mobile, true);
  assert.equal(r.related[0].sameProvider, true);
  assert.deepEqual(r.deviceClues, [
    { label: "Test phone", exact: false, near: true, count: 1 },
  ]);
  assert.doesNotMatch(
    JSON.stringify(r.redacted),
    /Test phone|Mobile sample|Example Networks/,
  );
  s.db.exec("UPDATE registry SET agent='Different client'");
  assert.equal((await tools.evaluate(address)).deviceClues.length, 0);
});
test("queue stops remaining calls, rejects duplicates and rechecks mode before each provider", async (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  configure(s, { providers: [provider, "Tor"] });
  let release,
    calls = 0;
  const tools = ipTools(s, async () => {
    calls++;
    await new Promise((resolve) => (release = resolve));
    return { diagnostics: { AbuseIPDB: "Checked" } };
  });
  const both = { ...request, providers: [provider, "Tor"] };
  const first = await tools.run(both);
  assert.ok((await tools.run(both)).error);
  const second = await tools.run({ ...both, ip: "1.1.1.1" });
  assert.equal((await tools.run({ cancel: second.job })).ok, true);
  configure(s, { osintMode: "passive" });
  release();
  assert.equal((await settled(tools, first.job)).status.Tor, "Disabled");
  assert.equal((await settled(tools, second.job)).phase, "Stopped");
  assert.equal(calls, 1);
});
test("legacy provider opt-in survives upgrade and active monitoring reuses concurrent checks", async (t) => {
  let s, live;
  const path = temporary(t, () => {
    live?.stop();
    if (s?.db.isOpen) s.db.close();
  });
  s = database(path);
  const legacy = { ...s.config, providers: [provider] };
  delete legacy.osintMode;
  delete legacy.cacheHours;
  s.db.prepare("INSERT INTO config VALUES(1,?)").run(JSON.stringify(legacy));
  s.db.close();
  s = database(path);
  assert.equal(s.config.osintMode, "active");
  let calls = 0;
  t.mock.method(globalThis, "fetch", async (url) => {
    assert.equal(new URL(url).hostname, "api.abuseipdb.com");
    calls++;
    await wait(10);
    return Response.json(response);
  });
  live = await connect(s, {}, { ABUSEIPDB_KEY: "fixture-only" }, {});
  const source = { ip: address, source: "Home Assistant log" };
  live.receive(source);
  live.receive(source);
  for (let i = 0; i < 100 && !s.source(address)[0].assessment; i++)
    await wait(5);
  assert.equal(s.source(address).length, 2);
  assert.equal(s.source(address)[0].assessment.flags[0], "hosting");
  assert.equal(calls, 1);
  configure(s, { osintMode: "passive" });
  live.receive({ ...source, ip: "1.1.1.1" });
  await wait(30);
  assert.equal(calls, 1);
});

test("Tor shares one download across concurrent addresses and passive reads never extend expiry", async (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  configure(s, { providers: ["Tor"] });
  let calls = 0;
  const { intel, budget } = service(s, async () => {
    calls++;
    await wait(5);
    return address;
  });
  const [a, b] = await Promise.all(
    [address, "1.1.1.1"].map((ip) => intel(ip, ["Tor"])),
  );
  assert.equal(a.tor, true);
  assert.equal(b.tor, false);
  assert.equal(calls, 1);
  assert.equal(budget.usage().Tor.used.minute, 1);
  const cached = await intel(address, ["Tor"], false, true);
  assert.equal(cached.observations.Tor.at, a.observations.Tor.at);
  assert.equal(
    s.db.prepare("SELECT max(expires-observed) age FROM provider_cache").get()
      .age,
    3600000,
  );
});
test("remote cooldowns apply across queue, live and manually refreshed results", async (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  configure(s);
  let count = 0;
  const { intel, tools, budget } = service(
    s,
    async (url, headers, plain, observe) => {
      count++;
      observe(
        new Response(null, { status: 429, headers: { "Retry-After": "300" } }),
      );
      throw Error("HTTP 429");
    },
  );
  const { job } = await tools.run(request);
  assert.equal((await settled(tools, job)).status.AbuseIPDB, "Rate limited");
  assert.equal(
    (await intel(address, [provider], true)).diagnostics.AbuseIPDB,
    "Rate limited",
  );
  assert.ok(budget.usage().AbuseIPDB.until > Date.now());
  assert.equal(count, 1);
  assert.equal((await tools.evaluate(address)).history.length, 0);
});
