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
test("manual jobs share persisted cache and budgets without writing events, case history or provider secrets", async (t) => {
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
  assert.deepEqual(s.reputation(address), []);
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
  assert.equal(
    (await b.intel(address, [provider], true)).diagnostics[provider],
    "Rate limited",
  );
  assert.equal(calls, 1);
  s.db.exec("UPDATE provider_cache SET observed=observed-7200000");
  configure(s, { cacheHours: 1 });
  assert.equal((await b.tools.evaluate(address)).history.length, 0);
  assert.equal(
    s.db.prepare("SELECT COUNT(*) n FROM provider_cache").get().n,
    0,
  );
  assert.equal(calls, 1);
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
