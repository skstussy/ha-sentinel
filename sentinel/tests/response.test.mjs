import test from "node:test";
import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import { database } from "../store.mjs";
import { networks } from "../security.mjs";
import {
  day,
  providerTestIP as address,
  utcDay,
  vpnProfile,
} from "../shared.mjs";
import { snapshotName } from "../archive-worker.mjs";
import { requestBudget } from "../limits.mjs";
import { geoDatabases } from "../geo.mjs";
import { collector } from "../collector.mjs";
import { weekly, streamLog } from "../response.mjs";

function setup(t, options) {
  const s = database(":memory:", options);
  t.after(() => s.db.close());
  return s;
}
test("exit archive names normalize only the documented suffix and validate calendar dates", () => {
  const name = "2025-10-03-07-54-00";
  for (const suffix of ["", "-exit-list"])
    assert.equal(snapshotName("dir/" + name + suffix, "2025-10"), name);
  for (const n of [
    name + "-extra",
    name + "-exit-list-exit-list",
    "2025-10-32-00-00-00",
    "2025-10-03-25-12-11",
    "2025-09-23-00-00-00",
  ])
    assert.equal(snapshotName(n, "2025-10"), null);
});
test("automatic archives are opt-in, use monthly requests and preserve misses and coverage across restarts", async (t) => {
  const s = setup(t),
    now = Date.now(),
    date = utcDay(now - 5 * day),
    month = date.slice(0, 7);
  const reviews = {
    state: () => ({
      items: [address, "1.1.1.1"].map((ip) => ({
        ip,
        banned: Date.parse(date),
        review: {},
      })),
    }),
  };
  let calls = 0;
  const open = () =>
    collector(
      s,
      reviews,
      requestBudget(s.db, () => s.config.quotas),
      async (url) => {
        assert.ok(url.endsWith("exit-list-" + month + ".tar.xz"));
        calls++;
        return new Response("fake");
      },
      () => now,
      async () => ({ snapshots: 1, days: [[date, [address]]] }),
    );
  let a = open();
  a.tick();
  assert.equal(calls, 0);
  const limits = structuredClone(s.config.quotas);
  limits.CollecTor.day = 0;
  const configure = (quotas) =>
    assert.equal(
      s.action(
        {
          action: "settings",
          config: { ...s.config, archiveAuto: true, quotas },
        },
        "test",
      ),
      undefined,
    );
  const original = s.config.quotas;
  configure(limits);
  a.tick();
  assert.equal(calls, 0);
  configure(original);
  a.tick();
  a.tick();
  for (let i = 0; i < 50 && a.phase() !== "Ready"; i++) await sleep(5);
  a.stop();
  a = open();
  a.tick();
  assert.equal(calls, 1);
  assert.equal(a.state().summary.checked, 2);
  assert.equal(a.state().summary.hits, 1);
  assert.equal(a.info("1.1.1.1", date).match, false);
  a.stop();
});
test("GeoLite automatic checks keep a daily deadline across restarts", async (t) => {
  const s = setup(t),
    budget = requestBudget(s.db);
  let count = 0;
  const open = () =>
    geoDatabases(
      {},
      {
        geolite_auto_update: true,
        maxmind_account_id: "sample",
        maxmind_license_key: "mock-only",
      },
      {},
      async () => {
        count++;
        return new Response(null, { status: 503 });
      },
      budget,
      s.db,
    );
  const a = await open();
  await a.check();
  a.stop();
  assert.equal(count, 2);
  const b = await open();
  await sleep(15);
  b.stop();
  assert.equal(count, 2);
});
test("subscription log distinguishes reconnect from initial subscribe and excludes restart downtime", (t) => {
  const s = setup(t);
  let now = Date.now();
  const log = streamLog(s, () => now);
  assert.equal(log.transition(true), false);
  now += 3000;
  log.transition(false);
  now += 1000;
  assert.equal(log.transition(true), true);
  assert.equal(log.transition(true), false);
  assert.equal(log.state().uptime, 75);
  const reopened = streamLog(s, () => now);
  assert.equal(reopened.state().uptime, 0);
  assert.deepEqual(
    reopened.state().history.map((r) => r.status),
    ["Recovered", "Disconnected", "Connected"],
  );
});
test("review is atomic and versioned without granting access", (t) => {
  const s = setup(t),
    a = s.record({ ip: address }),
    b = s.record({ ip: address });
  const decision = {
    action: "respond",
    id: a.id,
    ip: a.ip,
    decision: "legitimate",
    reason: "Verified tablet",
    revision: 0,
  };
  assert.ok(s.action({ ...decision, reason: "" }, "test"));
  assert.equal(s.action(decision, "test"), undefined);
  assert.equal(s.event(a.id).status, "dismissed");
  assert.equal(s.hub.file(address).stage, "Legitimate");
  assert.ok(s.action({ ...decision, id: b.id }, "test"));
  assert.ok(!s.event(b.id).status);
  assert.equal(s.policy(address), undefined);
  assert.equal(
    s.action(
      { ...decision, id: b.id, revision: 1, decision: "review" },
      "test",
    ),
    undefined,
  );
  assert.equal(s.event(b.id).status, "reviewed");
});
test("proxy automation requires protected confirmation, current evidence, repeated forwarded failures and cooldown", (t) => {
  const peer = "192.0.2.1",
    s = setup(t, { enforcement: true, protectedRanges: networks(peer) });
  const config = {
    ...s.config,
    autoBlock: true,
    osintMode: "active",
    providers: ["AbuseIPDB"],
    autoFailures: 3,
  };
  const enable = { action: "settings", config, confirmed: true };
  assert.equal(s.config.autoBlock, false);
  assert.ok(s.action({ ...enable, confirmed: false }, "admin", peer));
  assert.ok(s.action(enable, "admin", address));
  assert.equal(s.action(enable, "admin", peer), undefined);
  const now = Date.now() + 1000,
    h = { enforcement: true, connected: true, lastProxyCheck: now - 500 };
  function event(ip = address, source = "Home Assistant log") {
    const row = s.record({ ip, source });
    const time = now - row.id * 10;
    s.db.prepare("UPDATE events SET time=? WHERE id=?").run(time, row.id);
    return {
      ...row,
      time,
      score: 95,
      observations: { AbuseIPDB: { at: now, abuse: 99 } },
    };
  }
  const e = event();
  event();
  event(address, "API");
  const run = (entry = e, health = h, bans = []) =>
    s.guard.consider(s, entry, health, bans, now);
  assert.equal(run(), false);
  event();
  assert.equal(run(e, h, [address]), false);
  assert.equal(run({ ...e, score: 60 }), false);
  assert.equal(run(e, { ...h, lastProxyCheck: now - 360000 }), false);
  assert.equal(
    run({ ...e, observations: { AbuseIPDB: { at: now - day, abuse: 99 } } }),
    false,
  );
  const admin = "1.1.1.1";
  s.guard.protect(admin);
  event(admin);
  event(admin);
  assert.equal(run(event(admin)), false);
  assert.equal(run(), true);
  assert.equal(s.policy(address).until, now + 900000);
  assert.equal(
    s.action({ action: "remove", ip: address, confirmed: true }, "admin", peer),
    undefined,
  );
  assert.equal(run(), false);
});
test("weekly report is aggregate only, separates recurring sources and compares observed verdicts", (t) => {
  const s = setup(t),
    a = s.record({ ip: address, method: "secret" });
  const now = Date.now() + 100;
  s.db.prepare("UPDATE events SET time=? WHERE id=?").run(now - 9 * day, a.id);
  s.record({ ip: address, method: "REST API", asn: 64512 });
  s.record({ ip: "192.0.2.1", method: "secret" });
  const budget = requestBudget(s.db);
  budget.take("AbuseIPDB");
  s.activity.record("AbuseIPDB", "cache", 1, now - 3600000);
  for (const [days, abuse] of [
    [8, 5],
    [1, 93],
  ])
    s.remember(address, { AbuseIPDB: { at: now - days * day, abuse } });
  const r = weekly(s.db, 0, now);
  assert.deepEqual(
    [r.first, r.recurring, r.changed, r.compared, r.requests, r.hits],
    [1, 1, 1, 1, 1, 1],
  );
  assert.equal(weekly(s.db, 1, now).failures, 1);
  assert.ok(!JSON.stringify(r).includes(address));
  assert.ok(!JSON.stringify(r).includes("secret"));
});
test("VPN evidence weights distinct methods without treating duplicate inventories as exit proof", () => {
  const now = Date.now(),
    row = { vpn: true, at: now };
  const r = vpnProfile(
    {
      X4BNet: row,
      IPinfo: { ...row, vpn: false },
      ProxyCheck: { ...row, at: now - 4 * day },
    },
    { hits: [{ feed: "Commercial", operator: "Fixture", at: now }] },
    now,
  );
  assert.equal(r.disputed, true);
  assert.equal(r.assessment.yes, 1);
  assert.equal(r.assessment.no, 2);
  assert.equal(r.assessment.kind, "Commercial VPN network");
  assert.equal(
    vpnProfile(
      { "ipapi.is": { ...row, vpnKind: "exit_node", vpnSeen: now } },
      {},
      now,
    ).assessment.yes,
    4,
  );
  assert.equal(
    vpnProfile({ ProxyCheck: { ...row, residentialProxy: true } }, {}, now)
      .assessment.kind,
    "Residential proxy signal",
  );
});

test("pre-upgrade settings preserve custom limits and opt out of all new automation", async (t) => {
  const { configSchema } = await import("../security.mjs");
  const {
    autoBlock,
    autoScore,
    autoMinutes,
    autoFailures,
    archiveAuto,
    verifyReconnect,
    ...old
  } = structuredClone(setup(t).config);
  old.quotas.CollecTor.day = 1;
  const migrated = configSchema.parse(old);
  assert.deepEqual(
    [migrated.autoBlock, migrated.archiveAuto, migrated.verifyReconnect],
    [false, false, false],
  );
  assert.equal(migrated.quotas.CollecTor.day, 1);
  assert.equal(
    configSchema.safeParse({ ...old, autoMinutes: 0 }).success,
    false,
  );
});
test("dated ownership snapshots reuse the observation date, deduplicate and expire independently of saved verdicts", (t) => {
  const s = setup(t);
  const at = Date.now() - day;
  const sample = { GeoLite2: { at, asn: 64512, org: "Fixture network" } };
  s.remember(address, sample);
  s.remember(address, sample);
  s.remember(address, { GeoLite2: { at: at + 1000, asn: 64513 } });
  s.remember(address, { GeoLite2: { at: at - 365 * day, asn: 64514 } });
  s.purge();
  assert.deepEqual(
    s.db
      .prepare("SELECT asn FROM ownership ORDER BY at")
      .all()
      .map((r) => r.asn),
    [64512, 64513],
  );
});

test("a disputed older month gets the first missing archive slot without an address in the URL", async (t) => {
  const s = setup(t);
  const now = Date.now(),
    older = now - 50 * day,
    recent = now - 3 * day;
  const items = [
    { ip: address, banned: older, review: {} },
    { ip: "1.1.1.1", banned: recent, review: {} },
  ];
  const calls = [];
  assert.equal(
    s.action(
      { action: "settings", config: { ...s.config, archiveAuto: true } },
      "test",
    ),
    undefined,
  );
  const a = collector(
    s,
    { state: () => ({ items }) },
    requestBudget(s.db, () => s.config.quotas),
    async (url) => {
      calls.push(url);
      return new Response("fixture");
    },
    () => now,
    async () => ({ snapshots: 1, days: [[utcDay(older), []]] }),
  );
  t.after(() => a.stop());
  a.tick(() => new Set([address]));
  for (let i = 0; i < 50 && a.phase() !== "Ready"; i++) await sleep(5);
  assert.equal(calls.length, 1);
  assert.ok(
    calls[0].endsWith("exit-list-" + utcDay(older).slice(0, 7) + ".tar.xz"),
  );
  assert.ok(!calls[0].includes(address));
  assert.equal(a.info(address, utcDay(older)).match, false);
  a.stop();
});
