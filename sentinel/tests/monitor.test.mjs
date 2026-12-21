import test from "node:test";
import assert from "node:assert/strict";
import { database } from "../store.mjs";
import { monitoring } from "../monitor.mjs";
import { threatFeeds } from "../feeds.mjs";
import { requestBudget } from "../limits.mjs";
import { intelligence } from "../intel.mjs";
import { ipapi, proxyCheck } from "../anonymity.mjs";
import { configSchema } from "../security.mjs";
import {
  day,
  defaults,
  providerTestIP as ip,
  vpnProfile,
  networkEvidence,
  confidence,
} from "../shared.mjs";

test("time, specificity and explicit disagreement govern VPN labels", async () => {
  const at = Date.now(),
    seen = at - 1000;
  const hit = await ipapi(ip, "fixture", async () => ({
    ip,
    is_vpn: true,
    vpn: { type: "exit_node", last_seen: seen, service: "Example VPN" },
  }));
  const no = await proxyCheck(ip, "", async () => ({
    status: "ok",
    [ip]: {
      detections: { vpn: false, first_seen: new Date(seen).toISOString() },
      operator: { services: ["vpn", "unknown"] },
    },
  }));
  assert.equal(no.detectedFrom, seen);
  assert.equal(no.operatorServices, "vpn");
  const observations = {
    "ipapi.is": { at, ...hit },
    X4BNet: { at, vpn: false },
  };
  const profile = () => vpnProfile(observations, {}, at, 24);
  assert.equal(profile().label, "Known VPN exit");
  assert.equal(profile().negative, 0);
  assert.equal(networkEvidence({ observations })[0].rangeMiss, true);
  assert.ok(!JSON.stringify(confidence(observations)).includes("VPN"));
  observations.ProxyCheck = { ...no, at };
  assert.equal(profile().disputed, true);
  observations.ProxyCheck.at = at - 2 * day;
  observations["ipapi.is"].vpnSeen = at - 2 * day;
  assert.equal(profile().label, "Suspected VPN");
  observations["ipapi.is"].vpnKind = "vpn_server";
  assert.equal(profile().label, "VPN provider infrastructure");
  observations["ipapi.is"].at = at - 2 * day;
  assert.equal(profile().label, "Insufficient evidence");
  assert.equal(
    vpnProfile(
      { X4BNet: { at, vpn: true } },
      { hits: [{ feed: "Commercial", at, operator: "Example" }] },
      at,
    ).families,
    1,
  );
});

test("opt in, validation, provider selection and review intervals", () => {
  const c = configSchema.parse(defaults);
  assert.equal(c.reviewAuto, false);
  assert.equal(c.commercialVPN, false);
  for (const values of [
    { reviewHigh: 1 },
    { reviewDaily: 0 },
    { reviewRoutine: 721 },
    { reviewServices: ["ProxyCheck", "ProxyCheck"] },
    { reviewServices: ["Unknown provider"] },
  ])
    assert.equal(configSchema.safeParse({ ...c, ...values }).success, false);
});

test("commercial snapshots survive reload, respect intervals, refuse malformed records and never fill older gaps", async (t) => {
  const store = database(":memory:");
  const c = { ...defaults, commercialVPN: true };
  let now = Date.now() - 3 * day,
    n = 0,
    status = 200;
  const initial = now;
  let value = ip;
  const restart = () =>
    threatFeeds(
      store.db,
      () => c,
      async (url, opts) => {
        assert.ok(!url.includes(ip));
        assert.equal(opts.redirect, "error");
        n++;
        return new Response(
          status === 304
            ? null
            : [
                value,
                "1.1.1.1",
                "9.9.9.9",
                "8.8.8.0",
                "1.1.1.0",
                "2001:4860:4860::8888",
              ].join("\n"),
          { status, headers: { etag: '"example"' } },
        );
      },
      () => now,
    );
  let f = restart();
  t.after(() => {
    f.stop();
    store.db.close();
  });
  await f.tick();
  assert.equal(n, 10);
  assert.equal(f.lookup(ip).hits.length, 10);
  assert.equal(f.historical(ip, now - 1).coverage, 0);
  f.stop();
  f = restart();
  await f.tick(true);
  assert.equal(n, 10);
  now += day;
  status = 304;
  await f.tick();
  assert.equal(f.historical(ip, now).hits.length, 10);
  now += day;
  status = 200;
  value = "8.8.8.8/24";
  await f.tick();
  assert.ok(f.lookup(ip).hits.every((h) => h.stale));
  now += day;
  value = "1.1.1.1";
  await f.tick();
  assert.equal(f.lookup(ip).hits.length, 0);
  assert.equal(f.historical(ip, now - 1).coverage, 0);
  assert.equal(f.historical(ip, initial).hits.length, 10);
  assert.equal(f.historical(ip, now).hits.length, 0);
  c.commercialVPN = false;
  assert.equal(f.historical(ip, now), undefined);
  assert.equal(f.lookup(ip), undefined);
});

function rig(t) {
  const store = database(":memory:");
  const c = {
    ...structuredClone(store.config),
    providers: ["ipapi.is"],
    reviewServices: ["ipapi.is"],
    reviewDaily: 1,
    reviewAuto: true,
    reviewAlerts: true,
  };
  const save = () =>
    assert.equal(
      store.action({ action: "settings", config: c }, "test"),
      undefined,
    );
  save();
  let now = Date.now(),
    calls = 0,
    alerts = 0;
  const clock = () => now;
  const reviews = { state: () => ({ items }) };
  const items = [ip, "1.1.1.1", "192.0.2.9"].map((ip) => ({
    ip,
    eligible: true,
    review: {},
  }));
  const feeds = threatFeeds(store.db, () => store.config);
  const budget = requestBudget(store.db, () => store.config.quotas, clock);
  const intel = intelligence(
    {},
    { ipapi_is: "fixture" },
    {},
    async (url) => {
      calls++;
      const address = new URL(url).searchParams.get("q");
      return {
        ip: address,
        is_vpn: true,
        vpn: { type: "vpn_server", service: "Test server" },
      };
    },
    undefined,
    undefined,
    budget,
    store,
  );
  const restart = () =>
    monitoring(
      store,
      reviews,
      feeds,
      intel,
      budget.usage,
      () => alerts++,
      clock,
    );
  t.after(() => {
    feeds.stop();
    store.db.close();
  });
  return {
    store,
    c,
    save,
    items,
    reviews,
    feeds,
    budget,
    intel,
    restart,
    advance: (n) => (now += n),
    calls: () => calls,
    alerts: () => alerts,
  };
}

test("automatic reviews use active mode, cache, restart-safe reservations and typed timeline without event writes", async (t) => {
  const f = rig(t);
  let svc = f.restart();
  await svc.tick();
  assert.equal(f.calls(), 0);
  f.c.osintMode = "active";
  f.save();
  await f.intel(ip, ["ipapi.is"]);
  assert.equal(f.calls(), 1);
  await Promise.all([svc.tick(), svc.tick()]);
  assert.equal(f.calls(), 1);
  const [result] = f.store.reputation(ip);
  assert.equal(result.vpnKind, "vpn_server");
  assert.equal(result.privacyService, undefined);
  assert.equal(f.store.hasManual(ip), false);
  assert.equal(f.store.db.prepare("SELECT count(*) n FROM events").get().n, 0);
  svc.stop();
  svc = f.restart();
  await svc.tick();
  assert.equal(f.calls(), 1);
  const dashboard = svc.dashboard({ all: [] }, f.reviews.state(), {
    threats: {},
  });
  assert.equal(dashboard.schedule.used, 1);
  assert.equal(dashboard.profiles[ip].label, "VPN provider infrastructure");
  f.advance(day + 1000);
  await svc.tick();
  assert.equal(f.calls(), 2);
  assert.equal(f.alerts(), 0);
});

test("paused providers, trusted addresses and protected networks cannot be scheduled", async (t) => {
  const f = rig(t);
  f.c.osintMode = "active";
  f.c.quotas["ipapi.is"].day = 0;
  f.save();
  const svc = f.restart();
  await svc.tick();
  assert.equal(f.calls(), 0);
  f.c.quotas["ipapi.is"].day = 1;
  f.save();
  f.store.policy = (a) => (a === ip ? { status: "trusted" } : undefined);
  f.store.protectedSource = (a) => a === "1.1.1.1";
  await svc.tick();
  assert.equal(f.calls(), 0);
  f.store.protectedSource = () => false;
  f.budget.observe(
    "ipapi.is",
    new Response("", { status: 429, headers: { "retry-after": "120" } }),
  );
  await svc.tick();
  assert.equal(f.calls(), 0);
  f.advance(day + 1);
  await svc.tick();
  assert.equal(f.calls(), 1);
});
test("latest observations win, changes and alerts exclude initial baselines", async (t) => {
  const f = rig(t),
    at = Date.now() - day;
  const svc = f.restart();
  f.store.remember(ip, {
    ProxyCheck: { at, vpn: true },
    AbuseIPDB: { at, abuse: 2 },
  });
  await svc.tick();
  f.advance(15000);
  f.store.remember(ip, {
    ProxyCheck: { at: Date.now() + 1, vpn: false },
    AbuseIPDB: { at: Date.now() + 1, abuse: 91 },
  });
  const d = svc.dashboard({ all: [] }, f.reviews.state(), {
    threats: {
      [ip]: { hits: [], changes: [{ at, feed: "IPsum", score: 0, prior: 2 }] },
    },
  });
  assert.equal(d.profiles[ip].tier, "High");
  assert.deepEqual(d.updates.map((x) => x.label).sort(), [
    "Abuse",
    "IPsum",
    "VPN",
  ]);
  await svc.tick();
  await svc.tick();
  assert.equal(f.alerts(), 1);
  assert.equal(f.calls(), 0);
});

test("cache preview costs no requests and respects shared lists and cached verdicts", async (t) => {
  const f = rig(t);
  f.c.osintMode = "active";
  f.save();
  const service = "ipapi.is";
  const preview = () =>
    f.intel.preview(
      [ip, ip, "1.1.1.1"],
      [service, "Tor", "RDAP", "X4BNet", "GeoLite2"],
    );
  const before = await preview();
  assert.deepEqual(
    before.map((r) => r.requests),
    [2, 1, 4, 1, 0],
  );
  assert.equal(f.calls(), 0);
  assert.equal(f.budget.usage()[service].used.day, 0);
  assert.equal(f.store.activity.snapshot(0).totals[service], undefined);
  await f.intel(ip, [service]);
  const [r] = await preview();
  assert.equal(r.hits, 1);
  assert.equal(r.requests, 1);
  await f.intel(ip, [service]);
  assert.equal(f.calls(), 1);
  const stats = f.store.activity.snapshot(0).totals[service];
  assert.equal(stats.hits, 1);
  assert.equal(stats.fresh, 1);
  assert.equal(f.store.sensors().failed_logins, 0);
});
test("schedule pause persists and review now reuses cache within daily allowance", async (t) => {
  const f = rig(t);
  f.c.osintMode = "active";
  f.save();
  let svc = f.restart();
  svc.pause(true);
  svc.stop();
  svc = f.restart();
  const view = () =>
    svc.dashboard({ all: [] }, f.reviews.state(), { threats: {} }).schedule;
  assert.ok(view().paused);
  assert.equal(svc.request(), 0);
  await svc.tick();
  assert.equal(f.calls(), 0);
  svc.pause(false);
  await svc.tick();
  assert.equal(f.calls(), 1);
  f.advance(60000);
  assert.equal(svc.request(), 2);
  await svc.tick();
  assert.equal(f.calls(), 1);
  assert.equal(view().used, 1);
  assert.ok(view().upcoming.some((r) => r.reason === "Daily budget"));
  assert.equal(f.store.activity.snapshot(0).totals["ipapi.is"].hits, 1);
  assert.equal(f.store.sensors().failed_logins, 0);
  svc.stop();
});
test("older overdue work outranks new high priority and pinned deadlines survive stale evidence", async (t) => {
  const f = rig(t),
    now = Date.now();
  f.c.osintMode = "active";
  f.c.staleHours = 1;
  f.save();
  const svc = f.restart();
  const view = () =>
    svc.dashboard({ all: [] }, f.reviews.state(), { threats: {} });
  f.items[0].review = {
    "ipapi.is": { evidence: { at: now, vpn: false } },
    AbuseIPDB: { evidence: { at: now, abuse: 95 } },
  };
  f.items[1].banned = now - 2 * day;
  await svc.tick();
  assert.equal(f.store.reputation("1.1.1.1").length, 1);
  const pinned = view().schedule.upcoming.find((j) => j.ip === ip).due;
  f.advance(3 * 3600000);
  assert.equal(view().profiles[ip].tier, "Routine");
  assert.equal(view().schedule.upcoming.find((j) => j.ip === ip).due, pinned);
  assert.equal(pinned, now + f.c.reviewHigh * 3600000);
  svc.stop();
});

test("adaptive reviews are opt-in and ownership comparisons stay within one provider", (t) => {
  const f = rig(t),
    at = Date.now() - 5000;
  f.c.osintMode = "active";
  f.c.staleHours = 30;
  f.c.reviewHigh = 96;
  f.save();
  f.items[0].review = {
    "ipapi.is": { evidence: { at, vpn: true } },
    AbuseIPDB: { evidence: { at, abuse: 88 } },
  };
  const svc = f.restart(),
    read = () => svc.dashboard({ all: [] }, f.reviews.state(), { threats: {} });
  assert.equal(read().profiles[ip].next, at + 96 * 3600000);
  f.c.reviewAdaptive = true;
  f.save();
  assert.equal(read().profiles[ip].next, at + 30 * 3600000);
  assert.ok(svc.priorities().has(ip));
  f.store.remember(ip, {
    IPinfo: { asn: 64500, at },
    GeoLite2: { asn: 64501, at: at + 1 },
  });
  assert.equal(read().updates.length, 0);
  f.store.remember(ip, { IPinfo: { asn: 64502, at: at + 2 } });
  assert.equal(read().updates[0].from, 64500);
  assert.equal(read().updates[0].to, 64502);
  svc.stop();
});
