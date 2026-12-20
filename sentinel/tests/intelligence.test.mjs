import test from "node:test";
import { mapClusters, clusterView } from "../src/clusters.mjs";

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile, copyFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pack } from "tar-stream";
import { gzipSync } from "node:zlib";
import { requestBudget } from "../limits.mjs";
import { quotaDefaults, day } from "../shared.mjs";
import { geoDatabases } from "../geo.mjs";
import { intelligence } from "../intel.mjs";
import { database } from "../store.mjs";
import { banReviews } from "../bans.mjs";
import { setTimeout as wait } from "node:timers/promises";
import {
  countryConflict,
  networkEvidence,
  confidence,
  investigationReport,
  providerNames,
  replayHistory,
} from "../shared.mjs";

import {
  daily,
  deviceEvidence,
  groupSources,
  canonical,
  bookmarkKeys,
  prefix,
  reputation,
  timeBins,
} from "../src/insights.mjs";
test("legacy verdicts merge by observation time, with zero and false preserved", () => {
  const at = Date.UTC(2025, 3, 10);
  const evidence = { at, abuse: 0, reports: 0, tor: false };
  const review = {
    GeoLite2: { evidence: { at, cc: "CA" } },
    AbuseIPDB: { checked: at + 1000, evidence },
  };
  const series = reputation([], { review });
  assert.equal(series.length, 1);
  assert.equal(series[0].at, at);
  assert.equal(series[0].reports, 0);
  assert.match(series[0].label, /0% abuse confidence · No Tor signal/);
  const rows = reputation(
    [
      {
        observations: {
          AbuseIPDB: { at, abuse: 0 },
          VirusTotal: { at, malicious: 0 },
        },
      },
    ],
    { review },
    [
      { provider: "AbuseIPDB", at, abuse: 0 },
      { provider: "AbuseIPDB", at: at - 500, abuse: 21 },
    ],
    {
      review,
      event: { observations: { GreyNoise: { at: at - 50, noise: false } } },
    },
  );
  assert.deepEqual(
    rows.map((s) => s.name),
    ["AbuseIPDB", "VirusTotal", "GreyNoise", "AbuseIPDB"],
  );
  assert.equal(rows[0].reports, 0);
  assert.equal(rows[2].label, "No scanner signal");
  assert.equal(rows[3].score, 21);
  assert.equal(
    reputation([], {
      review: { AbuseIPDB: { checked: at, evidence: { reports: 1 } } },
    })[0].at,
    at,
  );
  assert.deepEqual(
    reputation([], {
      time: at,
      review: {
        AbuseIPDB: { evidence: { abuse: 5 } },
        GeoLite2: review.GeoLite2,
      },
    }),
    [],
  );
  assert.deepEqual(
    reputation([
      {
        time: at,
        observations: {
          Tor: { at: null, tor: false },
          AbuseIPDB: { at, abuse: null },
        },
      },
    ]),
    [],
  );
});
test("network labels require provider evidence, preserve explicit negatives and omit unrelated fields", () => {
  const observations = {
    GeoLite2: { cc: "FR", org: "Sample VPN" },
    IPinfo: { vpn: false, proxy: true, cloud: false, host: "sample.invalid" },
    AbuseIPDB: {
      networkType: "Data Center/Web Hosting/Transit",
      tor: false,
      abuse: 99,
    },
    Tor: { tor: true },
    VirusTotal: { activity: "proxy", vpn: "true" },
  };
  const review = Object.fromEntries(
    Object.entries(observations).map(([k, evidence]) => [k, { evidence }]),
  );
  const expected = [
    { provider: "IPinfo", vpn: false, proxy: true, hosting: false },
    {
      provider: "AbuseIPDB",
      networkType: "Data Center/Web Hosting/Transit",
      tor: false,
      hosting: true,
    },
    { provider: "Tor", tor: true },
  ];
  assert.deepEqual(networkEvidence({ observations }), expected);
  assert.deepEqual(networkEvidence({ review }), expected);
  const ban = { ip: "192.0.2.5", banned: 42, review, eligible: true };
  const snapshot = replayHistory([], [ban]).rows[0];
  assert.deepEqual(networkEvidence(snapshot), expected);
  assert.deepEqual(
    networkEvidence({
      review: { GeoLite2: review.GeoLite2, IPinfo: { status: "Rate limited" } },
    }),
    [],
  );
  assert.deepEqual(
    networkEvidence({
      observations: { AbuseIPDB: { networkType: "Fixed Line ISP" } },
    }),
    [{ provider: "AbuseIPDB", networkType: "Fixed Line ISP" }],
  );
});
test("country disagreement is per record and preserves the original replay pin", () => {
  const observations = {
    GeoLite2: { cc: " ca ", lat: 47, lon: -72 },
    IPinfo: { cc: "CA" },
    AbuseIPDB: { cc: "ZZ" },
    VirusTotal: { cc: "junk" },
  };
  assert.equal(countryConflict({ observations }), undefined);
  assert.equal(
    countryConflict({ observations: { AbuseIPDB: { cc: "AU" } } }),
    undefined,
  );
  observations.AbuseIPDB.cc = "AU";
  const conflict = countryConflict({ observations });
  assert.deepEqual(
    conflict.map((c) => [c.provider, c.code]),
    [
      ["GeoLite2", "CA"],
      ["IPinfo", "CA"],
      ["AbuseIPDB", "AU"],
    ],
  );
  const review = Object.fromEntries(
    Object.entries(observations).map(([k, evidence]) => [k, { evidence }]),
  );
  const b = { ip: "192.0.2.20", eligible: true, banned: 100, review };
  const { rows } = replayHistory([], [b]);
  assert.equal(rows.length, 1);
  assert.deepEqual(countryConflict(rows[0]), conflict);
  assert.deepEqual([rows[0].lat, rows[0].lon, rows[0].time], [47, -72, 100]);
  assert.equal(rows[0].score, undefined);
});
test("local-day briefing excludes previous events, reviewed and trusted alerts", () => {
  const now = +new Date(2025, 4, 12, 15),
    midnight = +new Date(2025, 4, 12);
  const a = { ip: "192.0.2.1", score: 91, time: midnight };
  const state = {
    now,
    all: [
      { ...a, time: now, status: "reviewed" },
      { ...a, ip: "192.0.2.2" },
      a,
      { ...a, time: midnight - 1 },
    ],
    policy: [{ ip: "192.0.2.2", status: "trusted" }],
    config: { threshold: 80 },
    bans: { items: [{ banned: now }, { banned: null }] },
  };
  const summary = daily(state);
  assert.equal(summary.rows.length, 3);
  assert.equal(summary.prior, 1);
  assert.equal(summary.fresh, 1);
  assert.equal(summary.unique, 2);
  assert.equal(summary.bans.length, 1);
  assert.deepEqual(summary.high, [a]);
  assert.equal(daily(state, 1).rows.length, 1);
});
test("device comparisons limit matches to the same HA IP and 15 minute window", () => {
  const ip = "2001:db8::1",
    e = { ip, agent: "Chrome", source: "Home Assistant log", time: 1000 };
  const match = deviceEvidence(
    [
      e,
      { ...e, time: 902000 },
      { ...e, source: "Trusted log forwarder" },
      { ...e, ip: "::2" },
    ],
    ip,
    1000,
    "2001:0db8:0:0::1",
    901000,
  );
  assert.equal(match.count, 2);
  assert.equal(match.nearby.length, 1);
  assert.equal(match.same, true);
  assert.equal(match.gap, 15);
  assert.equal(canonical("device.local"), null);
  assert.equal(canonical("127.1"), null);
  assert.equal(deviceEvidence([e], ip, null, "", null).gap, null);
});
test("network groups count distinct sources, separate bans and handle IPv6", () => {
  const rows = [
    { ip: "192.0.2.1", score: 75 },
    { ip: "192.0.2.1", ban: true },
    { ip: "192.0.2.2", asn: 64500, org: "Example" },
  ];
  assert.equal(prefix("2001:db8:abcd:123::1"), "2001:db8:abcd::/48");
  const [net] = groupSources(rows, "prefix");
  assert.equal(net.ips.size, 2);
  assert.equal(net.high, 1);
  assert.equal(net.bans, 1);
  assert.equal(net.attempts, 2);
  assert.equal(groupSources(rows, "asn").length, 2);
  assert.equal(groupSources(rows, "provider").length, 2);
});
test("timeline handles simultaneous and sparse records and marks incident starts once", () => {
  const e = { time: 1, incident: 1, score: 80 };
  const bins = timeBins([e, e, { time: 100, ban: true }], 36, new Set([1]));
  assert.equal(bins[0].incidents, 1);
  const keys = bookmarkKeys([
    { time: 7, ban: true, ip: "192.0.2.1" },
    { time: 7, ban: true, ip: "192.0.2.2" },
    { time: 7, id: 1 },
  ]);
  assert.equal(new Set(keys).size, 3);
  assert.ok(keys.every((k) => !k.includes("192.0.2.")));
  assert.equal(bins[0].high, 2);
  assert.equal(bins[35].first, 2);
  assert.equal(bins[35].bans, 1);
  assert.equal(timeBins([e, e], 36, new Set()).length, 1);
});
test("reputation deduplicates cached provider checks, omits sensitive fields and expires old signals", () => {
  const store = database(":memory:"),
    ip = "8.8.8.8",
    at = Date.now();
  try {
    const r = {
      AbuseIPDB: { at, abuse: 0, reports: 0, host: "private.invalid" },
    };
    store.remember(ip, r);
    store.remember(ip, r);
    store.remember("192.0.2.1", r);
    store.remember(ip, { AbuseIPDB: { at: at - 1000, abuse: 93 } });
    store.remember(ip, { AbuseIPDB: { at: 1, abuse: 90 } });
    const rows = store.reputation(ip);
    assert.equal(rows.length, 2);
    assert.equal(rows[0].score, undefined);
    assert.equal(rows[0].host, undefined);
    const series = reputation(
      [{ observations: r }],
      { review: { AbuseIPDB: { evidence: r.AbuseIPDB } } },
      rows,
    );
    assert.equal(series.length, 2);
    assert.equal(series[0].score, 0);
    assert.equal(series[1].score, 93);
    store.purge();
    assert.equal(
      store.db.prepare("SELECT count(*) n FROM reputation").get().n,
      2,
    );
    assert.equal(store.sensors().failed_logins, 0);
  } finally {
    store.db.close();
  }
});
test("map counts unique IPs and keeps distinct ban and login details through zoom", () => {
  const ip = "192.0.2.1",
    ban = { ip, ban: true, x: 39 },
    recent = { ip, x: 39 },
    other = { ip: "192.0.2.2", x: 41 };
  const rows = [
    ban,
    recent,
    { ...recent },
    other,
    { ip: "192.0.2.3", x: 39 },
    { ip: "192.0.2.4", x: 95 },
    { ip: "hidden" },
  ];
  const project = (e) => (e.x != null ? [e.x, 10] : null);
  const { points, unique } = mapClusters(rows, project, 40);
  assert.equal(unique, 4);
  assert.equal(points.length, 2);
  assert.equal(points[0].n, 5);
  assert.equal(points[0].members.size, 3);
  assert.deepEqual(points[0].members.get(ip), {
    latest: ban,
    ban,
    event: recent,
    attempts: 2,
  });
  const camera = clusterView(points[0], 1, 1050, 440, 350);
  assert.equal(camera.k, 5);
  assert.equal(camera.c[0], 75);
  assert.equal(clusterView(points[0], 10, 390, 240, 0).k, 16);
  const split = mapClusters(rows, project, 1);
  assert.deepEqual(
    split.points.map((g) => g.members.size),
    [2, 1, 1],
  );
  assert.equal(split.unique, 4);
});
test("dense map counts stay exact with repeated attempts and IPv6", () => {
  const rows = Array.from({ length: 25000 }, (_, i) => ({
    ip: "2001:db8::" + (i % 300).toString(16),
  }));
  const { points, unique } = mapClusters(rows, () => [0, 0], 40);
  assert.equal(points.length, 1);
  assert.equal(points[0].n, 25000);
  assert.equal(unique, 300);
});

test("history keeps ban timestamps distinct from evidence and attempts", () => {
  const ip = "8.8.8.8",
    review = {
      GeoLite2: {
        evidence: { cc: "US", lat: 40, lon: -100, asn: 64500, at: 800 },
      },
      AbuseIPDB: { evidence: { at: 900, abuse: 0, reports: 0 } },
    };
  const ban = { ip, eligible: true, banned: 100, review };
  const input = [
    { id: 2, ip, time: 200 },
    { id: 1, ip, time: 100 },
  ];
  const bans = [
    ban,
    {
      ...ban,
      ip: "1.1.1.1",
      banned: 99,
      review: { GeoLite2: { status: "Unavailable" } },
    },
    { ...ban, banned: null },
    { ...ban, eligible: false },
    { ...ban, review: null },
  ];
  const before = structuredClone({ input, bans });
  const { rows, undated } = replayHistory(input, bans);
  assert.equal(undated, 1);
  assert.deepEqual(
    rows.map((r) => [r.time, !!r.ban]),
    [
      [99, true],
      [100, false],
      [100, true],
      [200, false],
    ],
  );
  assert.equal(rows[0].lat, undefined);
  assert.equal(rows[2].country, "United States");
  assert.equal(rows[2].observed, 900);
  assert.equal(rows[2].abuse, 0);
  const fallback = replayHistory(
    [],
    [
      {
        ...ban,
        review: {
          GeoLite2: { evidence: { lat: 170, lon: 20, asn: 64500 } },
          IPinfo: { evidence: { lat: 0, lon: 10, cc: "US" } },
        },
      },
    ],
  ).rows[0];
  assert.equal(fallback.lat, 0);
  assert.equal(fallback.asn, 64500);
  assert.deepEqual({ input, bans }, before);
  assert.deepEqual(replayHistory([]), { rows: [], undated: 0 });
});

const fixtures = process.env.TEST_MMDB_DIR;
test("native ban reviews are opt-in, quota aware, deduplicated and independent of events", async (t) => {
  const store = database(":memory:");
  const settings = structuredClone(store.config);
  settings.osintMode = "active";
  settings.providers = ["AbuseIPDB", "GeoLite2"];
  settings.quotas.AbuseIPDB.minute = 1;
  store.action({ action: "settings", config: settings }, "admin");
  const budget = requestBudget(store.db, () => store.config.quotas);
  let calls = 0;
  const intel = intelligence(
    { ABUSEIPDB_KEY: "mock" },
    {},
    {},
    async () => {
      calls++;
      return { data: { abuseConfidenceScore: 77 } };
    },
    { lookup: () => ({ asn: 123 }) },
    undefined,
    budget,
  );
  const reviews = banReviews(store, intel, budget);
  t.after(() => {
    reviews.cancel();
    store.db.close();
  });
  const raw =
    "8.8.8.8:\n  banned_at: 2025-12-05T09:10:11\n1.1.1.1: {}\n192.168.0.1: {}\n192.0.2.5: {}\ninvalid: {}\n";
  const native = reviews.load(raw);
  assert.equal(native.length, 4);
  assert.equal(
    reviews.state().items[0].banned,
    Date.UTC(2025, 11, 5, 9, 10, 11),
  );
  assert.equal(reviews.state().items[1].banned, null);
  assert.equal(calls, 0);
  const { revision } = reviews.progress();
  const before = store.sensors(native);
  assert.ok(reviews.start({ revision, providers: ["IPinfo"] }));
  assert.ok(reviews.start({ revision: "old", providers: settings.providers }));
  const run = () => reviews.start({ revision, providers: settings.providers });
  assert.equal(run(), undefined);
  assert.ok(run());
  for (let n = 0; n < 100 && !reviews.progress().retryAt; n++) await wait(10);
  const state = reviews.state();
  assert.equal(state.remaining, 1);
  assert.ok(state.retryAt > Date.now());
  assert.equal(state.items[0].review.AbuseIPDB.evidence.abuse, 77);
  assert.equal(state.items[1].review.AbuseIPDB.status, "Rate limited");
  assert.equal(state.items[1].review.GeoLite2.evidence.asn, 123);
  assert.equal(state.items[2].review, null);
  assert.equal(state.items[3].review, null);
  assert.equal(calls, 1);
  assert.deepEqual(store.sensors(native), before);
  assert.equal(store.state({}, native).all.length, 0);
  reviews.cancel();
  assert.equal(reviews.progress().remaining, 0);
  assert.equal(run(), undefined);
  reviews.load(raw.replace("8.8.8.8", "9.9.9.9"));
  assert.equal(reviews.progress().remaining, 0);
  assert.equal(reviews.state().items[0].review, null);
  assert.ok(run());
  store.db.exec("UPDATE ban_reviews SET checked = 0");
  store.purge();
  assert.equal(reviews.state().items[1].review, null);
});
test("budgets survive restarts, roll over and enforce the tightest window", async (t) => {
  let store;
  t.after(() => store?.db.close());
  const env = await isolated(t);
  const path = join(env.DATA_DIR, "check.db");
  store = database(path);
  let now = Date.UTC(2026, 0, 1);
  const settings = structuredClone(store.config);
  settings.quotas.VirusTotal = { minute: 1, day: 2, week: 3, month: 4 };
  const configure = () =>
    store.action({ action: "settings", config: settings }, "admin");
  assert.equal(configure(), undefined);
  const start = () =>
    requestBudget(
      store.db,
      () => store.config.quotas,
      () => now,
    );
  let limit = start();
  const send = () => limit.take("VirusTotal");
  const denied = () => assert.throws(send, /Rate limited/);
  send();
  denied();
  store.db.close();
  store = database(path);
  limit = start();
  denied();
  now += 60000;
  send();
  now += 60000;
  denied();
  now += day;
  send();
  now += day;
  denied();
  now += 7 * day;
  send();
  now += 7 * day;
  denied();
  now += 31 * day;
  send();
  assert.equal(limit.usage().VirusTotal.used.month, 1);
  settings.quotas.VirusTotal.minute = 5;
  assert.ok(configure());
  settings.quotas.VirusTotal.minute = 0;
  assert.equal(configure(), undefined);
  now += day;
  denied();
  assert.equal(limit.usage().VirusTotal.disabled, true);
});
test("manual refresh, duplicate requests and automatic lookup share rate and retry budgets", async () => {
  let now = Date.UTC(2026, 0, 1);
  const budget = requestBudget(
    undefined,
    () => quotaDefaults,
    () => now,
  );
  let calls = 0;
  const transport = async (url, headers, plain, observe) => {
    calls++;
    if (calls === 2) {
      observe(
        new Response(null, { status: 429, headers: { "Retry-After": "90" } }),
      );
      throw Error("HTTP 429");
    }
    return { country: "SE" };
  };
  const run = intelligence(
    { IPINFO_TOKEN: "mock" },
    {},
    {},
    transport,
    undefined,
    undefined,
    budget,
  );
  const check = (force = false) => run(address, ["IPinfo"], force);
  await Promise.all([check(), check(), check(true)]);
  assert.equal(calls, 1);
  assert.equal((await check(true)).diagnostics.IPinfo, "Rate limited");
  now += 89000;
  assert.equal((await check(true)).diagnostics.IPinfo, "Rate limited");
  assert.equal((await check()).diagnostics.IPinfo, "Cached");
  assert.equal(calls, 2);
  now += 1000;
  await check(true);
  assert.equal(calls, 3);
  budget.observe(
    "IPinfo",
    new Response(null, {
      headers: {
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Reset": String(now / 1000 + 70),
      },
    }),
  );
  assert.equal(budget.usage().IPinfo.until, now + 70000);
  budget.observe(
    "IPinfo",
    new Response(null, {
      status: 503,
      headers: { "Retry-After": new Date(now + 120000).toUTCString() },
    }),
  );
  assert.equal(budget.usage().IPinfo.until, now + 120000);
  assert.equal((await check(true)).diagnostics.IPinfo, "Rate limited");
  assert.equal(calls, 3);
});
const fixture = (kind) =>
  join(
    fixtures,
    kind === "City" ? "GeoIP2-City-Test.mmdb" : "GeoLite2-ASN-Test.mmdb",
  );
const address = "89.160.20.128"; // MaxMind's public synthetic fixture, never queried online.
test("all eight adapters work together with controlled responses and protect local addresses", async () => {
  const calls = [];
  const mock = async (url) => {
    const host = new URL(url).hostname;
    calls.push(host);
    if (host === "data.iana.org")
      return { services: [[["89.0.0.0/8"], ["https://registry.example/"]]] };
    if (host === "registry.example") return { name: "Example network" };
    if (host === "api.abuseipdb.com")
      return { data: { countryCode: "SE", abuseConfidenceScore: 23 } };
    if (host === "www.virustotal.com")
      return {
        data: {
          attributes: {
            country: "SE",
            asn: 29518,
            last_analysis_stats: { malicious: 2 },
          },
        },
      };
    if (host === "api.greynoise.io")
      return { classification: "benign", noise: true };
    if (host === "ipinfo.io")
      return {
        country: "SE",
        city: "Sample",
        loc: "58.4,15.6",
        org: "AS29518 Example",
      };
    if (host === "proxycheck.io")
      return { status: "ok", [address]: { detections: { vpn: false } } };
    if (host === "api.ipapi.is") return { ip: address, is_vpn: false };
    if (host === "raw.githubusercontent.com") return "1.1.1.0/24";
    if (host === "check.torproject.org") return "1.1.1.1\n";
    throw Error("Unexpected host");
  };
  const dns = {
    async reverse() {
      calls.push("DNS");
      return ["test.example"];
    },
  };
  const geo = {
    lookup() {
      calls.push("GeoLite2");
      return { cc: "SE", asn: 29518, org: "Local network" };
    },
  };
  const intel = intelligence(
    {},
    {
      ipapi_is: "sample",
      greynoise: "sample",
      virustotal: "sample",
      ipinfo: "sample",
      abuseipdb: "sample",
    },
    {},
    mock,
    geo,
    dns,
  );
  for (const addr of [
    "127.0.0.1",
    "192.0.2.7",
    "::1",
    "::ffff:192.168.0.9",
    "fd00::a",
  ])
    assert.deepEqual(await intel(addr, providerNames), {});
  assert.deepEqual(calls, []);
  const result = await intel(address, providerNames.slice().reverse());
  assert.deepEqual(
    result.providers,
    providerNames.filter((p) => p !== "ExoneraTor"),
  );
  assert.equal(result.org, "Local network");
  assert.equal(result.confidence.label, "Corroborated");
  assert.equal(result.owner, "Example network");
  assert.equal(result.host, "test.example");
  assert.equal(result.tor, false);
  assert.equal(result.noise, true);
  assert.equal(result.malicious, 2);
  assert.equal(result.abuse, 23);
  assert.equal(calls.length, 12);
  const tor = await intel("1.1.1.1", ["Tor"]);
  assert.equal(tor.diagnostics.Tor, "Cached");
  assert.equal(tor.tor, true);
  assert.equal(calls.length, 12);
});
async function isolated(t) {
  const dir = await mkdtemp(join(tmpdir(), "sentinel-geo-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return {
    DATA_DIR: dir,
    GEOLITE_CITY: join(dir, "manual-city.mmdb"),
    GEOLITE_ASN: join(dir, "manual-asn.mmdb"),
  };
}
async function archive(kind, bytes) {
  const stream = pack();
  stream.entry({ name: "ignored/readme" }, "ignore");
  stream.entry({ name: "example/GeoLite2-" + kind + ".mmdb" }, bytes);
  stream.finalize();
  const chunks = [];
  for await (const part of stream) chunks.push(part);
  return gzipSync(Buffer.concat(chunks));
}

test(
  "offline City and ASN are independent, validated and reloaded without networking",
  { skip: !fixtures },
  async (t) => {
    const env = await isolated(t);
    const health = {};
    let calls = 0;
    const noFetch = async () => {
      calls++;
      throw Error("Unexpected request");
    };
    const geo = await geoDatabases(env, {}, health, noFetch);
    t.after(() => geo.stop());
    const intel = intelligence(env, {}, health, noFetch, geo);
    assert.equal(
      (await intel(address, ["GeoLite2"])).diagnostics.GeoLite2,
      "Check local databases",
    );
    await copyFile(fixture("ASN"), env.GEOLITE_ASN);
    await geo.check();
    assert.equal(geo.testFiles(address), "City unavailable · ASN matched");
    const partial = await intel(address, ["GeoLite2"]);
    assert.equal(partial.asn, 29518);
    assert.equal(partial.cc, undefined);
    await copyFile(fixture("City"), env.GEOLITE_CITY);
    await geo.check();
    assert.equal(geo.testFiles(address), "City matched · ASN matched");
    const full = await intel(address, ["GeoLite2"]);
    assert.equal(full.city, "Linköping");
    assert.equal(full.accuracyKm, 76);
    assert.equal(full.asn, 29518);
    assert.equal(full.cc, "SE");
    assert.equal(full.diagnostics.GeoLite2, "Local");
    await writeFile(env.GEOLITE_CITY, "broken");
    await geo.check();
    assert.match(health["GeoLite2 City"], /Invalid/);
    assert.equal(calls, 0);
  },
);
test(
  "managed updates strip credentials on redirects, avoid redundant downloads and preserve working files",
  { skip: !fixtures },
  async (t) => {
    const env = await isolated(t);
    const health = {};
    let gets = 0,
      requests = 0,
      mode = "valid";
    const expected = new Date("2026-11-01T00:00:00Z");
    const http = async (url, options) => {
      requests++;
      if (url.startsWith("https://download.maxmind.com/")) {
        assert.match(options.headers.Authorization, /^Basic /);
        return new Response(null, {
          status: 302,
          headers: {
            location:
              mode === "unexpected"
                ? "https://example.invalid/bad"
                : "https://mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com/" +
                  (url.includes("City") ? "City" : "ASN"),
          },
        });
      }
      assert.equal(options.headers, undefined);
      if (options.method === "HEAD")
        return new Response(null, {
          headers: { "Last-Modified": expected.toUTCString() },
        });
      gets++;
      const kind = url.split("/").pop();
      return new Response(
        await archive(
          kind,
          mode === "wrong"
            ? await readFile(fixture(kind === "City" ? "ASN" : "City"))
            : await readFile(fixture(kind)),
        ),
      );
    };
    let clock = Date.now();
    const geo = await geoDatabases(
      env,
      {
        maxmind_account_id: "sample",
        maxmind_license_key: "mock-only",
        geolite_auto_update: true,
      },
      health,
      http,
      requestBudget(undefined, undefined, () => clock),
    );
    t.after(() => geo.stop());
    await Promise.all([geo.check(), geo.check()]);
    assert.equal(gets, 2);
    assert.equal(health["City update"], "Updated");
    assert.equal(geo.lookup(address).asn, 29518);
    await geo.check();
    assert.equal(health["City update"], "Rate limited");
    assert.equal(await geo.testAccess(), "Rate limited");
    clock += day;
    const previous = requests;
    assert.deepEqual(await Promise.all([geo.testAccess(), geo.testAccess()]), [
      "Access verified",
      "Access verified",
    ]);
    assert.equal(requests - previous, 2); // One HEAD with one storage redirect.
    assert.equal(gets, 2);
    clock += day;
    await geo.check();
    assert.equal(gets, 2);
    clock += day;
    expected.setUTCDate(3);
    mode = "wrong";
    await geo.check();
    assert.equal(gets, 4);
    assert.match(health["ASN update"], /failed/);
    assert.equal(geo.lookup(address).cc, "SE");
    clock += day;
    mode = "unexpected";
    const before = requests;
    await geo.check();
    assert.equal(requests - before, 2);
    assert.equal(geo.lookup(address).asn, 29518);
    assert.ok(!JSON.stringify(health).includes("mock-only"));
  },
);

test("missing update credentials and default manual mode never initiate a download", async (t) => {
  const env = await isolated(t);
  let count = 0;
  const health = {};
  const geo = await geoDatabases(
    env,
    { geolite_auto_update: true },
    health,
    () => count++,
  );
  await geo.check();
  assert.equal(await geo.testAccess(), "Missing credentials");
  geo.stop();
  assert.equal(count, 0);
  assert.match(health["Database updates"], /Missing/);
});
test("provider failures, empty responses, caching and confidence are distinguishable", async () => {
  const intel = intelligence(
    { IPINFO_TOKEN: "mock", ABUSEIPDB_KEY: "mock", VIRUSTOTAL_KEY: "mock" },
    {},
    {},
    async (url) => {
      if (url.includes("ipinfo"))
        return { country: "SE", org: "AS29518 Example", loc: "58.4,15.6" };
      if (url.includes("abuseipdb"))
        return { data: { countryCode: "SE", abuseConfidenceScore: 0 } };
      throw Error("HTTP 401");
    },
  );
  const p = ["IPinfo", "AbuseIPDB", "GreyNoise", "VirusTotal"];
  const r = await intel(address, p);
  assert.equal(r.diagnostics.VirusTotal, "Access denied");
  assert.equal(r.diagnostics.GreyNoise, "Missing key");
  assert.equal(r.confidence.label, "Corroborated");
  assert.equal(r.diagnostics.Tor, "Disabled");
  assert.equal((await intel(address, p)).diagnostics.IPinfo, "Cached");
  assert.equal(
    confidence({ a: { cc: "SE" }, b: { cc: "GB" } }).label,
    "Conflicting evidence",
  );
  assert.equal(
    confidence({ a: { asn: "1" }, b: { city: "Here" } }).label,
    "No overlap",
  );
  assert.equal(
    confidence({ a: { asn: 1 }, b: { asn: "1" } }).label,
    "Corroborated",
  );
  const empty = intelligence(
    { IPINFO_TOKEN: "sample" },
    {},
    {},
    async () => ({}),
  );
  assert.equal(
    (await empty(address, ["IPinfo"])).diagnostics.IPinfo,
    "No match",
  );
});
test("investigations update a single event, preserve notes and summarize the selected source", (t) => {
  const db = database(":memory:");
  t.after(() => db.db.close());
  const raw = db.record({ ip: address });
  db.action({ action: "note", id: raw.id, note: "Test note" }, "admin");
  const other = db.record({ ip: "192.0.2.1" });
  db.enrich(db.event(raw.id), {
    providers: ["GeoLite2"],
    observations: { GeoLite2: { cc: "SE" } },
    cc: "SE",
    country: "Sweden",
  });
  db.enrich(db.event(raw.id), {
    providers: [],
    diagnostics: { IPinfo: "Timed out" },
  });
  assert.equal(db.event(raw.id).cc, "SE");
  assert.equal(db.event(raw.id).notes.length, 1);
  assert.equal(db.event(other.id).country, undefined);
  const report = investigationReport(db.event(raw.id), db.state({}).all);
  assert.equal(report.attempts, 1);
  assert.equal(report.evidence.label, "Single source");
  assert.ok(report.steps.length);
});
