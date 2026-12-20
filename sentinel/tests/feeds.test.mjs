import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { parse as yaml } from "yaml";
import { threatFeeds } from "../feeds.mjs";
import { configSchema } from "../security.mjs";
import {
  day,
  defaults,
  providerTestIP as address,
  threatSummary,
  feedCatalog,
  quotaDefaults,
} from "../shared.mjs";
import { intelligence } from "../intel.mjs";
import { requestBudget } from "../limits.mjs";
import { database } from "../store.mjs";
import { ipTools } from "../iptools.mjs";

const hour = day / 24,
  v6 = "2001:4860:4860::8888";
const entries = (size, f) => Array.from({ length: size }, (_, i) => f(i));
const v4Ranges = entries(103, (i) => "192.0.2." + i);
const v6Ranges = entries(103, (i) => "2001:db8::" + (i + 1).toString(16));
function payload(url, score = 3) {
  const six = url.includes("v6");
  const list = six
    ? [...v6Ranges, "2001:4860::/32"]
    : [...v4Ranges, "8.8.8.0/24"];
  if (url.includes("/MISP/"))
    return JSON.stringify({
      version: 20261014,
      type: "cidr",
      list: url.includes("shodan") ? list : v4Ranges,
    });
  if (url.includes("/OpenFilters/"))
    return "# Scanner file\n" + list.join("\n");
  if (url.includes("/ipsum/"))
    return (
      "# public aggregate\n" +
      entries(
        1000,
        (i) => "10.0." + Math.floor(i / 256) + "." + (i % 256) + "\t1",
      ).join("\n") +
      (score ? "\n" + address + "\t" + score : "")
    );
  if (url.includes("spamhaus.org/drop/"))
    return [
      ...list.map((cidr) => JSON.stringify({ cidr })),
      JSON.stringify({
        timestamp: 1700000000,
        copyright: "Fixture attribution",
      }),
    ].join("\n");
  throw Error("Unexpected URL");
}
function fixture(t, feeds = Object.keys(feedCatalog)) {
  const db = new DatabaseSync(":memory:");
  const config = { feeds, feedAuto: true, feedHours: 24 };
  const ctx = {
    db,
    config,
    now: 20000 * day,
    calls: [],
    respond: (url) =>
      new Response(payload(url), { headers: { etag: '"example"' } }),
    restart() {
      ctx.service?.stop();
      ctx.service = threatFeeds(
        db,
        () => config,
        (url, opts) => {
          ctx.calls.push({ url, opts });
          return ctx.respond(url, opts);
        },
        () => ctx.now,
      );
    },
  };
  ctx.restart();
  t.after(() => {
    ctx.service.stop();
    db.close();
  });
  return ctx;
}
test("upgrade is opt-in and restricts file names and update frequency", async (t) => {
  const { feeds, feedHours, feedAuto, ...legacy } = defaults;
  const config = configSchema.parse(legacy);
  assert.deepEqual(config.feeds, []);
  assert.equal(config.feedHours, 24);
  for (const invalid of [
    { feedHours: 23 },
    { feedHours: 169 },
    { feedHours: 42.5 },
    { feeds: ["MISP", "MISP"] },
    { feeds: ["url"] },
  ])
    assert.equal(
      configSchema.safeParse({ ...legacy, ...invalid }).success,
      false,
    );
  const f = fixture(t, []);
  await f.service.tick(true);
  assert.equal(f.calls.length, 0);
  const labels = yaml(
    readFileSync(new URL("../translations/en.yaml", import.meta.url), "utf8"),
  ).configuration;
  const app = yaml(
    readFileSync(new URL("../config.yaml", import.meta.url), "utf8"),
  );
  assert.deepEqual(Object.keys(labels), Object.keys(app.schema));
  for (const v of Object.values(labels)) assert.ok(v.name && v.description);
  assert.match(labels.proxy_key.description, /separate random secret/);
});
test("four keyless lists use fixed HTTPS files, local IPv4 and IPv6 matches, and staggered DROP requests", async (t) => {
  const f = fixture(t);
  await Promise.all([f.service.tick(), f.service.tick(true)]);
  assert.equal(f.calls.length, 6);
  assert.equal(f.service.lookup(v6).hits.length, 1);
  f.restart();
  f.now += hour - 1;
  await f.service.tick(true);
  assert.equal(f.calls.length, 6);
  f.now++;
  await f.service.tick();
  assert.equal(f.calls.length, 7);
  for (const { url, opts } of f.calls) {
    assert.ok(!url.includes(address));
    assert.ok(!url.includes("?"));
    assert.equal(opts.redirect, "error");
    assert.deepEqual(Object.keys(opts.headers), ["User-Agent"]);
    assert.match(
      url,
      /^https:\/\/(?:raw\.githubusercontent\.com|www\.spamhaus\.org)\//,
    );
  }
  assert.equal(f.service.lookup(v6).hits.length, 2);
  const r = f.service.lookup(address);
  assert.deepEqual(
    r.hits.map((h) => h.operator || h.feed),
    ["OpenFilters", "Shodan", "IPsum", "DROP"],
  );
  assert.equal(r.hits[2].score, 3);
  assert.equal(r.coverage, 5);
  const summary = threatSummary(r);
  assert.equal(summary.families, 2);
  assert.equal(summary.confidence, "High");
  assert.equal(threatSummary({ hits: r.hits.slice(0, 2) }).families, 1);
  assert.equal(threatSummary({ hits: r.hits.slice(2) }).families, 1);
  assert.equal(
    threatSummary({ hits: [{ feed: "IPsum", score: 1 }] }).confidence,
    "Low",
  );
  assert.ok(summary.scanner && summary.risk);
  assert.match(summary.labels.join(" "), /Shodan/);
  assert.equal(f.service.lookup("10.0.0.2"), undefined);
  assert.equal(f.service.lookup("192.0.2.9"), undefined);
  assert.equal(f.service.lookup("1.1.1.1").hits.length, 0);
  assert.equal(f.service.status().at(-1).attribution, "Fixture attribution");
  f.restart();
  const state = {
    all: entries(3, () => ({
      ip: address,
      source: "Home Assistant log",
      agent: "Browser",
    })),
    registry: [{ kind: "Device", target: address, agent: "browser" }],
    manualSources: [address, v6],
  };
  const before = f.service.dashboard(state, {
    items: [{ ip: "1.1.1.1", review: {} }],
  });
  const { feedHealth: h, threats } = before;
  assert.equal(h.checked, 3);
  assert.equal(h.matches, 2);
  assert.equal(h.comparisons, 15);
  assert.doesNotMatch(JSON.stringify(before), /192\.0\.2\.10|Browser|example/);
  assert.match(
    threatSummary(threats[address]).labels.join(" "),
    /Repeated authentication failures.*Possible device error/,
  );
  assert.deepEqual(
    f.service.dashboard(state, { items: [{ ip: "1.1.1.1", review: {} }] }),
    before,
  );
  assert.equal(f.calls.length, 7);
  f.config.feeds = [];
  assert.equal(f.service.lookup(address), undefined);
});
test("manual and automatic refresh share cooldown, conditional reads and comparison across restart", async (t) => {
  const f = fixture(t, ["IPsum"]);
  f.config.feedAuto = false;
  f.config.feedHours = 48;
  await f.service.tick();
  assert.equal(f.calls.length, 0);
  await f.service.tick(true);
  f.restart();
  f.now += day;
  await f.service.tick(true);
  assert.equal(f.calls.length, 1);
  f.respond = () => new Response(null, { status: 304 });
  f.now += day;
  await f.service.tick(true);
  assert.equal(f.calls[1].opts.headers["If-None-Match"], '"example"');
  assert.equal(f.service.status()[0].unchanged, 1);
  f.respond = (url) =>
    new Response(payload(url, 7), { headers: { etag: '"changed"' } });
  f.now += 2 * day;
  await f.service.tick(true);
  f.restart();
  const [change] = f.service.lookup(address).changes;
  assert.equal(change.priorAt, f.now - 2 * day);
  assert.equal(change.prior, 3);
  assert.equal(change.score, 7);
  const changedAt = f.now;
  f.now += 2 * day;
  f.respond = () => new Response(null, { status: 304 });
  await f.service.tick(true);
  f.restart();
  assert.equal(f.service.lookup(address).changes[0].at, changedAt);
  assert.equal(f.service.lookup(address).hits[0].at, f.now);
  f.respond = (url) => new Response(payload(url, 0));
  f.now += 2 * day;
  await f.service.tick(true);
  assert.equal(f.service.lookup(address).hits.length, 0);
  assert.equal(f.service.lookup(address).changes[0].prior, 7);
  assert.equal(f.service.lookup(address).changes[0].score, 0);
});
test("retry-after pauses other files from the same host across restarts", async (t) => {
  const f = fixture(t, ["MISP", "OpenFilters"]);
  f.respond = () =>
    new Response(null, { status: 429, headers: { "Retry-After": "172800" } });
  await f.service.tick();
  assert.equal(f.calls.length, 1);
  f.now += day;
  f.restart();
  await f.service.tick(true);
  assert.equal(f.calls.length, 1);
  f.now += day;
  f.respond = (url) => new Response(payload(url));
  await f.service.tick();
  assert.equal(f.calls.length, 5);
  assert.ok(f.service.status().every((r) => r.state === "Ready"));
});
test("successful responses with a spent quota pause sibling files until the upstream reset", async (t) => {
  const f = fixture(t, ["MISP"]);
  f.respond = (url) =>
    new Response(payload(url), {
      headers: {
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Reset": String((f.now + 3 * day) / 1000),
      },
    });
  await f.service.tick();
  assert.equal(f.calls.length, 1);
  f.restart();
  assert.equal(f.service.status()[1].next, f.now + 3 * day);
  assert.equal(f.service.status()[0].state, "Ready");
});
test("rejects partial, invalid and oversized snapshots, expires stale matches and recovers", async (t) => {
  const f = fixture(t, ["MISP", "IPsum", "DROP", "OpenFilters"]);
  await f.service.tick();
  f.now += day;
  f.respond = (url) =>
    new Response(
      url.includes("ipsum")
        ? "X".repeat(10000001)
        : url.includes("MISP")
          ? JSON.stringify({ type: "cidr", list: ["0.0.0.0/0", ...v4Ranges] })
          : url.includes("spamhaus")
            ? payload(url).split("\n").slice(0, -1).join("\n")
            : "invalid",
    );
  await f.service.tick();
  f.restart();
  assert.equal(f.service.lookup(address).hits.length, 4);
  assert.equal(threatSummary(f.service.lookup(address)).families, 0);
  assert.equal(f.service.status()[0].state, "Stale");
  f.now += 2 * day + 1;
  assert.equal(f.service.lookup(address).hits.length, 0);
  assert.equal(f.service.status()[0].state, "Expired");
  f.respond = (url) => new Response(payload(url));
  await f.service.tick();
  assert.equal(f.service.status()[0].state, "Ready");
});
test("shutdown reserves the interrupted request and never overwrites the good file", async (t) => {
  const f = fixture(t, ["IPsum"]);
  await f.service.tick();
  f.now += day;
  f.respond = (url, { signal }) =>
    new Promise((resolve, reject) =>
      signal.addEventListener("abort", () => reject(Error())),
    );
  const running = f.service.tick();
  f.service.stop();
  await running;
  f.restart();
  await f.service.tick(true);
  assert.equal(f.calls.length, 2);
  assert.equal(f.service.status()[0].problem, "Interrupted");
  assert.equal(f.service.lookup(address).hits[0].score, 3);
});
test("IP Tools in passive mode reads shared files without creating events, bans or provider verdicts", async (t) => {
  const f = fixture(t, ["IPsum"]);
  await f.service.tick();
  const store = database(":memory:");
  const tools = ipTools(store, undefined, undefined, undefined, f.service);
  t.after(() => {
    tools.stop();
    store.db.close();
  });
  const { result } = await tools.run({ ip: address });
  assert.equal(result.threat.hits[0].score, 3);
  assert.equal(f.calls.length, 1);
  assert.equal(store.state({}).all.length, 0);
  assert.equal(store.reputation(address).length, 0);
});
test("cache share excludes quota waits, errors, missing credentials and coalesced callers", async (t) => {
  const f = fixture(t, []);
  const budget = requestBudget(f.db, () => ({
    ...quotaDefaults,
    AbuseIPDB: { ...quotaDefaults.AbuseIPDB, minute: 2 },
  }));
  const h = {};
  let fail = false;
  const lookup = intelligence(
    { ABUSEIPDB_KEY: "fixture" },
    {},
    h,
    async () => {
      if (fail) throw Error("offline");
      return { data: { totalReports: 1 } };
    },
    undefined,
    undefined,
    budget,
  );
  const providers = ["AbuseIPDB"];
  await Promise.all([lookup(address, providers), lookup(address, providers)]);
  await lookup(address, providers);
  fail = true;
  await lookup("1.1.1.1", providers);
  await lookup("9.9.9.9", providers);
  await lookup(address, ["GreyNoise"]);
  assert.equal(budget.usage().AbuseIPDB.requests, 2);
  for (const key of ["cache", "shared", "success", "failed", "waits"])
    assert.equal(h["AbuseIPDB " + key], 1, key);
  assert.equal(h["GreyNoise skipped"], 1);
});
