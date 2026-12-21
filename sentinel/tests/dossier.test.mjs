import test from "node:test";
import assert from "node:assert/strict";
import { database } from "../store.mjs";
import { requestBudget } from "../limits.mjs";
import { intelligence } from "../intel.mjs";
import { dnsEvidence, registryEvidence } from "../network.mjs";
import { reportCentre } from "../reports.mjs";
import { parseLog } from "../security.mjs";
import { providerTestIP as address, day } from "../shared.mjs";

function setup(t) {
  const store = database(":memory:");
  t.after(() => store.db.close());
  const services = ["RDAP", "Reverse DNS", "AbuseIPDB"];
  const update = (changes) =>
    assert.equal(
      store.action(
        { action: "settings", config: { ...store.config, ...changes } },
        "tester",
      ),
      undefined,
    );
  update({
    osintMode: "active",
    providers: services,
    reviewAuto: true,
    reviewServices: services,
    allowReporting: true,
  });
  const budget = requestBudget(store.db, () => store.config.quotas);
  return { store, budget, update };
}
test("DNS identity uses family-specific lookups, filters private names and budgets each query", async () => {
  let requests = 0;
  const resolver = {
    reverse: async () => [
      "A.example.org.",
      "B.example.org",
      "a.example.org",
      "ignored.local",
      "bad/name",
      "x.internal",
      "c.example.org",
    ],
    resolve4: async (name) =>
      name === "a.example.org." ? [address] : ["127.0.0.1"],
  };
  const r = await dnsEvidence(address, resolver, () => {
    if (++requests > 3) throw Error("Rate limited");
  });
  assert.deepEqual(
    r.names.map((n) => n.status),
    ["Confirmed", "Mismatch", "Deferred"],
  );
  const v6 = "2606:4700:4700::1111";
  const other = await dnsEvidence(
    v6,
    { reverse: async () => ["v6.example.org"], resolve6: async () => [v6] },
    () => {},
  );
  assert.equal(other.kind, "AAAA");
  assert.equal(other.names[0].status, "Confirmed");
});
test("DNS misses reuse the cache, errors never become misses, history survives expiry and purge honors retention", async (t) => {
  const { store, budget } = setup(t);
  const missing = (code) => {
    throw Object.assign(Error("resolver"), { code });
  };
  let mode = "ENOTFOUND";
  const dns = {
    reverse: async () => (mode ? missing(mode) : ["cloud.example.org"]),
    resolve4: async () => [address],
  };
  const intel = intelligence(
    {},
    {},
    {},
    async () => assert.fail(),
    undefined,
    dns,
    budget,
    store,
  );
  const p = "Reverse DNS",
    run = () => intel(address, [p]);
  assert.equal((await intel.preview([address], [p]))[0].requests, 9);
  assert.equal((await run()).diagnostics[p], "No match");
  assert.equal((await run()).diagnostics[p], "Cached");
  assert.equal((await intel.preview([address], [p]))[0].hits, 1);
  assert.equal(budget.usage()[p].used.day, 1);
  const list = () => store.networks.list(address, store.config);
  assert.equal(list().length, 1);
  assert.equal(list()[0].noPtr, true);
  assert.equal(list()[0].expires - list()[0].at, 3600000);
  store.db.exec(
    "DELETE FROM provider_cache; UPDATE network_history SET at=at-5000",
  );
  mode = "ETIMEOUT";
  assert.equal((await run()).diagnostics[p], "Unavailable");
  assert.equal(list().length, 1);
  mode = "";
  await run();
  assert.equal(list().length, 2);
  assert.equal(list()[0].names[0].status, "Confirmed");
  assert.equal(budget.usage()[p].used.day, 4);
  store.db.exec("UPDATE network_history SET at=at-400000000000");
  store.purge();
  assert.equal(
    store.db.prepare("SELECT count(*) n FROM network_history").get().n,
    0,
  );
});
test("RDAP retains public roles and dates, excluding personal vCards and arbitrary response data", () => {
  const org = {
    roles: ["registrant"],
    vcardArray: [
      "vcard",
      [
        ["fn", {}, "text", "private name"],
        ["org", {}, "text", "Example Org"],
      ],
    ],
    entities: [
      {
        roles: ["abuse"],
        vcardArray: ["vcard", [["email", {}, "text", "abuse@example.org"]]],
      },
    ],
  };
  const result = registryEvidence(
    {
      name: "EXAMPLE",
      handle: "NET",
      parentHandle: "PARENT",
      country: "US",
      entities: [org],
      events: [{ eventAction: "registration", eventDate: "2001-01-01" }],
      remarks: ["private"],
    },
    "registry.example",
  );
  assert.equal(result.registrant, "Example Org");
  assert.equal(result.abuseContact, "abuse@example.org");
  assert.equal(result.parent, "PARENT");
  assert.match(result.registered, /^2001/);
  assert.doesNotMatch(JSON.stringify(result), /private/);
});
test("HA client metadata contains only coarse app and OS families", () => {
  const log = (ua) =>
    parseLog({
      name: "homeassistant.components.http.ban",
      message:
        "Login attempt or request with invalid authentication from sample (" +
        address +
        "). Requested URL: '/auth/login_flow'. (" +
        ua +
        ")",
    });
  const app = log("HomeAssistant/2026.1 (iPhone; iOS 17) private");
  assert.equal(app.companion, true);
  assert.equal(app.os, "iOS");
  assert.equal(
    log("Mozilla/5.0 (Windows NT) Chrome/12 Safari/1 Edg/12").agent,
    "Edg",
  );
  assert.doesNotMatch(JSON.stringify(app), /private|iPhone|2026/);
});
const options = { ip: address, includeStart: true, includeCount: true };
function reportRig(t, opts = {}) {
  const { store, budget, update } = setup(t);
  const sent = [];
  const event = () =>
    store.record({
      ip: address,
      source: "Home Assistant log",
      method: "Web login",
      user: "private label",
    });
  let time = Date.now() + 1000;
  const centre = reportCentre(store, {
    key: "mock",
    budget,
    clock: () => time,
    send: async (url, o) => {
      sent.push(o);
      assert.equal(url, "https://api.abuseipdb.com/api/v2/report");
      return Response.json({ data: { ipAddress: address } });
    },
    ...opts,
  });
  const preview = () => centre.preview(options, "alice");
  const submit = (draft, actor = "alice", extra = {}) =>
    centre.submit(
      { ip: address, confirmed: true, token: draft.token, ...extra },
      actor,
      "",
      "admin",
    );
  return {
    event,
    centre,
    preview,
    submit,
    sent,
    store,
    budget,
    update,
    advance: (n) => (time += n),
  };
}
test("approval is single use, actor and evidence bound, and sends only reviewed fields", async (t) => {
  const r = reportRig(t);
  assert.ok(r.preview().error);
  r.event();
  r.event();
  r.event();
  const a = r.preview();
  assert.ok(a.token);
  assert.ok((await r.submit(a, "bob")).error);
  assert.ok((await r.submit(a, "alice", { confirmed: false })).error);
  assert.ok((await r.submit(a, "alice", { comment: "forged" })).error);
  r.event();
  assert.ok((await r.submit(a)).error);
  const b = r.preview();
  r.advance(300001);
  assert.ok((await r.submit(b)).error);
  const c = r.preview();
  assert.equal(r.sent.length, 0);
  const [first, second] = await Promise.all([r.submit(c), r.submit(c)]);
  assert.equal(first.status, "Submitted");
  assert.ok(second.error);
  assert.equal(r.sent.length, 1);
  assert.equal(r.budget.usage().AbuseIPDB.used.day, 1);
  assert.deepEqual(JSON.parse(r.sent[0].body), c.payload);
  assert.doesNotMatch(r.sent[0].body, /private|mock/);
  assert.equal(r.centre.read(address).history[0].status, "Submitted");
  assert.ok(r.preview().error);
  r.advance(900001);
  assert.ok(r.preview().error);
});
test("eligibility rechecked on submit for successful login, disabled settings, actor peer, stale evidence and demo", async (t) => {
  const r = reportRig(t);
  r.event();
  r.event();
  r.event();
  const a = r.preview();
  r.store.db
    .prepare("INSERT INTO successful_sessions VALUES(?,?)")
    .run(address, Date.now());
  assert.ok((await r.submit(a)).error);
  r.store.db.exec("DELETE FROM successful_sessions");
  assert.ok(r.centre.preview(options, "alice", address).error);
  r.update({ allowReporting: false });
  assert.ok(r.preview().error);
  r.update({ allowReporting: true });
  r.advance(day);
  assert.ok(r.preview().error);
  assert.equal(r.sent.length, 0);
  const demo = reportRig(t, { demo: true });
  demo.event();
  demo.event();
  demo.event();
  assert.ok(demo.preview().error);
});
test("rate limit and ambiguous deliveries are recorded without retries or response content", async (t) => {
  for (const [send, status] of [
    [
      async () =>
        new Response(null, { status: 429, headers: { "retry-after": "300" } }),
      "Rate limited",
    ],
    [
      async () => {
        throw Error("private");
      },
      "Delivery unknown",
    ],
  ]) {
    const r = reportRig(t, { send });
    r.event();
    r.event();
    r.event();
    assert.equal((await r.submit(r.preview())).status, status);
    assert.equal(r.centre.read(address).history[0].status, status);
    if (status === "Rate limited")
      assert.ok(r.budget.usage().AbuseIPDB.until > Date.now());
    assert.ok(r.preview().error);
  }
});
test("scheduled ban reviews persist DNS and RDAP without login events, test-only data or repeated requests", async (t) => {
  const { monitoring } = await import("../monitor.mjs");
  const { threatFeeds } = await import("../feeds.mjs");
  const { store, budget, update } = setup(t);
  const enabled = ["Reverse DNS", "RDAP"];
  update({ reviewServices: enabled, providers: enabled });
  const feeds = threatFeeds(store.db, () => store.config);
  const transport = async (url) =>
    new URL(url).hostname === "data.iana.org"
      ? { services: [[["8.0.0.0/8"], ["https://registry.example/"]]] }
      : { name: "EXAMPLE", parentHandle: "PARENT" };
  const dns = {
    reverse: async () => ["edge.example.org"],
    resolve4: async () => [address],
  };
  const intel = intelligence(
    {},
    {},
    {},
    transport,
    undefined,
    dns,
    budget,
    store,
  );
  await intel(address, enabled, false, false, undefined, true);
  assert.equal(store.networks.list(address, store.config).length, 0);
  const reviews = {
    state: () => ({ items: [{ ip: address, review: {}, eligible: true }] }),
  };
  const monitor = monitoring(store, reviews, feeds, intel, budget.usage, () =>
    assert.fail(),
  );
  t.after(() => {
    monitor.stop();
    feeds.stop();
  });
  await monitor.tick();
  await monitor.tick();
  const saved = store.networks.list(address, store.config);
  assert.equal(saved.length, 2);
  assert.equal(saved.find((r) => r.service === "RDAP").parent, "PARENT");
  assert.equal(saved.find((r) => r.names).names[0].status, "Confirmed");
  assert.equal(budget.usage().RDAP.used.day, 2);
  assert.equal(budget.usage()["Reverse DNS"].used.day, 2);
  assert.equal(store.source(address).length, 0);
});
test("authenticated success metadata is opt-in and changes neither failures nor provider requests", async (t) => {
  const { makeApp } = await import("../server.mjs");
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const { once } = await import("node:events");
  const root = mkdtempSync(join(tmpdir(), "sentinel-dossier-"));
  const key = "x".repeat(32);
  const env = {
    ADMIN_PASSWORD: "local-test-only-220",
    INGEST_KEY: key,
    DATA_DIR: root,
  };
  const app = await makeApp(env, []);
  const server = app.app.listen(0, "127.0.0.1");
  t.after(() => {
    server.close();
    app.close();
    rmSync(root, { recursive: true, force: true });
  });
  await once(server, "listening");
  const base = "http://127.0.0.1:" + server.address().port;
  const req = (path, body, headers = {}) =>
    fetch(base + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
  const auth = { "X-Sentinel-Key": key },
    body = { ip: address, success: true };
  assert.equal((await req("/ingest", body)).status, 401);
  assert.equal((await req("/ingest", body, auth)).status, 400);
  const { store } = app;
  assert.equal(
    store.action(
      {
        action: "settings",
        config: { ...store.config, correlateSessions: true },
      },
      "tester",
    ),
    undefined,
  );
  assert.equal(
    (await req("/ingest", { ...body, user: "unwanted" }, auth)).status,
    400,
  );
  assert.equal((await req("/ingest", body, auth)).status, 202);
  assert.equal(store.source(address).length, 0);
  assert.equal(
    store.db.prepare("SELECT count(*) n FROM provider_calls").get().n,
    0,
  );
  const path = "/api/dossier?ip=" + address;
  assert.equal((await fetch(base + path)).status, 401);
  const login = await req(
    "/api/login",
    { password: env.ADMIN_PASSWORD },
    { "X-Sentinel": "1" },
  );
  const headers = { cookie: login.headers.get("set-cookie").split(";")[0] };
  const info = await (await fetch(base + path, { headers })).json();
  assert.ok(info.sessionAt);
  assert.equal(info.evidence.total, 0);
  assert.equal((await req("/api/abuse/preview", options, headers)).status, 403);
  assert.equal(
    (
      await req("/api/abuse/preview", options, {
        ...headers,
        "X-Sentinel": "1",
      })
    ).status,
    400,
  );
});
