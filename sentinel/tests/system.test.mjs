import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { createServer } from "node:http";
import { WebSocketServer } from "ws";
import {
  ip,
  client,
  networks,
  external,
  parseLog,
  metadata,
  cleanNote,
} from "../security.mjs";
import { Resolver } from "node:dns/promises";
import {
  day,
  defaults,
  classify,
  providerNames,
  providerTestIP,
} from "../shared.mjs";
import { database } from "../store.mjs";
import { intelligence } from "../intel.mjs";
import { makeApp } from "../server.mjs";
const source = "8.8.8.8";
const log = {
  name: "homeassistant.components.http.ban",
  message: [
    "Login attempt or request with invalid authentication from test.example (" +
      source +
      "). Requested URL: '/auth/login_flow/sensitive?token=secret'. (curl/7.3 password=hunter2)",
  ],
};
const listen = async (server) => {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return "http://127.0.0.1:" + server.address().port;
};
const temp = (t) => {
  const path = mkdtempSync(join(tmpdir(), "sentinel-test-"));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  return path;
};
test("parses only HA HTTP warnings and discards raw URLs, headers and secrets", () => {
  assert.deepEqual(parseLog(log), {
    ip: source,
    endpoint: "/auth/login_flow/…",
    method: "Web login",
    agent: "curl",
    source: "Home Assistant log",
  });
  assert.equal(parseLog({ ...log, name: "untrusted" }), null);
  assert.equal(parseLog({ ...log, message: "not a login" }), null);
  assert.equal(
    parseLog({
      ...log,
      message: log.message[0].replace(source, "2606:4700:4700::1111"),
    }).ip,
    "2606:4700:4700::1111",
  );
  assert.equal(metadata({ ip: source, token: "secret" }), null);
  assert.equal(metadata({ ip: source, password: "a" }), null);
  assert.equal(cleanNote("token=secret"), "");
});
test("strict IPv4 and IPv6 normalization, trusted hops and spoof resistance", () => {
  const trusted = networks("10.0.0.0/8,fd00::/8");
  assert.equal(
    client("::ffff:10.0.0.1", "9.9.9.9, 8.8.8.8, fd00::1", trusted),
    source,
  );
  assert.equal(client(source, "1.1.1.1", trusted), source);
  assert.equal(client("10.1.1.1", "bad", trusted), "");
  assert.equal(ip("FE80::1%eth0"), "");
  for (const a of [
    "127.0.0.1",
    "::1",
    "10.0.0.1",
    "::ffff:192.168.10.1",
    "203.0.113.5",
    "169.254.169.254",
    "fc00::1",
  ])
    assert.equal(external(a), false);
});
test("all nine rules fire on qualifying evidence and scores are capped", () => {
  const rows = Array.from({ length: 24 }, (_, i) => ({
    ip: source,
    time: i,
    method: "test" + i,
    user: "target" + i,
    invalid: true,
  }));
  const e = classify(
    { ip: source, time: 25, cc: "GB", proxy: true, abuse: 89 },
    rows,
    false,
    defaults,
  );
  assert.equal(e.hits.length, 9);
  assert.equal(e.score, 100);
  assert.equal(
    classify(e, rows, true, {
      ...defaults,
      rules: defaults.rules.map((r) => ({ ...r, enabled: false })),
    }).score,
    10,
  );
});
test("offline and private addresses stay local, enrichment caches and limits requests", async () => {
  let calls = 0;
  const health = {};
  const intel = intelligence(
    { ABUSEIPDB_KEY: "mock" },
    {},
    health,
    async (url) => {
      calls++;
      if (url.includes("greynoise")) throw Error();
      return {
        data: { abuseConfidenceScore: 95, countryCode: "FR", totalReports: 11 },
      };
    },
  );
  assert.deepEqual(await intel(source, []), {});
  await intel("192.168.1.1", ["AbuseIPDB"]);
  assert.equal(calls, 0);
  const first = await intel(source, ["AbuseIPDB", "GreyNoise"]);
  assert.equal(first.country, "France");
  assert.equal(first.abuse, 95);
  await intel(source, ["AbuseIPDB"]);
  assert.equal(calls, 1);
  for (let i = 1; i < 20; i++) await intel("1.1.1." + i, ["AbuseIPDB"]);
  assert.equal(calls, 10);
  assert.equal(health.AbuseIPDB, "Rate limited");
});
test("live database persists, enrichment rescoring preserves notes, demo cannot touch disk", (t) => {
  const file = join(temp(t), "live.db");
  let db = database(file);
  const e = db.record(parseLog(log));
  db.action(
    { action: "note", id: e.id, note: "Reviewed locally" },
    "admin",
    source,
  );
  assert.equal(
    db.enrich(e, { providers: ["Example"], cc: "GB", abuse: 90 }).score,
    90,
  );
  db.db.close();
  const demo = database(file, { demo: true });
  assert.ok(demo.state({}).all.length > 500);
  demo.db.close();
  db = database(file);
  assert.equal(db.state({}).all.length, 1);
  assert.equal(db.source(source)[0].notes.length, 1);
  db.db.prepare("UPDATE events SET time=?").run(Date.now() - 100 * day);
  db.purge();
  assert.equal(db.source(source).length, 0);
  db.db.close();
});
test("login, CSRF, protected sources, expiry, proxy check, trust and rollback", async (t) => {
  const env = {
    ADMIN_PASSWORD: "test-only-admin-password",
    PROXY_KEY: "x".repeat(32),
    PROTECTED_NETWORKS: "1.1.1.0/24",
    DATA_DIR: temp(t),
  };
  const backend = await makeApp(env, []),
    server = createServer(backend.app);
  const base = await listen(server);
  try {
    const call = (path, body, headers = {}) =>
      fetch(base + path, {
        method: body ? "POST" : "GET",
        headers: { "Content-Type": "application/json", ...headers },
        body: JSON.stringify(body),
      });
    assert.equal((await call("/api/state")).status, 401);
    assert.equal(
      (await call("/api/login", { password: env.ADMIN_PASSWORD })).status,
      403,
    );
    const login = await call(
      "/api/login",
      { password: env.ADMIN_PASSWORD },
      { "x-sentinel": "1" },
    );
    const auth = {
      "x-sentinel": "1",
      cookie: login.headers.get("set-cookie").split(";")[0],
    };
    const initial = await call("/api/state", undefined, auth);
    assert.equal(initial.status, 200);
    const { rev } = await initial.json();
    const unchanged = await (
      await call("/api/state?rev=" + rev, undefined, auth)
    ).json();
    assert.ok(unchanged.rev);
    const block = { action: "block", ip: source, minutes: 15, confirmed: true };
    for (const address of [source, "1.1.1.1", "127.0.0.1"])
      backend.store.record({ ip: address });
    assert.equal(
      (await call("/api/action", { ...block, confirmed: false }, auth)).status,
      400,
    );
    assert.equal(
      backend.store.action(block, "admin", source),
      "Protected source. Block refused.",
    );
    for (const address of ["1.1.1.1", "127.0.0.1"])
      assert.equal(
        (await call("/api/action", { ...block, ip: address }, auth)).status,
        400,
      );
    assert.equal((await call("/api/action", block, auth)).status, 200);
    const check = () =>
      call("/check", undefined, {
        "x-sentinel-key": env.PROXY_KEY,
        "x-sentinel-ip": source,
      });
    assert.equal((await call("/check")).status, 401);
    assert.equal((await check()).status, 403);
    backend.store.db.exec("UPDATE policy SET until=1");
    assert.equal((await check()).status, 204);
    backend.store.purge();
    for (const action of ["trust", "remove", "block", "remove"])
      assert.equal(
        (await call("/api/action", { ...block, action }, auth)).status,
        200,
      );
    assert.equal((await check()).status, 204);
    assert.equal((await call("/api/logout", {}, auth)).status, 200);
    assert.equal((await call("/api/state", undefined, auth)).status, 401);
  } finally {
    server.close();
    backend.close();
  }
});
test("provider tests are authenticated, isolated and share real quota and cache paths", async (t) => {
  const dir = temp(t);
  const env = {
    DATA_DIR: dir,
    ADMIN_PASSWORD: "local-test-password",
    ABUSEIPDB_KEY: "mock-only",
    IPINFO_TOKEN: "mock-only",
    GREYNOISE_KEY: "mock-only",
    VIRUSTOTAL_KEY: "mock-only",
    IPAPI_IS_KEY: "mock-only",
    GEOLITE_CITY: join(dir, "missing-city"),
    GEOLITE_ASN: join(dir, "missing-asn"),
  };
  let throttled = false;
  const localFetch = fetch,
    calls = [];
  t.mock.method(Resolver.prototype, "reverse", async (ip) => {
    calls.push(ip);
    return ["example.invalid"];
  });
  t.mock.method(globalThis, "fetch", async (target, options) => {
    const url = new URL(target);
    calls.push(url.hostname);
    const json = Response.json;
    switch (url.hostname) {
      case "api.abuseipdb.com":
        assert.equal(url.searchParams.get("ipAddress"), providerTestIP);
        assert.equal(url.pathname, "/api/v2/check");
        assert.equal(options.headers.Key, env.ABUSEIPDB_KEY);
        return json({
          data: { abuseConfidenceScore: 0, isp: "raw-vendor-data" },
        });
      case "www.virustotal.com":
        return json({ data: { attributes: { asn: 123 } } });
      case "ipinfo.io":
        if (!throttled) {
          throttled = true;
          return new Response(null, {
            status: 429,
            headers: { "Retry-After": "90" },
          });
        }
        return json({ country: "US" });
      case "api.greynoise.io":
        return json({ noise: false });
      case "raw.githubusercontent.com":
        return new Response("1.1.1.0/24");
      case "proxycheck.io":
        return json({
          status: "ok",
          [providerTestIP]: { detections: { vpn: false } },
        });
      case "api.ipapi.is":
        return json({
          ip: providerTestIP,
          is_vpn: true,
          vpn: { service: "Test tunnel" },
        });
      case "metrics.torproject.org":
        assert.equal(url.searchParams.get("timestamp"), "2010-01-01");
        assert.equal(url.searchParams.get("ip"), "86.59.21.38");
        return new Response(
          "Result is positive We found one or more Tor relays on IP address 86.59.21.38 on or within a day of 2010-01-01.",
        );
      case "check.torproject.org":
        return new Response("1.1.1.1");
      case "data.iana.org":
        return json({
          services: [[["8.0.0.0/8"], ["https://registry.example/"]]],
        });
      case "registry.example":
        return json({ name: "Example" });
      default:
        throw Error("Unexpected host");
    }
  });
  const backend = await makeApp(env, []),
    server = createServer(backend.app);
  try {
    const base = await listen(server);
    let cookie = "";
    const post = (data, path = "/api/action") =>
      localFetch(base + path, {
        method: "POST",
        headers: {
          "X-Sentinel": "1",
          "Content-Type": "application/json",
          cookie,
        },
        body: JSON.stringify(data),
      });
    const state = async () =>
      (await localFetch(base + "/api/state", { headers: { cookie } })).json();
    const run = (provider, extra) =>
      post({ action: "test-provider", provider, ...extra });
    const check = async (provider) => {
      const response = await run(provider);
      assert.equal(response.status, 200);
      const result = await response.json();
      assert.ok(result.elapsedMs >= 0);
      assert.doesNotMatch(
        JSON.stringify(result),
        /mock-only|raw-vendor-data|8\.8\.8\.8/,
      );
      return result.status;
    };
    assert.equal((await run("AbuseIPDB")).status, 401);
    assert.equal(
      (await post({ ip: providerTestIP }, "/api/tools")).status,
      401,
    );
    assert.equal((await localFetch(base + "/api/tools")).status, 401);
    const login = await post({ password: env.ADMIN_PASSWORD }, "/api/login");
    cookie = login.headers.get("set-cookie").split(";")[0];
    for (const name of ["AbuseIPDB", "unknown", "constructor", null, ["Tor"]])
      assert.equal((await run(name)).status, 400);
    assert.equal(await check("MaxMind"), "Updates disabled");
    const config = structuredClone(backend.store.config);
    config.osintMode = "active";
    config.providers = providerNames;
    config.quotas.AbuseIPDB.minute = 1;
    config.quotas.IPinfo.day = 0;
    config.notify = config.trigger = true;
    const save = async () =>
      assert.equal((await post({ action: "settings", config })).status, 200);
    await save();
    assert.equal((await run("AbuseIPDB", { ip: "1.1.1.1" })).status, 400);
    assert.equal(await check("IPinfo"), "Rate limited");
    assert.equal(await check("GeoLite2"), "City unavailable · ASN unavailable");
    assert.deepEqual(calls, []);
    config.quotas.IPinfo.day = 100;
    await save();
    // Real HTTP cooldowns must block subsequent tests even after a limit edit.
    const denied = await (await run("IPinfo")).json();
    assert.equal(denied.status, "Rate limited");
    assert.ok(denied.retryAt > Date.now());
    await save();
    assert.equal(await check("IPinfo"), "Rate limited");
    assert.equal(calls.length, 1);
    backend.store.db
      .prepare("UPDATE provider_wait SET until=0 WHERE service=?")
      .run("IPinfo");
    calls.length = 0;
    backend.store.record({ ip: providerTestIP, method: "Web login" });
    const before = await state();
    for (const provider of providerNames.slice(1)) {
      assert.equal(await check(provider), "Checked", provider);
      const count = calls.length;
      assert.equal(await check(provider), "Cached", provider);
      assert.equal(calls.length, count);
    }
    const after = await state();
    assert.equal(calls.length, 12);
    assert.ok(calls.includes(providerTestIP));
    assert.equal(after.usage.AbuseIPDB.used.minute, 1);
    assert.ok(after.usage.AbuseIPDB.until);
    assert.equal(after.usage.RDAP.used.day, 2);
    assert.equal(after.usage.MaxMind.used.day, 0);
    for (const key of [
      "all",
      "totals",
      "cases",
      "checks",
      "policy",
      "archivedTests",
    ])
      assert.deepEqual(after[key], before[key], key);
    assert.equal(after.health.delivery, undefined);
    assert.doesNotMatch(JSON.stringify(after), /mock-only|raw-vendor-data/);
    config.providers = [];
    await save();
    assert.equal((await run("AbuseIPDB")).status, 400);
  } finally {
    server.close();
    backend.close();
  }
});
test("HA WebSocket handshake, reconnect, warnings, native bans, six sensors and alert delivery", async (t) => {
  const root = temp(t),
    file = join(root, "ip_bans.yaml");
  writeFileSync(file, "1.1.1.1:\n  banned_at: 2026-01-01T12:00:00\n");
  const db = database(join(root, "sentinel.db"));
  db.action(
    {
      action: "settings",
      config: {
        ...defaults,
        publish: true,
        notify: true,
        threshold: 10,
        trigger: true,
        mobile: "mobile_app_test",
        dashboard: "/sentinel/",
        expiryAlerts: true,
        verifyReconnect: true,
        serviceAlerts: true,
      },
    },
    "admin",
  );
  db.db.close();
  const requests = [],
    payloads = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (b) => (body += b));
    req.on("end", () => {
      requests.push(req.url);
      payloads.push(JSON.parse(body));
      if (req.url === "/api/services/system_log/write") {
        for (const peer of socket.clients)
          peer.send(
            JSON.stringify({
              id: 1,
              type: "event",
              event: {
                event_type: "system_log_event",
                data: { message: [JSON.parse(body).message] },
              },
            }),
          );
      }
      res.end("{}");
    });
  });
  let connections = 0;
  const socket = new WebSocketServer({ server });
  socket.on("connection", (ws) => {
    connections++;
    const send = (m) => ws.send(JSON.stringify(m));
    send({ type: "auth_required" });
    ws.on("message", (buf) => {
      const m = JSON.parse(buf);
      if (m.type === "auth" && m.access_token === "fake")
        send({ type: "auth_ok" });
      if (m.event_type === "ha_sentinel_version") {
        send({
          id: m.id,
          type: "event",
          event: { event_type: m.event_type, data: { version: "2.1.0" } },
        });
      }
      if (m.event_type === "system_log_event") {
        send({ id: 1, type: "result", success: true });
        for (let i = 0; i < 2; i++)
          send({
            id: 1,
            type: "event",
            event: { event_type: "system_log_event", data: log },
          });
      }
    });
  });
  const base = await listen(server);
  const backend = await makeApp(
    {
      DATA_DIR: root,
      HA_URL: base,
      HA_TOKEN: "fake",
      HA_BAN_FILE: file,
      ADMIN_PASSWORD: "fake-only-for-tests",
    },
    [],
  );
  try {
    for (let i = 0; i < 100 && requests.length < 9; i++) await sleep(30);
    assert.equal(requests.filter((r) => r.includes("/states/")).length, 6);
    assert.ok(requests.includes("/api/events/ha_sentinel_alert"));
    assert.ok(requests.includes("/api/services/notify/mobile_app_test"));
    assert.equal(
      requests.filter((p) => p.includes("persistent_notification")).length,
      1,
    );
    assert.equal(backend.store.source(source).length, 2);
    const buttons =
      payloads[requests.indexOf("/api/services/notify/mobile_app_test")].data
        .actions;
    assert.deepEqual(
      buttons.map((x) => x.action),
      ["URI", "URI", "URI"],
    );
    assert.match(buttons[2].uri, /sentinel=1-block$/);
    const response = await listenForTest();
    const updated = await response.json();
    assert.equal(updated.policy[0].status, "native");
    assert.equal(updated.health.companionVersion, "2.1.0");
    assert.ok(updated.health.companionSeen > 0);
    assert.equal(updated.health.logCheck, "Verified");
    assert.equal(backend.store.source(source).length, 2);
    backend.store.db.exec(
      "UPDATE schedule SET last=last-61000 WHERE name='log-test'",
    );
    for (const peer of socket.clients) peer.close();
    for (let i = 0; i < 180 && backend.store.source(source).length < 4; i++)
      await sleep(100);
    assert.equal(connections, 2);
    for (
      let i = 0;
      i < 50 &&
      requests.filter((r) => r.endsWith("/system_log/write")).length < 2;
      i++
    )
      await sleep(30);
    assert.equal(
      requests.filter((r) => r.endsWith("/system_log/write")).length,
      2,
    );
    assert.equal(
      backend.store.db
        .prepare("SELECT status FROM stream_log ORDER BY rowid DESC LIMIT 1")
        .get().status,
      "Recovered",
    );
    assert.equal(backend.store.source(source).length, 4);
  } finally {
    backend.close();
    socket.close();
    server.close();
  }

  async function listenForTest() {
    const appServer = createServer(backend.app);
    t.after(() => appServer.close());
    const url = await listen(appServer);
    const response = await fetch(url + "/api/login", {
      method: "POST",
      headers: { "content-type": "application/json", "x-sentinel": "1" },
      body: JSON.stringify({ password: "fake-only-for-tests" }),
    });
    const cookieForTest = response.headers.get("set-cookie").split(";")[0];
    const check = (confirmed) =>
      fetch(url + "/api/action", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-sentinel": "1",
          cookie: cookieForTest,
        },
        body: JSON.stringify({ action: "verify-logs", confirmed }),
      });
    assert.equal((await check(false)).status, 400);
    assert.equal((await check(true)).status, 200);
    assert.equal((await check(true)).status, 400);
    await sleep(60);
    return fetch(url + "/api/state", { headers: { cookie: cookieForTest } });
  }
});
