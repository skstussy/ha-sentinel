import { test } from "node:test";
import assert from "node:assert/strict";
import { setTimeout as wait } from "node:timers/promises";
import { database } from "../store.mjs";
import { requestBudget } from "../limits.mjs";
import { intelligence } from "../intel.mjs";
import { ipTools } from "../iptools.mjs";
import { exonerator, historicalDays, lifetime } from "../anonymity.mjs";
import {
  providerTestIP as ip,
  day,
  signalConfidence,
  networkEvidence,
  utcDay,
} from "../shared.mjs";
const providers = ["X4BNet", "ProxyCheck", "ipapi.is", "ExoneraTor"];
function setup(t, transport, opts = {}) {
  const store = database(":memory:");
  const config = structuredClone(store.config);
  config.osintMode = "active";
  config.providers = providers;
  const save = () =>
    assert.equal(
      store.action({ action: "settings", config }, "test"),
      undefined,
    );
  save();
  const budget = requestBudget(store.db, () => store.config.quotas);
  const service = () =>
    intelligence({}, opts, {}, transport, undefined, undefined, budget, store);
  t.after(() => store.db.close());
  return { store, budget, config, save, service, intel: service() };
}
test("X4BNet shares per-family downloads across jobs and reloads, refuses invalid and expired lists", async (t) => {
  const calls = [];
  const { intel, service, store, budget, config, save } = setup(
    t,
    async (url) => {
      calls.push(url);
      return url.endsWith("ipv6.txt")
        ? "2001:4860::/32"
        : "8.8.8.0/24\n1.1.1.0/24";
    },
  );
  const check = (a, s = intel, passive = false) =>
    s(a, ["X4BNet"], false, passive);
  assert.equal((await check(ip, intel, true)).diagnostics.X4BNet, "Not cached");
  const result = await Promise.all(
    Array.from({ length: 12 }, (_, i) => check("8.8.8." + (i + 1))),
  );
  assert.ok(result.every((x) => x.vpn === true));
  assert.equal(
    result.filter((x) => x.diagnostics.X4BNet === "Checked").length,
    1,
  );
  assert.equal((await check("2001:4860:4860::8888")).vpn, true);
  const absent = await check("9.9.9.9", service(), true);
  assert.equal(absent.vpn, undefined);
  assert.equal(absent.observations.X4BNet.vpn, false);
  assert.equal(networkEvidence(absent)[0].rangeMiss, true);
  assert.equal(budget.usage().X4BNet.used.day, 2);
  assert.ok(calls.every((x) => x.match(/\/output\/vpn\/ipv[46]\.txt$/)));
  store.db.exec("UPDATE vpn_lists SET observed=1");
  config.osintMode = "passive";
  save();
  assert.equal(
    (await check(ip, service(), true)).diagnostics.X4BNet,
    "Not cached",
  );
  assert.equal(calls.length, 2);
});
test("bad feed, unavailable flags and provider errors stay unknown", async (t) => {
  const { intel, store } = setup(
    t,
    async (url) =>
      url.includes("X4BNet")
        ? "0.0.0.0/0"
        : url.includes("ipapi")
          ? { ip, is_vpn: "false" }
          : { status: "ok", [ip]: { detections: { proxy: "yes" } } },
    { ipapi_is: "fixture" },
  );
  const r = await intel(ip, providers);
  assert.deepEqual(r.providers, []);
  assert.equal(
    store.db.prepare("SELECT count(*) n FROM provider_cache").get().n,
    0,
  );
  assert.equal(store.db.prepare("SELECT count(*) n FROM vpn_lists").get().n, 0);
});
test("free tier caps apply even with a larger saved budget, pauses and missing keys prevent requests", async (t) => {
  let count = 0;
  const { store, budget, intel, config, save } = setup(t, async () => count++);
  config.quotas.ProxyCheck.day = 1000;
  config.quotas.ProxyCheck.minute = 10;
  save();
  assert.equal(budget.usage().ProxyCheck.limits.day, 100);
  const insert = store.db.prepare(
    "INSERT INTO provider_calls VALUES('ProxyCheck',?)",
  );
  for (let i = 0; i < 100; i++) insert.run(Date.now() - 120000 - i * 60000);
  const r = await intel(ip, providers.slice(1));
  assert.equal(r.diagnostics.ProxyCheck, "Rate limited");
  assert.equal(r.diagnostics["ipapi.is"], "Missing key");
  assert.equal(count, 0);
  config.quotas.X4BNet.day = 0;
  save();
  assert.equal(
    (await intel(ip, ["X4BNet"])).diagnostics.X4BNet,
    "Rate limited",
  );
  for (const a of ["192.0.2.9", "127.0.0.1", "::1", "::ffff:10.0.0.2"])
    assert.deepEqual(await intel(a, providers), {});
  assert.equal(count, 0);
});
test("operator names, disagreement, cache lifetimes, private credentials and health", async (t) => {
  let count = 0;
  const opts = { proxycheck: "test-value", ipapi_is: "test-value" };
  const { store, intel, service, config, save, budget } = setup(
    t,
    async (url, h) => {
      count++;
      if (url.includes("ipapi.is")) {
        assert.equal(h.Authorization, "Bearer " + opts.ipapi_is);
        assert.ok(!url.includes(opts.ipapi_is));
        return {
          ip,
          is_vpn: true,
          vpn: { service: "Test VPN" },
          is_proxy: false,
          is_tor: false,
        };
      }
      assert.equal(new URL(url).searchParams.get("key"), opts.proxycheck);
      return {
        status: "ok",
        [ip]: {
          operator: { name: "Example service" },
          detections: { vpn: false, proxy: true, tor: false },
        },
        discard: "unused-data",
      };
    },
    opts,
  );
  const names = providers.slice(1, 3);
  const r = await intel(ip, names);
  assert.equal(r.observations["ipapi.is"].privacyService, "Test VPN");
  assert.equal(r.observations.ProxyCheck.privacyService, "Example service");
  assert.deepEqual(signalConfidence(networkEvidence(r), "vpn"), {
    yes: 1,
    total: 2,
    label: "Conflicting",
  });
  assert.equal(signalConfidence(networkEvidence(r), "relay").label, "Unknown");
  assert.equal(signalConfidence(networkEvidence(r), "tor").label, "No signal");
  const positive = [{ provider: "X4BNet", vpn: true }];
  assert.equal(
    signalConfidence([...positive, ...positive], "vpn").label,
    "Suspected",
  );
  assert.equal(
    signalConfidence(
      [...positive, { provider: "ProxyCheck", vpn: true }],
      "vpn",
    ).label,
    "Confirmed",
  );
  assert.equal(
    (await service()(ip, names, true)).diagnostics.ProxyCheck,
    "Cached",
  );
  assert.equal(count, 2);
  const cache = store.db.prepare("SELECT * FROM provider_cache").all();
  assert.doesNotMatch(
    JSON.stringify([cache, r, store.state({})]),
    /test-value|unused-data/,
  );
  for (const name of names) store.saveManual(ip, name, r.observations[name]);
  const saved = store.state({}).manualSignals;
  assert.equal(
    saved.find((x) => x.provider === "ipapi.is").privacyService,
    "Test VPN",
  );
  assert.equal(saved.length, 2);
  assert.doesNotMatch(
    JSON.stringify(store.reputation(ip)),
    /Test VPN|Example service/,
  );
  const c = cache.find((r) => r.service === "ProxyCheck");
  assert.equal(c.expires - c.observed, 900000);
  assert.equal(lifetime("ProxyCheck", { vpn: false }), 3600000);
  assert.equal(lifetime("ipapi.is", {}), day);
  config.proxyMinutes = 1;
  config.cleanMinutes = 10;
  save();
  store.db.exec(
    "UPDATE provider_cache SET observed=observed-61000 WHERE service='ProxyCheck'",
  );
  await intel(ip, names);
  assert.equal(count, 3);
  assert.equal(budget.usage().ProxyCheck.used.day, 2);
  assert.equal(budget.usage()["ipapi.is"].used.day, 1);
});
const date = "2024-01-01";
const negative = (day) =>
  "Result is negative We did not find IP address " +
  ip +
  " on or within a day of " +
  day +
  ".";
test("ExoneraTor distinguishes historical permission from relay membership and service failure", async () => {
  const html =
    "Result is positive We found one or more Tor relays on IP address " +
    ip +
    " on or within a day of " +
    date +
    ".";
  for (const [permission, expected] of [
    ["Yes", true],
    ["No", false],
    ["Unknown", undefined],
  ]) {
    const r = await exonerator(
      ip,
      date,
      async () =>
        html +
        "<tr><td>" +
        date +
        " 00:00:00</td><td>sample</td><td>id</td><td>relay</td><td>" +
        permission +
        "</td></tr>",
    );
    assert.equal(r.historicalExit, expected);
    assert.equal(r.historicalRelay, true);
    assert.equal(r.tor, undefined);
  }
  for (const text of [
    "Server problem",
    negative(date).replace(ip, "1.1.1.1"),
    negative("2024-01-03"),
    "Result is inconclusive",
  ]) {
    await assert.rejects(exonerator(ip, date, async () => text));
  }
  assert.deepEqual(
    historicalDays([{ time: Date.now() }], { banned: null }),
    [],
  );
});
test("historical checks require an explicit retained date, persist only typed evidence and never affect statistics", async (t) => {
  let calls = 0;
  const { store, budget, intel } = setup(t, async (url) => {
    calls++;
    const u = new URL(url);
    assert.equal(u.hostname, "metrics.torproject.org");
    assert.equal(u.searchParams.get("ip"), ip);
    return negative(u.searchParams.get("timestamp"));
  });
  const tools = ipTools(
    store,
    intel,
    () => [{ ip, banned: Date.parse(date), review: {} }],
    budget.usage,
  );
  t.after(() => tools.stop());
  const before = store.sensors();
  const args = { ip, confirmed: true, providers: ["ExoneraTor"] };
  for (const body of [
    args,
    { ...args, date: "2024-01-02" },
    { ...args, date: utcDay(Date.now()) },
    { ips: [ip], confirmed: true, providers: args.providers },
  ]) {
    assert.ok((await tools.run(body)).error);
  }
  await intel(ip, args.providers);
  assert.equal(calls, 0);
  assert.deepEqual((await tools.evaluate(ip)).historicalDays, [
    { date, source: "Ban" },
  ]);
  for (const status of ["Checked", "Cached"]) {
    const { job } = await tools.run({ ...args, date });
    for (let i = 0; i < 40 && !tools.list().find((j) => j.id === job)?.end; i++)
      await wait(5);
    assert.equal(
      tools.list().find((j) => j.id === job).status.ExoneraTor,
      status,
    );
  }
  assert.equal(calls, 1);
  const r = await tools.evaluate(ip);
  assert.equal(r.history.length, 1);
  assert.match(r.history[0].label, /2024-01-01 UTC ±1 day · No relay found/);
  assert.doesNotMatch(JSON.stringify(r.redacted), /2024-01-01/);
  assert.ok(!r.analysis.flags.includes("tor"));
  assert.equal(store.state({}).manualSignals[0].historyDate, date);
  assert.deepEqual(store.sensors(), before);
  const later = await intel(ip, args.providers, false, false, "2024-01-03");
  assert.equal(later.diagnostics.ExoneraTor, "Rate limited");
});

test("ipapi.is denial starts a shared cooldown and a retry cannot bypass it", async (t) => {
  let calls = 0;
  const names = ["ipapi.is"];
  const { intel, service, budget } = setup(
    t,
    async (url, h, plain, observe) => {
      calls++;
      observe(new Response(null, { status: 403 }));
      throw Error("HTTP 403");
    },
    { ipapi_is: "fixture-only" },
  );
  assert.equal(
    (await intel(ip, names)).diagnostics["ipapi.is"],
    "Access denied",
  );
  assert.equal(
    (await service()("1.1.1.1", names, true)).diagnostics["ipapi.is"],
    "Rate limited",
  );
  assert.ok(budget.usage()["ipapi.is"].until > Date.now());
  assert.equal(calls, 1);
});
