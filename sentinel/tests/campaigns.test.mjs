import test from "node:test";
import assert from "node:assert/strict";
import { setTimeout as wait } from "node:timers/promises";
import { database } from "../store.mjs";
import { proxyCheck, ipapi, lifetime, vpnLists } from "../anonymity.mjs";
import { providerTestIP as ip, vpnProfile, day } from "../shared.mjs";
import { campaignGroups, compareVPN } from "../src/insights.mjs";
import { ipTools } from "../iptools.mjs";
import { banReviews } from "../bans.mjs";
import { configSchema } from "../security.mjs";

function setup(t) {
  const s = database(":memory:");
  const config = {
    ...s.config,
    providers: ["ProxyCheck", "ipapi.is"],
    osintMode: "active",
  };
  assert.equal(s.action({ action: "settings", config }, "fixture"), undefined);
  t.after(() => s.db.close());
  return s;
}
test("private tunnel requires distinct current signals without counterevidence", () => {
  const at = Date.now(),
    yes = { vpn: true, at },
    host = { ...yes, cloud: true };
  const assess = (more) =>
    vpnProfile({ ProxyCheck: host, ...more }, {}, at).assessment;
  assert.equal(assess({}).candidate, false);
  assert.equal(assess({ IPinfo: yes }).candidate, true);
  for (const alt of [
    { vpn: false },
    { vpn: true, at: at - day * 5 },
    { ...yes, vpnKind: "vpn_server" },
    { ...yes, privacyService: "Fixture" },
    { ...yes, tor: true },
    { ...yes, operatorKnown: true },
  ]) {
    assert.equal(assess({ "ipapi.is": { at, ...alt } }).candidate, false);
  }
  assert.equal(
    assess({ IPinfo: yes, "ipapi.is": { at, vpn: false } }).candidate,
    false,
  );
  assert.equal(
    vpnProfile(
      { GreyNoise: { noise: true, at } },
      { hits: [{ feed: "MISP", stale: false }] },
      at,
    ).assessment.kind,
    "Possible scanner",
  );
});
test("provider metadata is bounded, only typed context survives manual save", async (t) => {
  const s = setup(t),
    at = Date.now();
  const result = await proxyCheck(ip, "", async () => ({
    status: "ok",
    [ip]: {
      detections: { vpn: true, confidence: 88 },
      device_estimate: { address: 4, subnet: -1 },
      attack_history: {
        login_attempt: 5,
        registration_attempt: 1e12,
        detail: "hidden",
      },
      detection_history: {
        anonymous: { delisted: true, date: new Date(at - day).toISOString() },
      },
      operator: {
        name: "Fixture",
        additional_operators: ["Sample", "<invalid>"],
        services: ["datacenter_vpns", "residential_proxies", "unknown"],
      },
    },
  }));
  assert.equal(result.detectionConfidence, 88);
  assert.equal(result.deviceEstimate, 4);
  assert.equal(result.subnetEstimate, undefined);
  assert.equal(result.registrationReports, undefined);
  assert.equal(result.withdrawal, at - day);
  assert.equal(result.otherOperators, "Sample");
  assert.equal(result.operatorServices, "datacenter_vpns, residential_proxies");
  assert.ok(s.saveManual(ip, "ProxyCheck", { ...result, at }));
  const [v] = s.reputation(ip);
  assert.equal(v.loginReports, 5);
  assert.equal(v.operatorKnown, true);
  assert.doesNotMatch(JSON.stringify(v), /hidden|Fixture|Sample/);
  for (const value of [false, 0, "0", "false"]) {
    const r = await ipapi(ip, "", async () => ({
      ip,
      is_vpn: value,
      is_proxy: false,
      vpn: { type: "exit_node" },
    }));
    assert.notEqual(r.vpn, true);
    assert.equal(r.vpnKind, undefined);
  }
});
test("range snapshots never backdate, expire after a day, and survive reload", async (t) => {
  const s = setup(t),
    lists = vpnLists(s.db),
    at = Date.now() - day * 2;
  s.db
    .prepare("INSERT INTO vpn_lists VALUES(?,?,?)")
    .run("ipv4", at, ip + "/32");
  await lists(ip, async () => "1.1.1.1/32");
  const read = vpnLists(s.db).historical;
  assert.equal(read(ip, at - 1), null);
  assert.deepEqual(read(ip, at + 1), { at, match: true });
  assert.equal(read(ip, at + day), null);
  assert.equal(read(ip, Date.now()).match, false);
});
test("cache overrides may only shorten general lifetimes", (t) => {
  const s = setup(t),
    c = {
      ...s.config,
      cacheHours: 6,
      providerHours: { "ipapi.is": 2, IPinfo: 12 },
    };
  assert.ok(configSchema.safeParse(c).success);
  assert.equal(lifetime("ipapi.is", {}, c), day / 12);
  assert.equal(lifetime("IPinfo", {}, c), day / 4);
  assert.equal(
    configSchema.safeParse({ ...c, providerHours: { Tor: 5 } }).success,
    false,
  );
});
test("temporal comparisons deduplicate cache and require fresh convergence", () => {
  const now = Date.now(),
    rows = [];
  for (let i = 1; i <= 6; i++)
    rows.push({ name: "ProxyCheck", at: now - i * day, vpn: true });
  rows.push(
    { ...rows[0] },
    { name: "ipapi.is", at: now - day + 20, vpn: false },
    { name: "X4BNet", at: now - 1, vpn: false },
  );
  const view = () => compareVPN(rows, now, 7);
  assert.equal(view().checks, 8);
  assert.equal(view().unresolved, true);
  assert.equal(view().providers.find((p) => p.name === "X4BNet").neutral, 1);
  assert.equal(compareVPN(rows, now + 10 * day, 30).resolved, 0);
  rows.push({ name: "ipapi.is", at: now - 200, vpn: true });
  assert.equal(view().resolved, 0);
  rows.push({ name: "ProxyCheck", at: now - 100, vpn: true });
  assert.equal(view().resolved, now - 100);
  // If the positive side refreshed first it still counts as a new reading.
  rows.at(-2).at = now - 50;
  assert.equal(view().resolved, now - 50);
});
test("network groups span dates without inventing activity for an undated ban", () => {
  const now = Date.now(),
    a = { ip, asn: 64500, org: "Sample", method: "Login", time: now };
  const s = {
    now,
    all: [
      a,
      { ...a, time: now - day * 14 },
      { ...a, time: now - 500, ip: "1.1.1.1" },
    ],
    bans: {
      items: [
        {
          ip: "192.0.2.1",
          eligible: true,
          review: { GeoLite2: { evidence: { asn: 64500, org: "Sample" } } },
        },
      ],
    },
  };
  const groups = campaignGroups(s);
  assert.equal(groups.length, 1);
  const [g] = groups;
  assert.equal(g.ips.length, 3);
  assert.equal(g.undated, 1);
  assert.equal(g.bursts, 1);
  assert.equal(g.days, 2);
  assert.equal(campaignGroups(s, 7)[0].ips.length, 2);
});
test("ban preview is offline, pending work requires a matching revision after restart", async (t) => {
  const s = setup(t),
    providers = ["ProxyCheck"],
    file = ip + ": {}";
  let calls = 0;
  const intel = async () => {
    calls++;
    return {
      diagnostics: { ProxyCheck: "Cached" },
      observations: {},
      checkedAt: Date.now(),
    };
  };
  intel.preview = async () => [{ name: "ProxyCheck", hits: 1, requests: 0 }];
  const open = () => banReviews(s, intel, { usage: () => ({}) });
  let service = open();
  service.load(file);
  const opts = { revision: service.progress().revision, providers };
  assert.equal((await service.preview(opts)).estimate[0].requests, 0);
  assert.equal(calls, 0);
  assert.equal(service.start(opts), undefined);
  service.stop();
  service = open();
  service.load(file);
  assert.equal(service.progress().remaining, 1);
  await wait(350);
  assert.equal(calls, 1);
  assert.equal(service.progress().remaining, 0);
  service.start(opts);
  service.stop();
  service = open();
  service.load("");
  assert.equal(service.progress().remaining, 0);
  service.stop();
});
test("only outstanding bulk providers resume, cancellation clears checkpoints", async (t) => {
  const s = setup(t),
    bans = () => [{ ip, review: {} }],
    providers = ["ProxyCheck", "ipapi.is"],
    calls = [];
  const intel = async (_, names) => {
    const [name] = names;
    calls.push(name);
    return {
      diagnostics: {
        [name]: name === "ProxyCheck" ? "Cached" : "Rate limited",
      },
    };
  };
  const open = () =>
    ipTools(s, intel, bans, () => ({
      "ipapi.is": { until: Date.now() + day },
    }));
  let tools = open();
  const { batch } = await tools.run({ ips: [ip], providers, confirmed: true });
  await wait(20);
  tools.stop();
  tools = open();
  tools.resume();
  await wait(20);
  assert.deepEqual(calls, [...providers, "ipapi.is"]);
  assert.ok((await tools.run({ cancelBatch: batch })).ok);
  tools.stop();
  tools = open();
  tools.resume();
  assert.deepEqual(tools.list(), []);
  tools.stop();
});
