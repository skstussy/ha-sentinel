import test from "node:test";
import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import { database } from "../store.mjs";
import { requestBudget } from "../limits.mjs";
import { collector } from "../collector.mjs";
import { intelligence } from "../intel.mjs";
import { parseArchive } from "../archive-worker.mjs";
import {
  day,
  historicalTestIP as relay,
  historicalTestDay as date,
  quotaDefaults,
  utcDay,
} from "../shared.mjs";
import {
  campaigns,
  historyMatrix,
  deviceContext,
  providerStatus,
} from "../src/revision.mjs";

function setup(t) {
  const s = database(":memory:");
  t.after(() => s.db.close());
  return s;
}
test("provider backoff survives reinitialization, retains longer waits and recovers without logging errors verbatim", (t) => {
  const s = setup(t);
  let now = Date.now();
  const open = () =>
      requestBudget(
        s.db,
        () => quotaDefaults,
        () => now,
      ),
    name = "ExoneraTor";
  let b = open();
  for (let n = 0; n < 3; n++) b.outcome(name, "redacted detail");
  const h = b.history()[name];
  assert.equal(h.consecutive, 3);
  assert.equal(h.backoff, now + 900000);
  assert.equal(h.lastError, "Unavailable");
  assert.equal(providerStatus(b.usage()[name], h, now, true), "Backoff");
  b.observe(
    name,
    new Response("", { status: 429, headers: { "Retry-After": "3600" } }),
  );
  b = open();
  assert.throws(() => b.take(name), /Rate limited/);
  assert.equal(b.usage()[name].until, now + 3600000);
  now += 3600001;
  b.take(name);
  b.outcome(name, "Checked");
  assert.equal(b.history()[name].consecutive, 0);
  assert.equal(
    b.history()[name].hours.reduce((n, x) => n + x.failed, 0),
    3,
  );
  now += 8 * day;
  assert.deepEqual(b.history()[name].hours, []);
});
test("historical provider failures stay distinct and do not generate a negative or a second request during cooldown", async (t) => {
  const cases = [
    ["Server problem", "Historical database error"],
    ["Result is inconclusive", "Inconclusive history"],
    [
      "Result is negative We did not find IP address " +
        relay +
        " on or within a day of 2011-02-03",
      "Unverified historical response",
    ],
    [new DOMException("expired", "TimeoutError"), "Timed out"],
  ];
  for (const [page, expected] of cases) {
    const s = setup(t);
    s.action(
      {
        action: "settings",
        config: { ...s.config, osintMode: "active", providers: ["ExoneraTor"] },
      },
      "test",
    );
    const budget = requestBudget(s.db);
    const intel = intelligence(
      {},
      {},
      {},
      async () => {
        if (typeof page !== "string") throw page;
        return page;
      },
      undefined,
      undefined,
      budget,
      s,
    );
    const check = () => intel(relay, ["ExoneraTor"], false, false, date);
    const r = await check();
    assert.equal(r.diagnostics.ExoneraTor, expected);
    assert.equal(r.observations.ExoneraTor, undefined);
    assert.equal(
      (await intel.preview([relay], ["ExoneraTor"], date))[0].requests,
      0,
    );
    assert.equal((await check()).diagnostics.ExoneraTor, "Rate limited");
    assert.equal(budget.history().ExoneraTor.lastError, expected);
    assert.equal(budget.usage().ExoneraTor.requests, 1);
  }
});
test("CollecTor sends just the archive month, coalesces downloads and retains the prior index after a failed refresh", async (t) => {
  const s = setup(t);
  let now = Date.now(),
    calls = 0;
  const b = requestBudget(
    s.db,
    () => quotaDefaults,
    () => now,
  );
  const other = "1.1.1.1",
    reviews = {
      state: () => ({
        items: [relay, other].map((ip) => ({
          ip,
          review: {},
          banned: Date.parse(date),
        })),
      }),
    };
  const open = () =>
    collector(
      s,
      reviews,
      b,
      async (url, opts) => {
        assert.equal(
          url,
          "https://collector.torproject.org/archive/exit-lists/exit-list-2010-01.tar.xz",
        );
        assert.equal(opts.redirect, "error");
        return ++calls === 1
          ? new Response("sample")
          : new Response(null, {
              headers: { "content-length": String(33 * 1024 * 1024) },
            });
      },
      () => now,
      async () => ({ snapshots: 2, days: [[date, [relay]]] }),
    );
  let a = open();
  assert.ok(a.start("192.0.2.5", date).error);
  assert.ok(a.start(relay, utcDay(now)).error);
  assert.ok(a.start(other, "2010-01-02").error);
  assert.equal(a.start(relay, date).phase, "Downloading");
  assert.ok(a.start(other, date).error);
  const finish = async () => {
    for (
      let i = 0;
      i < 100 && ["Downloading", "Indexing"].includes(a.state().phase);
      i++
    )
      await sleep(5);
  };
  await finish();
  assert.equal(a.info(relay, date).match, true);
  a.stop();
  a = open();
  assert.equal(a.info(other, date).match, false);
  assert.equal(a.start(other, date).phase, "Cached");
  assert.equal(calls, 1);
  s.action(
    { action: "settings", config: { ...s.config, retention: 90 } },
    "test",
  );
  now += 31 * day;
  a.start(relay, date);
  await finish();
  assert.equal(calls, 2);
  assert.equal(a.info(relay, date).match, true);
  assert.equal(b.history().CollecTor.lastError, "Invalid archive");
  now += 190 * day;
  a.purge();
  assert.equal(a.info(relay, date).match, null);
  assert.equal(s.db.prepare("SELECT count(*) n FROM tor_days").get().n, 0);
});
test("malformed compressed archive is rejected", async () => {
  await assert.rejects(parseArchive(Buffer.from("invalid archive"), "2026-01"));
});
test("bulk case edits roll back stale revisions and survive decisions without changing bans", (t) => {
  const s = setup(t),
    ips = ["192.0.2.1", "192.0.2.2"];
  for (const ip of ips) s.record({ ip, method: "Web login" });
  const update = (revision, params) =>
    s.action(
      {
        action: "case-meta",
        items: ips.map((ip, i) => ({ ip, revision: revision[i] })),
        ...params,
      },
      "test",
    );
  assert.ok(update([0, 1], { pin: true }));
  assert.equal(s.hub.summary().length, 0);
  assert.ok(update([0, 0], { tag: "<invalid>" }));
  assert.equal(update([0, 0], { tag: "Device check" }), undefined);
  assert.equal(update([1, 1], { pin: true }), undefined);
  assert.equal(update([2, 2], { days: 7 }), undefined);
  assert.equal(
    s.action(
      {
        action: "case-file",
        ip: ips[0],
        revision: 3,
        stage: "Resolved",
        note: "",
        reason: "Verified locally",
        attachment: "",
      },
      "test",
    ),
    undefined,
  );
  for (const row of s.hub.summary()) {
    assert.equal(row.pinned, true);
    assert.deepEqual(row.tags, ["Device check"]);
    assert.ok(row.due > Date.now() + 6 * day);
  }
  assert.equal(s.state({}).policy.length, 0);
  assert.ok(s.action({ action: "storage-maintenance" }, "test"));
  assert.equal(
    s.action({ action: "storage-maintenance", confirmed: true }, "test"),
    undefined,
  );
  assert.equal(s.hub.summary().length, 2);
});
test("shared networks need a second clue and dated activity, and evidence is never projected into the past", () => {
  const now = Date.now(),
    a = { ip: "192.0.2.1", method: "Web login", time: now - day },
    b = { ...a, ip: "192.0.2.2" };
  assert.equal(campaigns([a, b]).length, 1);
  assert.equal(campaigns([a, { ...b, method: "Mobile" }]).length, 0);
  assert.equal(campaigns([a, { ...b, time: now }]).length, 0);
  assert.equal(campaigns([a, { ...b, time: null }]).length, 0);
  const [ban, prev, current] = historyMatrix(
    [
      { name: "AbuseIPDB", score: 55, at: now - 60000 },
      { name: "AbuseIPDB", score: 88, at: now },
      { name: "Tor", tor: false, at: now },
    ],
    a.time,
    now,
    72,
  );
  assert.equal(ban.abuse, undefined);
  assert.equal(prev.abuse, "55%");
  assert.equal(current.abuse, "88%");
  assert.equal(current.tor, "No match");
  assert.equal(
    deviceContext(
      {
        now,
        registry: [{ kind: "Device", target: b.ip }],
        all: [{ ...b, source: "Home Assistant log", asn: 64500 }],
      },
      a.ip,
      [a],
      { asn: 64500 },
    ).networks,
    1,
  );
});
