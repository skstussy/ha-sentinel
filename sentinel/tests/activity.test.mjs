import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { database } from "../store.mjs";
import { providerTestIP as ip, day } from "../shared.mjs";
import { decisionClues, networkContext } from "../src/insights.mjs";
import { proxyCheck, ipapi } from "../anonymity.mjs";

test("batch and aggregate outcomes survive reopening without persisting targets or resuming a job", (t) => {
  const root = mkdtempSync(join(tmpdir(), "sentinel-activity-"));
  const file = join(root, "temporary.db");
  let store = database(file);
  t.after(() => {
    store.db.close();
    rmSync(root, { recursive: true, force: true });
  });
  const a = store.activity,
    at = Date.now();
  a.job({
    ip,
    id: "one",
    start: at,
    batch: "sample",
    phase: "Running",
    providers: ["IPinfo"],
    status: {},
    done: 0,
  });
  a.job({
    ip,
    id: "two",
    start: at,
    batch: "sample",
    phase: "Complete",
    end: at,
    providers: ["IPinfo"],
    status: { IPinfo: "Cached" },
    done: 1,
  });
  for (const key of ["success", "cache", "failed", "skipped", "waits"])
    a.record("IPinfo", key, 13, at);
  store.db.close();
  store = database(file);
  const snapshot = store.activity.snapshot(0);
  assert.equal(snapshot.runs[0].interrupted, 1);
  assert.equal(snapshot.runs[0].active, 0);
  assert.equal(snapshot.runs[0].sources, 2);
  assert.equal(snapshot.runs[0].hits, 1);
  assert.equal(snapshot.totals.IPinfo.elapsed, 13);
  assert.equal(snapshot.totals.IPinfo.failed, 1);
  assert.equal(snapshot.totals.IPinfo.hits, 1);
  assert.equal(snapshot.totals.IPinfo.lastOk, at);
  assert.ok(!JSON.stringify(snapshot).includes(ip));
  store.activity.purge(at + 1);
  assert.equal(store.activity.snapshot(0).runs.length, 0);
});
test("local listing history ignores repeated snapshots, stale, missing and wrong-family files", (t) => {
  const store = database(":memory:");
  t.after(() => store.db.close());
  const a = store.activity,
    f = { id: "Sample", feed: "IPsum", usable: true, family: 4 },
    hits = [{ feed: "IPsum", score: 3 }];
  a.compare(ip, [f], hits, 1);
  a.compare(ip, [f], hits, 2);
  for (const options of [{ family: 6 }, { usable: false }, { stale: true }])
    a.compare(ip, [{ ...f, ...options }], [], 3);
  a.compare(ip, [f], [], 4);
  a.compare(ip, [f], [], 5);
  assert.deepEqual(
    a.history(ip, 0).map((r) => [r.at, r.score]),
    [
      [4, 0],
      [1, 3],
    ],
  );
  a.purge(5);
  assert.deepEqual(a.history(ip, 0), []);
});
test("provider flags, hosting and residential context remain independent", async () => {
  const a = await proxyCheck(ip, "", async () => ({
    status: "ok",
    [ip]: { detections: { vpn: false, proxy: true, residential_proxy: true } },
  }));
  assert.deepEqual(networkContext(a).tags, ["Proxy", "Residential proxy"]);
  const b = await ipapi(ip, "", async () => ({
    ip,
    is_vpn: false,
    is_mobile: true,
    is_residential_proxy: "false",
  }));
  assert.deepEqual(networkContext(b).tags, ["Residential or mobile"]);
  assert.deepEqual(networkContext({ org: "DigitalOcean Example" }).tags, [
    "Hosting",
  ]);
  assert.deepEqual(
    networkContext({ vpn: true }, { signals: { vpn: false } }).tags,
    [],
  );
  assert.equal(
    networkContext({ networkType: "Residential ISP" }).hosting,
    false,
  );
});
test("device clues require matching logs and never count a simulation or grant access", () => {
  const now = Date.now(),
    log = {
      ip,
      source: "Home Assistant log",
      agent: "Example",
      time: now,
      method: "WebSocket",
      asn: 64500,
    };
  const other = "192.0.2.1";
  const state = {
    now,
    registry: [
      { kind: "Device", target: ip, agent: "Example" },
      { kind: "Device", target: other },
    ],
    all: [{ ...log, ip: other }],
  };
  const rows = [
    log,
    log,
    { ...log, time: now - day },
    { ...log, source: "Simulation" },
  ];
  const d = decisionClues(state, ip, rows, { time: now }, log);
  assert.equal(d.near, 2);
  assert.ok(d.peer && d.linked && d.recurring);
  state.registry[0].agent = "Different";
  assert.equal(
    decisionClues(state, ip, rows, { time: now }, log).mismatch,
    true,
  );
  assert.equal(decisionClues(state, ip, rows, {}, log).linked, false);
});
