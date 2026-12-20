import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { database } from "../store.mjs";
import { saveBackup, restore } from "../vault.mjs";
import { quiet, snapshot, due } from "../operations.mjs";
import { intelligence } from "../intel.mjs";
test("encrypted SQLite archives authenticate before restore and never overwrite", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "vault-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const store = database(join(root, "app.db")),
    pass = "unit-test!".repeat(4);
  store.record({ ip: "192.0.2.12", user: "privateMarker123" });
  const src = await saveBackup(store.db, root, pass);
  store.db.close();
  assert.ok(!readFileSync(src).includes("privateMarker123"));
  const out = join(root, "recovered.db");
  await assert.rejects(restore(src, out, "wrong"));
  await restore(src, out, pass);
  await assert.rejects(restore(src, out, pass));
  const copy = database(out);
  assert.equal(copy.source("192.0.2.12")[0].user, "privateMarker123");
  copy.db.close();
});
test("incident grouping, assignment, resolution, fresh incidents, sanitized snapshots", () => {
  const store = database(":memory:");
  const raw = {
    ip: "192.0.2.2",
    user: "privateMarker123",
    method: "Web login",
  };
  for (let n = 0; n < 8; n++) store.record(raw);
  const s = store.state({ connected: true });
  assert.equal(s.cases.length, 1);
  assert.equal(s.cases[0].attempts, 8);
  const output = snapshot(store, { connected: true });
  assert.ok(output.values.brute_force_detected);
  assert.ok(
    !JSON.stringify(output).includes(raw.ip) &&
      !JSON.stringify(output).includes(raw.user),
  );
  const body = {
    action: "case",
    incident: s.cases[0].id,
    owner: "Analyst",
    stage: "Resolved",
    note: "Checked",
  };
  assert.equal(store.action(body, "admin"), undefined);
  assert.equal(store.state({}).cases[0].history[0].text, "Checked");
  assert.equal(store.sensors().threat_score, 0);
  store.record(raw);
  assert.notEqual(store.source(raw.ip)[0].incident, body.incident);
  assert.equal(due(store, "daily", 86400000, 1234567890), true);
  assert.equal(due(store, "daily", 86400000, 1234567891), false);
  store.db.close();
});
test("quiet hours span midnight and permit daylight", () => {
  const c = { quiet: true, quietStart: 22, quietEnd: 7 };
  assert.equal(quiet(c, new Date().setHours(0)), true);
  assert.equal(quiet(c, new Date().setHours(10)), false);
});
test("conflicting intelligence, cache refresh and local request counters", async () => {
  const health = {};
  let calls = 0;
  const intel = intelligence(
    { ABUSEIPDB_KEY: "mock", IPINFO_TOKEN: "mock" },
    {},
    health,
    async (url) => {
      calls++;
      return url.includes("abuseipdb")
        ? { data: { countryCode: "GB" } }
        : { country: "US" };
    },
  );
  const p = ["AbuseIPDB", "IPinfo"];
  const a = await intel("8.8.8.8", p);
  assert.deepEqual(a.conflicts, ["cc"]);
  assert.ok(a.observations.IPinfo.at);
  await intel("8.8.8.8", p);
  assert.equal(calls, 2);
  await intel("8.8.8.8", p, true);
  assert.equal(calls, 4);
  assert.match(health["IPinfo usage"], /^2 requests/);
});
