import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { database } from "../store.mjs";
import { saveBackup, restore } from "../vault.mjs";
import { quiet, snapshot, due } from "../operations.mjs";
import { intelligence } from "../intel.mjs";
import { addressKind, parseLog } from "../security.mjs";
test("archiving one documentation event clears dashboard and snapshots, survives restart and restores notes", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-archive-"));
  const file = join(dir, "store.db");
  let store = database(file);
  t.after(() => {
    store.db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const input = parseLog({
    name: "homeassistant.components.http.ban",
    message: [
      "Login attempt or request with invalid authentication from example.invalid (192.0.2.7).",
    ],
  });
  const { id, ip } = store.record(input);
  store.action({ action: "note", id, note: "Simulated login" }, "admin");
  const archive = { action: "archive-test", confirmed: true, id, ip };
  const health = { connected: true };
  const bans = ["192.168.1.5"];
  const initial = snapshot(store, health, bans);
  assert.equal(initial.values.failed_logins, 1);
  assert.ok(store.action({ ...archive, confirmed: false }, "admin"));
  assert.ok(store.action({ ...archive, ip: "192.0.2.8" }, "admin"));
  assert.equal(store.action(archive, "admin"), undefined);
  assert.ok(store.action(archive, "admin"));
  store.db.close();
  store = database(file);
  const state = store.state(health, bans);
  assert.deepEqual(state.all, []);
  assert.deepEqual(state.cases, []);
  assert.deepEqual(store.source(ip), []);
  assert.deepEqual([...store.archive()], []);
  assert.equal(state.archivedTests[0].id, id);
  assert.equal(state.audit[0].action, "archive-test");
  const clean = snapshot(store, health, bans);
  assert.deepEqual(clean.last, []);
  assert.deepEqual(clean.countries, []);
  for (const name of [
    "failed_logins",
    "unique_ips",
    "attacks_today",
    "attacks_this_week",
    "monitored_sources",
    "active_incidents",
    "threat_score",
  ])
    assert.equal(clean.values[name], 0, name);
  assert.equal(clean.values.blocked_ips, 1);
  assert.equal(clean.values.last_attack, "unknown");
  assert.equal(clean.values.monitoring_online, true);
  assert.equal(
    store.action({ ...archive, action: "restore-test" }, "admin"),
    undefined,
  );
  assert.deepEqual(snapshot(store, health, bans), initial);
  assert.equal(store.source(ip)[0].notes[0].text, "Simulated login");
  assert.equal(store.state(health).audit[0].action, "restore-test");
  store.action(archive, "admin");
  assert.equal(store.record(input).count, 1);
  store.db.prepare("UPDATE events SET time=0 WHERE id=?").run(id);
  store.purge();
  assert.deepEqual(store.state(health).archivedTests, []);
  assert.equal(store.sensors().failed_logins, 1);
});
test("documentation addresses skip lookups, other sources cannot be archived", async (t) => {
  const store = database(":memory:");
  t.after(() => store.db.close());
  let lookups = 0;
  const intel = intelligence({ IPINFO_TOKEN: "mock" }, {}, {}, async () => {
    lookups++;
    return {};
  });
  for (const ip of [
    "192.0.2.7",
    "198.51.100.2",
    "203.0.113.4",
    "2001:db8::7",
  ]) {
    assert.equal(addressKind(ip), "documentation");
    assert.deepEqual(await intel(ip, ["IPinfo"], true), {});
  }
  assert.equal(lookups, 0);
  for (const ip of ["8.8.8.8", "192.168.0.1", "fd00::5", "127.0.0.1"]) {
    const { id } = store.record({ ip });
    assert.ok(
      store.action(
        { action: "archive-test", id, ip, confirmed: true },
        "admin",
      ),
    );
  }
  const { id, ip } = store.record({ ip: "2001:db8::5" });
  assert.equal(
    store.action({ action: "archive-test", id, ip, confirmed: true }, "admin"),
    undefined,
  );
  assert.equal(store.sensors().failed_logins, 4);
  assert.equal(store.state({}).archivedTests.length, 1);
});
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
