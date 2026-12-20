import test from "node:test";
import assert from "node:assert/strict";
import { database } from "../store.mjs";
import { worse } from "../centre.mjs";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { day, providerTestIP } from "../shared.mjs";
import { connect } from "../home.mjs";
import { createServer } from "node:http";
const ip = "192.0.2.22";
const note = {
  action: "case-file",
  ip,
  stage: "Investigating",
  note: "Investigating stale app",
  reason: "",
  attachment: "offline sample",
  revision: 0,
};
const known = {
  action: "registry",
  kind: "Device",
  target: ip,
  label: "Test tablet",
  days: 0,
  provider: "",
};
test("upgrade retains legacy config, review, notes and policies, redacts case list, expires case separately", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-migration-")),
    path = join(dir, "synthetic.db");
  let store = database(path);
  t.after(() => {
    store.db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const event = store.record({ ip, method: "Token exchange" });
  store.action({ action: "note", id: event.id, note: "sample" }, "test");
  store.action({ action: "trust", ip, confirmed: true }, "test");
  store.db
    .prepare("INSERT INTO ban_reviews VALUES(?,?,?,?)")
    .run(ip, 12345, Date.now(), "{}");
  const old = { ...store.config };
  delete old.redactMobile;
  delete old.firstNetwork;
  store.db.prepare("INSERT INTO config VALUES(1,?)").run(JSON.stringify(old));
  store.db.exec("DROP TABLE registry;DROP TABLE dossiers");
  store.db.close();
  store = database(path);
  assert.equal(store.config.redactMobile, true);
  assert.equal(store.config.firstNetwork, false);
  assert.equal(store.source(ip)[0].notes[0].text, "sample");
  assert.equal(store.action(note, "test"), undefined);
  assert.match(store.action(note, "test"), /changed/);
  assert.ok(store.action({ ...note, revision: 1, stage: "Resolved" }, "test"));
  assert.equal(
    store.action(
      { ...note, revision: 1, stage: "Resolved", reason: "Fixed client" },
      "test",
    ),
    undefined,
  );
  assert.equal(store.hub.file(ip).initial.ban, 12345);
  assert.equal(
    JSON.stringify(store.state({}).files).includes("offline sample"),
    false,
  );
  store.db.close();
  store = database(path);
  assert.equal(store.hub.file(ip).changes.length, 2);
  assert.equal(store.policy(ip).status, "trusted");
  assert.equal(store.sensors().failed_logins, 1);
  store.db.prepare("UPDATE dossiers SET updated=0").run();
  store.purge();
  assert.equal(store.hub.file(ip), null);
  assert.equal(store.sensors().failed_logins, 1);
});
test("case input and registry never change access, require confirmation and reject credentials", (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  assert.ok(s.action(note, "test"));
  s.record({ ip });
  for (const attachment of [
    "token=secret",
    "<script>",
    "x".repeat(4097),
    "\0binary",
  ])
    assert.ok(s.action({ ...note, attachment }, "test"));
  for (const [kind, target] of [
    ["Device", ip],
    ["Watch IP", ip],
    ["Watch ASN", "AS64512"],
    ["Network", "192.0.2.0/24"],
  ])
    assert.equal(s.action({ ...known, kind, target }, "test"), undefined);
  assert.equal(s.hub.match({ ip, asn: 64512 }).length, 4);
  assert.ok(
    s.action({ ...known, kind: "Network", target: "192.0.2.0/56" }, "test"),
  );
  assert.ok(s.action({ ...known, kind: "Watch ASN", target: "0" }, "test"));
  assert.equal(s.policy(ip), undefined);
  const id = s.hub.registry()[0].id;
  assert.ok(s.action({ action: "remove-registry", id }, "test"));
  assert.equal(
    s.action({ action: "remove-registry", id, confirmed: true }, "test"),
    undefined,
  );
  assert.equal(s.hub.registry().length, 3);
});
test("opt-in schedules only use selected saved providers for retained public sources and share cache path", async (t) => {
  const s = database(":memory:");
  t.after(() => s.db.close());
  const rule = {
    ...known,
    kind: "Watch IP",
    days: 1,
    provider: "AbuseIPDB",
    target: providerTestIP,
  };
  s.config.osintMode = "active";
  s.config.providers = ["AbuseIPDB"];
  assert.ok(s.action({ ...rule, confirmed: true }, "test"));
  s.record({ ip: providerTestIP });
  assert.ok(s.action(rule, "test"));
  assert.ok(s.action({ ...rule, target: ip, confirmed: true }, "test"));
  assert.equal(s.action({ ...rule, confirmed: true }, "test"), undefined);
  const calls = [],
    run = (now) =>
      s.hub.recheck(
        async (...args) => {
          calls.push(args);
          return {
            observations: { AbuseIPDB: { at: Date.now(), abuse: 17 } },
            diagnostics: { AbuseIPDB: "Cached" },
          };
        },
        s.remember,
        () => false,
        now,
      );
  const now = Date.now();
  await run(now);
  assert.equal(calls.length, 0);
  await Promise.all([run(now + day + 1), run(now + day + 1)]);
  assert.deepEqual(calls, [[providerTestIP, ["AbuseIPDB"]]]);
  assert.equal(s.hub.registry()[0].result, "Cached");
  assert.equal(s.reputation(providerTestIP)[0].abuse, 17);
  s.config.providers = [];
  await run(now + 3 * day);
  assert.equal(calls.length, 1);
  assert.equal(s.sensors().failed_logins, 1);
  assert.ok(worse({ abuse: 5 }, { abuse: 9 }));
  assert.ok(!worse({ abuse: 9 }, { abuse: 0 }));
  assert.ok(!worse(null, { malicious: 2 }));
  assert.ok(worse({ tor: false }, { tor: true }));
});
test("notification tests are generic, cooldown limited, isolated and mobile watch alerts are redacted", async (t) => {
  const s = database(":memory:");
  const calls = [];
  const http = createServer((req, res) => {
    if (req.method !== "POST") {
      res.writeHead(404);
      res.end();
      return;
    }
    let buf = "";
    req.on("data", (c) => (buf += c));
    req.on("end", () => {
      calls.push(JSON.parse(buf));
      res.end("{}");
    });
  });
  await new Promise((resolve) => http.listen(0, "127.0.0.1", resolve));
  Object.assign(s.config, {
    mobile: "mobile_app_example",
    threshold: 100,
    watchAlerts: true,
    providers: [],
  });
  s.action({ ...known, kind: "Watch IP" }, "test");
  const live = await connect(
    s,
    {},
    { HA_URL: "http://127.0.0.1:" + http.address().port, HA_TOKEN: "fixture" },
    {},
  );
  t.after(() => {
    live.stop();
    http.close();
    s.db.close();
  });
  assert.equal(await live.testNotification(), true);
  assert.equal(await live.testNotification(), false);
  assert.equal(s.sensors().failed_logins, 0);
  live.receive({ ip, method: "WebSocket" });
  for (let i = 0; i < 30 && calls.length < 2; i++)
    await new Promise((r) => setTimeout(r, 20));
  assert.equal(calls.length, 2);
  assert.match(calls[1].message, /Watchlist/);
  assert.ok(!JSON.stringify(calls).includes(ip));
  assert.equal(s.sensors().failed_logins, 1);
  s.config.reputationAlerts = true;
  const at = Date.now();
  s.remember(providerTestIP, { AbuseIPDB: { at: at - 1, abuse: 0 } });
  for (let n = 0; n < 2; n++)
    s.remember(providerTestIP, { AbuseIPDB: { at, abuse: 22 } });
  for (let i = 0; i < 30 && calls.length < 3; i++)
    await new Promise((r) => setTimeout(r, 20));
  assert.equal(calls.length, 3);
  assert.match(calls[2].message, /Reputation worsened/);
  assert.ok(!calls[2].message.includes(providerTestIP));
  assert.equal(
    s.state({}).audit.filter((x) => x.action.includes("worsened")).length,
    1,
  );
});
