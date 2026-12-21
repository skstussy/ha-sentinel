import { day, quotaDefaults } from "./shared.mjs";
import { addressKind } from "./security.mjs";
import { createHash } from "node:crypto";

export function streamLog(store, clock = Date.now) {
  const { db } = store;
  db.exec("CREATE TABLE IF NOT EXISTS stream_log(at INTEGER,status TEXT)");
  const started = clock();
  let online = false,
    since = started,
    elapsed = 0,
    seen = false;
  function transition(value) {
    if (online === value) return false;
    const now = clock(),
      recovered = value && seen;
    if (online) elapsed += Math.max(0, now - since);
    since = now;
    online = value;
    const status = value ? (seen ? "Recovered" : "Connected") : "Disconnected";
    seen ||= value;
    db.prepare("INSERT INTO stream_log VALUES(?,?)").run(now, status);
    db.exec(
      "DELETE FROM stream_log WHERE rowid <= (SELECT rowid FROM stream_log ORDER BY rowid DESC LIMIT 1 OFFSET 256)",
    );
    return recovered;
  }
  return {
    transition,
    state(now = clock()) {
      const duration = Math.max(1, now - started);
      return {
        started,
        since,
        uptime: Math.min(
          100,
          Math.round(
            (1000 * (elapsed + (online ? now - since : 0))) / duration,
          ) / 10,
        ),
        history: db
          .prepare(
            "SELECT * FROM stream_log WHERE at>=? ORDER BY rowid DESC LIMIT 12",
          )
          .all(now - store.config.retention * day),
      };
    },
  };
}

// Return counts only. Never serialize event payloads, addresses or notes.
export function weekly(db, offset = 0, now = Date.now()) {
  const end = now - offset * 7 * day,
    start = end - 7 * day;
  const q = (s) => db.prepare(s);
  const methods = new Map(),
    countries = new Map(),
    networks = new Map(),
    sources = new Set(),
    repeat = new Set();
  const increment = (map, k) => map.set(k, (map.get(k) || 0) + 1);
  const top = (map) => [...map].sort((a, b) => b[1] - a[1]).slice(0, 5);
  let failures = 0;
  for (const r of q(
    `SELECT ip,cc,json_extract(data,'$.method') method,json_extract(data,'$.asn') asn FROM monitor_events WHERE time>=? AND time<?`,
  ).iterate(start, end)) {
    failures++;
    sources.add(r.ip);
    increment(
      methods,
      [
        "Web login",
        "REST API",
        "WebSocket",
        "Token exchange",
        "Authorization",
        "HTTP",
      ].includes(r.method)
        ? r.method
        : "Unknown",
    );
    increment(countries, /^[A-Z]{2}$/.test(r.cc) ? r.cc : "Unknown");
    increment(
      networks,
      /^[1-9][0-9]{0,9}$/.test(r.asn) ? "AS" + r.asn : "Unknown",
    );
  }
  for (const r of q(
    "SELECT DISTINCT ip FROM monitor_events WHERE time<?",
  ).iterate(start))
    if (sources.has(r.ip)) repeat.add(r.ip);
  const providers = q(
    "SELECT name FROM sqlite_master WHERE name='provider_calls'",
  ).get()
    ? q(
        "SELECT service,count(*) n FROM provider_calls WHERE at>=? AND at<? GROUP BY service ORDER BY n DESC",
      )
        .all(start, end)
        .filter((r) => Object.hasOwn(quotaDefaults, r.service))
    : [];
  const hits =
    q("SELECT sum(hits) n FROM cache_hours WHERE hour>=? AND hour<?").get(
      Math.ceil(start / 3600000),
      Math.ceil(end / 3600000),
    ).n || 0;
  const before = new Map(),
    after = new Map();
  for (const row of q(
    `SELECT ip,provider,at,data FROM reputation WHERE at>=? AND at<? UNION ALL SELECT ip,provider,at,data FROM manual_verdicts WHERE at>=? AND at<? ORDER BY at`,
  ).iterate(start - 7 * day, end, start - 7 * day, end)) {
    const v = JSON.parse(row.data);
    const fields = ["abuse", "malicious", "noise", "vpn", "proxy", "tor"].map(
      (k) => v[k],
    );
    if (fields.some((x) => x != null))
      (row.at < start ? before : after).set(
        row.ip + " " + row.provider,
        fields,
      );
  }
  let compared = 0,
    changed = 0;
  for (const [key, v] of after) {
    const prev = before.get(key);
    if (!prev) continue;
    const comparable = v.filter((x, i) => x != null && prev[i] != null);
    if (!comparable.length) continue;
    compared++;
    if (v.some((x, i) => x != null && prev[i] != null && x !== prev[i]))
      changed++;
  }
  return {
    start,
    end,
    failures,
    distinct: sources.size,
    recurring: repeat.size,
    first: sources.size - repeat.size,
    methods: top(methods),
    countries: top(countries),
    networks: top(networks),
    providers,
    requests: providers.reduce((n, r) => n + r.n, 0),
    hits,
    changed,
    compared,
  };
}

const digest = (peer) => createHash("sha256").update(peer).digest("hex");
export function responseGuard(db) {
  db.exec(
    "CREATE TABLE IF NOT EXISTS protected_peers(peer TEXT PRIMARY KEY,seen INTEGER); CREATE TABLE IF NOT EXISTS auto_response(ip TEXT PRIMARY KEY,at INTEGER)",
  );
  function protect(peer) {
    if (peer && addressKind(peer) === "public")
      db.prepare(
        "INSERT INTO protected_peers VALUES(?,?) ON CONFLICT(peer) DO UPDATE SET seen=excluded.seen WHERE seen < excluded.seen-60000",
      ).run(digest(peer), Date.now());
  }
  function consider(store, e, h, native, now = Date.now()) {
    const c = store.config,
      ip = e.ip;
    if (
      !c.autoBlock ||
      !h.enforcement ||
      !h.connected ||
      !h.lastProxyCheck ||
      h.lastProxyCheck > now ||
      now - h.lastProxyCheck > 300000 ||
      c.osintMode !== "active" ||
      !c.providers.includes("AbuseIPDB") ||
      e.source !== "Home Assistant log" ||
      addressKind(ip) !== "public" ||
      store.protectedSource(ip) ||
      store.policy(ip) ||
      native.includes(ip) ||
      store.hub.match(e).some((r) => ["Network", "Device"].includes(r.kind))
    )
      return false;
    const evidence = e.observations?.AbuseIPDB;
    if (!(
      e.score >= c.autoScore &&
      evidence?.abuse >= 90 &&
      evidence.at <= now &&
      now - evidence.at <
        Math.min(c.cacheHours, c.providerHours?.AbuseIPDB ?? 24, 24) *
          3600000 &&
      e.time <= now &&
      now - e.time < 600000
    ))
      return false;
    if (
      db
        .prepare("SELECT 1 FROM protected_peers WHERE peer=? AND seen>=?")
        .get(digest(ip), now - day) ||
      db
        .prepare("SELECT 1 FROM auto_response WHERE ip=? AND at>=?")
        .get(ip, now - day) ||
      db
        .prepare(
          "SELECT 1 FROM dossiers WHERE ip=? AND stage IN ('Legitimate','Resolved')",
        )
        .get(ip)
    )
      return false;
    const armed = db
      .prepare("SELECT last FROM schedule WHERE name='response-start'")
      .get()?.last;
    if (!armed || e.time < armed) return false;
    const recent = db
      .prepare(
        "SELECT id,status,time FROM monitor_events WHERE ip=? AND time>=? AND json_extract(data,'$.source')='Home Assistant log' AND time<=? ORDER BY time DESC LIMIT 101",
      )
      .all(ip, Math.max(armed, now - 600000), now);
    if (
      !recent.some((x) => x.id === e.id) ||
      recent.some((x) => x.status) ||
      new Set(recent.map((x) => x.time)).size < c.autoFailures
    )
      return false;
    db.exec("BEGIN IMMEDIATE");
    try {
      db.prepare("REPLACE INTO policy VALUES(?,'blocked',?,?)").run(
        ip,
        now + c.autoMinutes * 60000,
        now,
      );
      db.prepare("REPLACE INTO auto_response VALUES(?,?)").run(ip, now);
      store.audit(
        "system",
        "Temporary proxy block · " + c.autoMinutes + "m · score " + e.score,
        ip,
      );
      db.exec("COMMIT");
      return true;
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }
  }
  return { protect, consider };
}
