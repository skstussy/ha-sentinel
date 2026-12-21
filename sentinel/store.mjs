import { installReports } from "./reports.mjs";
import { networkHistory } from "./network.mjs";
import { responseGuard } from "./response.mjs";
import { activity } from "./activity.mjs";
import { centre } from "./centre.mjs";
import { casebook, snapshot, checks } from "./operations.mjs";
import { DatabaseSync } from "node:sqlite";
import { defaults, day, classify, providerTestIP } from "./shared.mjs";
import { createHash } from "node:crypto";
import { seed, sample } from "./demo.mjs";
import {
  addressKind,
  ip,
  external,
  matches,
  cleanNote,
  configSchema,
} from "./security.mjs";
// Keep only typed verdicts. Provider responses, identity and location details
// stay outside the permanent investigation history.
function verdict(provider, row) {
  if (!Number.isSafeInteger(row?.at) || row.at <= 0) return;
  const keys = {
    AbuseIPDB: ["abuse", "reports", "tor"],
    VirusTotal: ["malicious"],
    GreyNoise: ["noise"],
    Tor: ["tor"],
    X4BNet: ["vpn"],
    ProxyCheck: ["vpn", "proxy", "tor", "cloud", "residentialProxy"],
    "ipapi.is": [
      "vpn",
      "proxy",
      "tor",
      "cloud",
      "relay",
      "residentialProxy",
      "mobile",
    ],
    ExoneraTor: ["historicalRelay", "historicalExit"],
    IPinfo: ["vpn", "proxy", "tor", "relay"],
  };
  if (!Object.hasOwn(keys, provider)) return;
  const fields = {};
  for (const k of keys[provider]) {
    const v = row[k];
    if (
      ["abuse", "reports", "malicious"].includes(k)
        ? Number.isSafeInteger(v) && v >= 0 && (k !== "abuse" || v <= 100)
        : typeof v === "boolean"
    )
      fields[k] = v;
  }
  if (fields.vpn && (row.privacyService || row.otherOperators))
    fields.operatorKnown = true;
  if (provider === "ipapi.is" && fields.vpn) {
    if (["exit_node", "vpn_server"].includes(row.vpnKind))
      fields.vpnKind = row.vpnKind;
    if (
      Number.isSafeInteger(row.vpnSeen) &&
      row.vpnSeen > 0 &&
      row.vpnSeen <= row.at + 60000
    )
      fields.vpnSeen = row.vpnSeen;
  }
  if (provider === "ProxyCheck" && Object.keys(fields).length)
    for (const k of ["detectedFrom", "detectedUntil"])
      if (
        Number.isSafeInteger(row[k]) &&
        row[k] > 0 &&
        row[k] <= row.at + 60000
      )
        fields[k] = row[k];
  if (provider === "ProxyCheck" && Object.keys(fields).length) {
    for (const key of [
      "detectionConfidence",
      "deviceEstimate",
      "subnetEstimate",
      "loginReports",
      "registrationReports",
    ]) {
      const v = row[key];
      if (
        Number.isSafeInteger(v) &&
        v >= 0 &&
        v <= (key === "detectionConfidence" ? 100 : 1000000000)
      )
        fields[key] = v;
    }
    if (typeof row.delisted === "boolean") fields.delisted = row.delisted;
    if (
      fields.delisted &&
      Number.isSafeInteger(row.withdrawal) &&
      row.withdrawal > 0 &&
      row.withdrawal <= row.at + 60000
    )
      fields.withdrawal = row.withdrawal;
  }
  if (provider === "ExoneraTor") {
    if (
      typeof fields.historicalRelay !== "boolean" ||
      !/^\d{4}-\d\d-\d\d$/.test(row.historyDate)
    )
      return;
    fields.historyDate = row.historyDate;
  }
  if (Object.keys(fields).length) return fields;
}
function unpack({ id, data, ip, status, notes, incident }) {
  return {
    ...JSON.parse(data),
    addressKind: addressKind(ip),
    id,
    incident,
    status,
    notes: JSON.parse(notes),
  };
}
export function database(
  filename,
  {
    demo = false,
    enforcement = false,
    protectedRanges = [],
    adminRanges = protectedRanges,
  } = {},
) {
  const db = new DatabaseSync(demo ? ":memory:" : filename);
  db.exec(`PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,time INTEGER,ip TEXT,cc TEXT,data TEXT,status TEXT,notes TEXT DEFAULT '[]');
 CREATE INDEX IF NOT EXISTS bytime ON events(time);
 CREATE INDEX IF NOT EXISTS source ON events(ip,time);
 CREATE INDEX IF NOT EXISTS country ON events(cc);
 CREATE TABLE IF NOT EXISTS policy(ip TEXT PRIMARY KEY,status TEXT,until INTEGER,time INTEGER);
 CREATE TABLE IF NOT EXISTS provider_cache(service TEXT NOT NULL, address TEXT NOT NULL, observed INTEGER NOT NULL, expires INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY(service,address));
 CREATE INDEX IF NOT EXISTS cache_expiry ON provider_cache(expires);
 CREATE TABLE IF NOT EXISTS ownership(ip TEXT,provider TEXT,at INTEGER,asn INTEGER,org TEXT,PRIMARY KEY(ip,provider,at));
 CREATE TABLE IF NOT EXISTS reputation(ip TEXT,provider TEXT,at INTEGER,data TEXT NOT NULL,PRIMARY KEY(ip,at,provider));
 CREATE TABLE IF NOT EXISTS manual_verdicts(ip TEXT NOT NULL,provider TEXT NOT NULL,at INTEGER NOT NULL,data TEXT NOT NULL,origin TEXT NOT NULL,PRIMARY KEY(ip,at,provider));
 CREATE TABLE IF NOT EXISTS ban_reviews(ip TEXT PRIMARY KEY,banned INTEGER,checked INTEGER NOT NULL,data TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY,data TEXT);
 CREATE TABLE IF NOT EXISTS archived_tests(id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE);
 CREATE TEMP VIEW monitor_events AS SELECT * FROM events WHERE id NOT IN (SELECT id FROM archived_tests);
 CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,time INTEGER,actor TEXT,action TEXT,target TEXT);`);
  const q = (sql) => db.prepare(sql);
  const guard = responseGuard(db);
  const networksLog = networkHistory(db);
  installReports(db);
  const activityLog = activity(db);
  activityLog.recover();
  const saved = JSON.parse(q("SELECT data FROM config").get()?.data || "null");
  // Preserve previously enabled automatic providers on upgrade. Fresh installs are local only.
  if (
    saved &&
    !saved.osintMode &&
    saved.providers?.some((p) => p !== "GeoLite2")
  )
    saved.osintMode = "active";
  let config = configSchema.parse(
    demo
      ? structuredClone(defaults)
      : saved || { ...defaults, destination: false, lat: 0, lon: 0 },
  );
  if (demo) seed(db, config);
  const cases = casebook(db);
  const audit = (actor, action, target = "") =>
    q("INSERT INTO audit(time,actor,action,target) VALUES(?,?,?,?)").run(
      Date.now(),
      actor,
      action,
      target,
    );
  const hub = centre(db, audit, () => config);
  // Save typed verdicts and, for ExoneraTor, the date searched. Cache hits retain the original timestamp.
  const saveSignal = q("INSERT OR IGNORE INTO reputation VALUES (?,?,?,?)");
  // Manual checks must never trigger a watch alert or change its baseline.
  const pin = q("INSERT OR IGNORE INTO manual_verdicts VALUES (?,?,?,?,?)");
  function network(address, provider, row) {
    const asn = Number(row?.asn);
    if (
      !Number.isSafeInteger(asn) ||
      asn < 1 ||
      asn > 4294967295 ||
      !Number.isSafeInteger(row.at) ||
      row.at <= 0 ||
      row.at > Date.now() + 60000
    )
      return;
    const org = cleanNote(row.org || row.isp || "").slice(0, 100);
    q("INSERT OR IGNORE INTO ownership VALUES(?,?,?,?,?)").run(
      address,
      provider,
      row.at,
      asn,
      org,
    );
  }
  function saveManual(address, provider, row) {
    if (demo || !external(address)) return false;
    const fields = verdict(provider, row);
    if (!fields) return false;
    network(address, provider, row);
    pin.run(address, provider, row.at, JSON.stringify(fields), "IP Tools");
    return true;
  }
  // Older caches have no record of why a lookup ran. Offer explicit recovery
  // only for newer observations on reviewed bans, never the provider test IP.
  const recoverable = q(`SELECT c.address,c.service,c.observed,c.data
    FROM provider_cache c JOIN ban_reviews b ON b.ip=c.address
    WHERE c.address<>? AND c.expires>? AND c.observed>? AND c.observed>b.checked
    AND NOT EXISTS (SELECT 1 FROM manual_verdicts WHERE ip=c.address AND at=c.observed AND provider=c.service)
    AND NOT EXISTS (SELECT 1 FROM reputation WHERE ip=c.address AND at=c.observed AND provider=c.service)
    ORDER BY c.address,c.service`);
  function recovery() {
    if (demo) return;
    const now = Date.now(),
      rows = [];
    for (const { address, service, observed, data } of recoverable.iterate(
      providerTestIP,
      now,
      now - config.cacheHours * 3600000,
    )) {
      if (!external(address) || observed > now) continue;
      const fields = verdict(service, { ...JSON.parse(data), at: observed });
      if (fields)
        rows.push([address, service, observed, JSON.stringify(fields)]);
    }
    if (rows.length)
      return {
        rows,
        summary: {
          count: rows.length,
          token: createHash("sha256")
            .update(JSON.stringify(rows))
            .digest("hex"),
        },
      };
  }
  let onVerdict;
  function remember(address, observations, { silent = false } = {}) {
    if (!observations || demo || addressKind(address) !== "public") return;
    for (const [provider, row] of Object.entries(observations)) {
      network(address, provider, row);
      const fields = verdict(provider, row);
      if (fields)
        if (
          saveSignal.run(address, provider, row.at, JSON.stringify(fields))
            .changes
        )
          if (!silent)
            onVerdict?.(address, provider, { ...fields, at: row.at });
    }
  }
  function purge() {
    const cutoff = Date.now() - config.retention * day;
    q("DELETE FROM ownership WHERE at<?").run(cutoff);
    if (q("SELECT 1 FROM sqlite_master WHERE name='vpn_snapshots'").get())
      q("DELETE FROM vpn_snapshots WHERE at<?").run(
        Math.max(cutoff, Date.now() - 90 * day),
      );
    hub.purge(cutoff);
    for (const table of [
      "network_history",
      "successful_sessions",
      "abuse_reports",
    ])
      q("DELETE FROM " + table + " WHERE at<?").run(cutoff);
    activityLog.purge(cutoff);
    for (const [table, field] of [
      ["protected_peers", "seen"],
      ["auto_response", "at"],
    ])
      q("DELETE FROM " + table + " WHERE " + field + "<?").run(
        Date.now() - day,
      );
    if (q("SELECT 1 FROM sqlite_master WHERE name='stream_log'").get())
      q("DELETE FROM stream_log WHERE at<?").run(cutoff);
    q("DELETE FROM provider_cache WHERE expires<=? OR observed<=?").run(
      Date.now(),
      Date.now() - config.cacheHours * 3600000,
    );
    for (const [name, hours] of Object.entries(config.providerHours)) {
      q(
        "UPDATE provider_cache SET expires=min(expires, observed+?) WHERE service=?",
      ).run(hours * 3600000, name);
    }
    q("DELETE FROM events WHERE time<?").run(cutoff);
    q("DELETE FROM reputation WHERE at<?").run(cutoff);
    q("DELETE FROM ban_reviews WHERE checked<?").run(cutoff);
    q(
      "DELETE FROM cases WHERE NOT EXISTS (SELECT 1 FROM events WHERE events.incident=cases.id)",
    ).run();
    q("DELETE FROM audit WHERE time<?").run(cutoff);
    const expired = [];
    for (const { ip } of q(
      "DELETE FROM policy WHERE until>0 AND until<=? RETURNING ip",
    ).all(Date.now())) {
      audit("system", "expired", ip);
      expired.push(ip);
    }
    return expired;
  }
  const policy = (address) =>
    q("SELECT * FROM policy WHERE ip=? AND (until=0 OR until>?)").get(
      address,
      Date.now(),
    );
  const source = (address) =>
    q("SELECT * FROM monitor_events WHERE ip=? ORDER BY time DESC,id DESC")
      .all(address)
      .map(unpack);
  function insert(e) {
    const id = q("INSERT INTO events(time,ip,cc,data) VALUES(?,?,?,?)").run(
      e.time,
      e.ip,
      e.cc || null,
      JSON.stringify(e),
    ).lastInsertRowid;
    cases.assign(id, e.ip, e.time);
    return id;
  }
  const state = (health, native = []) => {
    const all = q(
      "SELECT * FROM monitor_events ORDER BY time DESC,id DESC LIMIT 25001",
    )
      .all()
      .map(unpack);
    const truncated = all.length > 25000;
    if (truncated) all.pop();
    const list = q(
      "SELECT * FROM policy WHERE until=0 OR until>? ORDER BY time DESC",
    ).all(Date.now());
    return {
      all,
      storage: {
        pageBytes: q("PRAGMA page_size").get().page_size,
        pages: q("PRAGMA page_count").get().page_count,
        free: q("PRAGMA freelist_count").get().freelist_count,
        cache: q("SELECT count(*) n FROM provider_cache WHERE expires>?").get(
          Date.now(),
        ).n,
        retained: q("SELECT count(*) n FROM monitor_events").get().n,
        expired: q(
          "SELECT count(*) n FROM provider_cache WHERE expires<=?",
        ).get(Date.now()).n,
      },
      activity: activityLog.snapshot(Date.now() - config.retention * day),
      totals: snapshot({ db, sensors, config }, health, native).values,
      cases: cases.list(),
      files: hub.summary(),
      manualSignals:
        q(`WITH latest AS (SELECT ip,provider,MAX(at) at,data FROM manual_verdicts
        WHERE provider IN ('Tor','IPinfo','ProxyCheck','ipapi.is','X4BNet','ExoneraTor')
        GROUP BY ip,provider,json_extract(data,'$.historyDate'))
        SELECT m.*, json_extract(c.data,'$.privacyService') service FROM latest m
        LEFT JOIN provider_cache c ON c.address=m.ip AND c.service=m.provider
        AND c.observed=m.at AND c.expires>?`)
          .all(Date.now())
          .map(({ ip, provider, at, data, service }) => ({
            ip,
            provider,
            at,
            ...JSON.parse(data),
            ...(service && { privacyService: service }),
          })),
      manualSources: q(
        "SELECT ip FROM manual_verdicts GROUP BY ip ORDER BY max(at) DESC",
      )
        .all()
        .map((r) => r.ip),
      recoverable: recovery()?.summary,
      registry: hub.registry(),
      archivedTests: q(
        "SELECT e.id,e.time,e.ip FROM archived_tests a JOIN events e ON e.id=a.id ORDER BY e.time DESC,e.id DESC",
      ).all(),
      checks: checks(config, health),
      databaseBytes: q(
        "SELECT page_count*page_size bytes FROM pragma_page_count(),pragma_page_size()",
      ).get().bytes,
      config,
      policy: [
        ...list,
        ...native
          .filter((ip) => !list.some((p) => p.ip === ip))
          .map((ip) => ({ ip, status: "native" })),
      ],
      demo,
      now: Date.now(),
      health,
      truncated,
      audit: q("SELECT * FROM audit ORDER BY id DESC LIMIT 200").all(),
    };
  };
  function record(raw) {
    const time = Date.now();
    const recent = q(
      "SELECT ip,time,CASE WHEN ip=? THEN data END AS data FROM monitor_events WHERE time>=?",
    )
      .all(raw.ip, time - 600000)
      .map((r) => (r.data ? JSON.parse(r.data) : r));
    const e = classify(
      { ...raw, time },
      recent,
      !!(
        raw.cc &&
        q("SELECT 1 FROM monitor_events WHERE cc=? LIMIT 1").get(raw.cc)
      ),
      config,
    );
    return { ...e, id: insert(e) };
  }
  function enrich(input, details) {
    const row = q("SELECT data FROM monitor_events WHERE id=?").get(input.id);
    if (!row) return input;
    const e = { ...JSON.parse(row.data), id: input.id };
    if (!details.providers?.length) {
      if (details.noPtr && e.observations?.["Reverse DNS"]) {
        delete e.observations["Reverse DNS"];
        e.providers = e.providers?.filter((p) => p !== "Reverse DNS");
        e.host = e.observations.IPinfo?.host;
      }
      if (details.diagnostics) {
        e.diagnostics = details.diagnostics;
        e.checkedAt = details.checkedAt;
        q("UPDATE events SET data=? WHERE id=?").run(JSON.stringify(e), e.id);
      }
      return e;
    }
    remember(e.ip, e.observations);
    remember(e.ip, details.observations);
    // Drop old provider-derived fields before replacing evidence for this event.
    for (const observation of Object.values(e.observations || {})) {
      for (const field of Object.keys(observation))
        if (field !== "at") delete e[field];
      if (observation.cc) delete e.country;
    }
    const recent = q(
      "SELECT ip,time,data FROM monitor_events WHERE time>=? AND id<?",
    )
      .all(e.time - 600000, e.id)
      .map((r) =>
        r.ip === e.ip ? JSON.parse(r.data) : { ip: r.ip, time: r.time },
      );
    const known =
      details.cc &&
      q("SELECT 1 FROM monitor_events WHERE cc=? AND id<? LIMIT 1").get(
        details.cc,
        e.id,
      );
    const enriched = classify({ ...e, ...details }, recent, known, config);
    q("UPDATE events SET cc=?,data=? WHERE id=?").run(
      details.cc || null,
      JSON.stringify(enriched),
      e.id,
    );
    return enriched;
  }
  function action(body, actor, peer) {
    const { action, id, confirmed, minutes = 0 } = body;
    const address = ip(body.ip);
    if (action === "respond") {
      const stages = {
        review: "Investigating",
        "false-positive": "Resolved",
        legitimate: "Legitimate",
      };
      if (
        !Object.hasOwn(stages, body.decision) ||
        !address ||
        !Number.isSafeInteger(id) ||
        !cleanNote(body.reason)
      )
        return "Choose a decision and supply a short reason.";
      db.exec("BEGIN IMMEDIATE");
      try {
        const row = q(
          "SELECT 1 FROM monitor_events WHERE id=? AND ip=? AND status IS NULL",
        ).get(id, address);
        const error = !row
          ? "Already reviewed or expired. Refresh the queue."
          : hub.change(
              {
                action: "case-file",
                ip: address,
                revision: body.revision,
                stage: stages[body.decision],
                note: "",
                reason: body.reason,
              },
              actor,
            );
        if (error) {
          db.exec("ROLLBACK");
          return error;
        }
        q("UPDATE events SET status=? WHERE id=?").run(
          body.decision === "review" ? "reviewed" : "dismissed",
          id,
        );
        audit(actor, "Decision · " + body.decision + " · #" + id, address);
        db.exec("COMMIT");
        return;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    }
    if (action === "storage-maintenance") {
      if (body.confirmed !== true) return "Confirm cleanup first.";
      purge();
      db.exec("PRAGMA optimize");
      audit(actor, "Applied retention and optimized storage");
      return;
    }
    if (
      ["case-meta", "case-file", "registry", "remove-registry"].includes(action)
    )
      return hub.change(body, actor);
    let target = "";
    if (action === "save-reviewed-cache") {
      const batch = recovery();
      if (!batch || confirmed !== true || batch.summary.token !== body.token)
        return "Cached observations changed. Refresh and confirm the current selection.";
      db.exec("BEGIN IMMEDIATE");
      try {
        for (const row of batch.rows) pin.run(...row, "Recovered cache");
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      target = String(batch.rows.length);
    } else if (action === "clear-manual-history") {
      if (
        !address ||
        confirmed !== true ||
        !q("DELETE FROM manual_verdicts WHERE ip=?").run(address).changes
      )
        return "Confirm removal for a source with saved manual verdicts.";
    } else if (action === "archive-test" || action === "restore-test") {
      if (confirmed !== true || !Number.isSafeInteger(id) || !address)
        return "Confirm the selected test event.";
      db.exec("BEGIN IMMEDIATE");
      try {
        const row = q("SELECT ip FROM events WHERE id=?").get(id);
        if (
          !row ||
          row.ip !== address ||
          addressKind(row.ip) !== "documentation"
        ) {
          db.exec("ROLLBACK");
          return "Only events from documentation addresses can be archived.";
        }
        const changed =
          action === "archive-test"
            ? q("INSERT OR IGNORE INTO archived_tests(id) VALUES(?)").run(id)
            : q("DELETE FROM archived_tests WHERE id=?").run(id);
        if (!changed.changes) {
          db.exec("ROLLBACK");
          return "This test event has already changed. Refresh the dashboard.";
        }
        audit(actor, action, "#" + id);
        db.exec("COMMIT");
        return;
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    } else if (action === "case") {
      const problem = cases.change(body, actor);
      if (problem) return problem;
      target = "#" + body.incident + " " + body.stage;
    } else if (action === "settings") {
      const r = configSchema.safeParse(body.config);
      if (!r.success)
        return "Check thresholds, coordinates and mobile service name.";
      target = Object.keys(config)
        .filter((k) => JSON.stringify(config[k]) !== JSON.stringify(r.data[k]))
        .join(", ");
      if (
        r.data.autoBlock &&
        [
          "autoBlock",
          "autoFailures",
          "autoScore",
          "autoMinutes",
          "rules",
          "cacheHours",
          "providerHours",
          "osintMode",
          "providers",
        ].some((k) => JSON.stringify(config[k]) !== JSON.stringify(r.data[k]))
      ) {
        if (
          demo ||
          !enforcement ||
          !peer ||
          confirmed !== true ||
          !matches(peer, adminRanges) ||
          r.data.osintMode !== "active" ||
          !r.data.providers.includes("AbuseIPDB")
        )
          return "Automatic blocking requires confirmation from a protected network, a configured proxy and active AbuseIPDB.";
        q("REPLACE INTO schedule VALUES('response-start',?)").run(Date.now());
      }
      config = r.data;
      q("REPLACE INTO config VALUES(1,?)").run(JSON.stringify(config));
      purge();
    } else if (["block", "trust", "remove"].includes(action)) {
      if (
        !address ||
        confirmed !== true ||
        ![0, 15, 60, 1440].includes(minutes)
      )
        return "Confirmation and a valid duration are required.";
      if (action === "remove") q("DELETE FROM policy WHERE ip=?").run(address);
      else {
        if (!q("SELECT 1 FROM monitor_events WHERE ip=?").get(address))
          return "Source is unavailable.";
        if (policy(address)) return "Remove the existing policy first.";
        if (action === "block" && !demo) {
          if (!enforcement)
            return "Configure a proxy key and protected administrator networks first.";
          if (
            !peer ||
            !external(address) ||
            address === peer ||
            matches(address, protectedRanges)
          )
            return "Protected source. Block refused.";
        }
        q("INSERT OR REPLACE INTO policy VALUES(?,?,?,?)").run(
          address,
          action === "block" ? "blocked" : "trusted",
          minutes ? Date.now() + minutes * 60000 : 0,
          Date.now(),
        );
      }
      target = address + (minutes ? " · " + minutes + "m" : "");
    } else if (["reviewed", "dismissed", "note"].includes(action)) {
      if (!Number.isSafeInteger(id)) return "Invalid event.";
      const row = q("SELECT * FROM monitor_events WHERE id=?").get(id);
      if (!row) return "Event expired.";
      if (action === "note") {
        const text = cleanNote(body.note),
          notes = JSON.parse(row.notes);
        if (!text || notes.length >= 100)
          return "Invalid note. Avoid credentials and long strings.";
        notes.push({ time: Date.now(), text });
        q("UPDATE events SET notes=? WHERE id=?").run(
          JSON.stringify(notes),
          id,
        );
      } else q("UPDATE events SET status=? WHERE id=?").run(action, id);
      target = "#" + id;
    } else if (action === "export" && Number.isSafeInteger(body.count))
      target = String(body.count);
    else return "Invalid operation.";
    audit(actor, action, target);
  }
  function simulate() {
    const n = Math.floor(Math.random() * 115);
    if (policy(sample(n, 0, config)[0].ip)?.status === "blocked") return;
    const e = sample(n, Date.now(), config)[0];
    record(e);
  }
  function sensors(native = []) {
    const now = Date.now();
    const { failed_logins, unique_ips, last } = q(
      "SELECT count(*) failed_logins,count(distinct ip) unique_ips,max(time) last FROM monitor_events",
    ).get();
    const { score } = q(
      "SELECT max(json_extract(data,'$.score')) score FROM monitor_events WHERE time>? AND status IS NULL AND ip NOT IN (SELECT ip FROM policy WHERE status='trusted')",
    ).get(now - 3600000);
    const bans = q(
      "SELECT ip FROM policy WHERE status='blocked' AND (until=0 OR until>?)",
    ).all(now);
    return {
      failed_logins,
      unique_ips,
      threat_score: score || 0,
      last_attack: last ? new Date(last).toISOString() : "unknown",
      blocked_ips: new Set([...bans.map((x) => x.ip), ...native]).size,
      active_attack: (score || 0) >= config.threshold && !!score ? "on" : "off",
    };
  }
  return {
    db,
    hub,
    observeVerdicts(handler) {
      onVerdict = handler;
    },
    get config() {
      return config;
    },
    guard,
    networks: networksLog,
    simulate,
    state,
    action,
    purge,
    activity: activityLog,
    policy,
    protectedSource: (address) => matches(address, protectedRanges),
    record,
    enrich,
    sensors,
    audit,
    source,
    remember,
    saveManual,
    hasManual(address) {
      return !!q("SELECT 1 FROM manual_verdicts WHERE ip=?").get(address);
    },
    reputation(address, includeManual = true) {
      return q(`SELECT provider,at,data,NULL AS origin FROM reputation r WHERE ip=? AND at>=?
        AND NOT EXISTS (SELECT 1 FROM manual_verdicts m WHERE ? AND m.ip=r.ip AND m.at=r.at AND m.provider=r.provider)
        UNION ALL SELECT provider,at,data,origin FROM manual_verdicts WHERE ip=? AND ?
        ORDER BY at DESC, provider LIMIT 500`)
        .all(
          address,
          Date.now() - config.retention * day,
          Number(includeManual),
          address,
          Number(includeManual),
        )
        .map(({ provider, at, data, origin }) => ({
          provider,
          at,
          ...(origin && { origin }),
          ...JSON.parse(data),
        }));
    },
    event(id) {
      const row = q("SELECT * FROM monitor_events WHERE id=?").get(id);
      return row && unpack(row);
    },
    archive: function* () {
      for (const row of q("SELECT * FROM monitor_events ORDER BY id").iterate())
        yield unpack(row);
    },
  };
}
