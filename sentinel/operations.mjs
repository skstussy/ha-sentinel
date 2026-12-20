import { day } from "./shared.mjs";
import { cleanNote } from "./security.mjs";

export function casebook(db) {
  const q = (s) => db.prepare(s);
  db.exec(`CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY,owner TEXT DEFAULT '',stage TEXT DEFAULT 'Open',history TEXT DEFAULT '[]');
 CREATE TABLE IF NOT EXISTS schedule(name TEXT PRIMARY KEY,last INTEGER);`);
  if (
    !q("PRAGMA table_info(events)")
      .all()
      .some((x) => x.name === "incident")
  )
    db.exec("ALTER TABLE events ADD COLUMN incident INTEGER");
  db.exec("CREATE INDEX IF NOT EXISTS bycase ON events(incident)");
  function assign(id, ip, time) {
    const last = q(
      "SELECT e.incident FROM monitor_events e LEFT JOIN cases c ON e.incident=c.id WHERE ip=? AND time>=? AND time<=? AND incident IS NOT NULL AND coalesce(c.stage,'Open') IN ('Open','Investigating') ORDER BY time DESC,e.id DESC LIMIT 1",
    ).get(ip, time - 1800000, time);
    q("UPDATE events SET incident=? WHERE id=?").run(last?.incident || id, id);
  }
  db.exec("BEGIN");
  try {
    for (const r of q(
      "SELECT id,ip,time FROM events WHERE incident IS NULL ORDER BY time,id",
    ).all())
      assign(r.id, r.ip, r.time);
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
  function change({ incident, stage, owner, note }, actor) {
    if (
      !Number.isSafeInteger(incident) ||
      typeof owner !== "string" ||
      owner.length > 60 ||
      !["Open", "Investigating", "Resolved", "False positive"].includes(
        stage,
      ) ||
      !q("SELECT 1 FROM monitor_events WHERE incident=?").get(incident)
    )
      return "Invalid incident.";
    const text = cleanNote(note || "");
    if ((note && !text) || (owner && !cleanNote(owner)))
      return "Remove credentials from the note or assignee.";
    const history = JSON.parse(
      q("SELECT history FROM cases WHERE id=?").get(incident)?.history || "[]",
    );
    history.push({
      time: Date.now(),
      actor,
      owner: cleanNote(owner),
      stage,
      text,
    });
    db.exec("BEGIN");
    try {
      q("INSERT OR REPLACE INTO cases VALUES(?,?,?,?)").run(
        incident,
        cleanNote(owner),
        stage,
        JSON.stringify(history.slice(-100)),
      );
      if (["Resolved", "False positive"].includes(stage))
        q(
          "UPDATE events SET status=? WHERE incident=? AND id NOT IN (SELECT id FROM archived_tests)",
        ).run(stage === "Resolved" ? "reviewed" : "dismissed", incident);
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
  }
  function list() {
    return q(`SELECT e.incident id,e.ip,count(*) attempts,max(e.time) last,min(e.time) first,max(json_extract(e.data,'$.score')) score,
 coalesce(c.owner,'') owner,coalesce(c.stage,'Open') stage,coalesce(c.history,'[]') history
 FROM monitor_events e LEFT JOIN cases c ON e.incident=c.id
 GROUP BY e.incident HAVING attempts>=3 OR score>=60 OR c.stage IS NOT NULL ORDER BY last DESC LIMIT 1000`)
      .all()
      .map((r) => ({ ...r, history: JSON.parse(r.history) }));
  }
  return { assign, change, list };
}

export function checks(config, health, now = Date.now()) {
  return [
    [!!health.connected, 30, "Connect the Home Assistant event stream"],
    [!!health.received, 20, "Verify capture of a real HA warning"],
    [config.rules.some((r) => r.enabled), 10, "Enable detection rules"],
    [
      !!(config.notify || config.mobile || config.trigger),
      10,
      "Configure an alert route",
    ],
    [!!health.protected, 10, "Set protected administrator networks"],
    [
      !!health.lastBackup && health.lastBackup > now - 2 * day,
      10,
      "Enable daily encrypted backups",
    ],
    [
      !!health.lastProxyCheck && health.lastProxyCheck > now - 3600000,
      10,
      "Verify a recent proxy check",
    ],
  ];
}
export function snapshot(store, health, native = [], now = Date.now()) {
  const q = (s) => store.db.prepare(s);
  const today = new Date(now).setHours(0, 0, 0, 0);
  const live = q(
    `SELECT count(*) attempts, count(distinct ip) sources,coalesce(sum(time>=?),0) today FROM monitor_events WHERE time>=?`,
  ).get(today, now - day * 7);
  const countries = q(
    "SELECT json_extract(data,'$.country') name,count(*) n,round(avg(json_extract(data,'$.lon'))) lon,round(avg(json_extract(data,'$.lat'))) lat FROM monitor_events WHERE cc IS NOT NULL AND time>=? GROUP BY cc ORDER BY n DESC LIMIT 10",
  ).all(now - day * 7);
  const last = q(
    "SELECT id, time, data FROM monitor_events ORDER BY time DESC,id DESC LIMIT 6",
  )
    .all()
    .map((r) => {
      const e = JSON.parse(r.data);
      return {
        id: r.id,
        time: r.time,
        country: e.country || "Unknown",
        type: e.type,
        score: e.score,
      };
    });
  const flags = q(
    "SELECT json_extract(data,'$.hits') hits FROM monitor_events WHERE time>=? AND status IS NULL AND ip NOT IN (SELECT ip FROM policy WHERE status='trusted')",
  ).all(now - 36e5);
  const names = new Set(
    flags.flatMap((r) => JSON.parse(r.hits || "[]").map((h) => h.name)),
  );
  const active = q(
    "SELECT count(*) n FROM (SELECT incident FROM monitor_events LEFT JOIN cases ON cases.id=monitor_events.incident WHERE coalesce(stage,'Open') IN ('Open','Investigating') GROUP BY incident HAVING count(*)>=3 OR max(json_extract(data,'$.score'))>=60)",
  ).get().n;
  return {
    values: {
      ...store.sensors(native),
      security_health: checks(store.config, health, now).reduce(
        (s, [ok, w]) => s + (ok ? w : 0),
        0,
      ),
      attacks_today: live.today,
      attacks_this_week: live.attempts,
      top_country: countries[0]?.name || "Unknown",
      active_incidents: active,
      last_attack_country: last[0]?.country || "Unknown",
      repeat_offenders: q(
        "SELECT count(*) n FROM (SELECT ip FROM monitor_events WHERE time>=? GROUP BY ip HAVING count(*)>=3)",
      ).get(now - day * 7).n,
      monitored_sources: live.sources,
      brute_force_detected: names.has("Brute force"),
      new_country_detected: names.has("New country"),
      monitoring_online: !!health.connected,
      critical_threat: store.sensors(native).threat_score >= 80,
    },
    countries,
    last,
  };
}
export function quiet(c, t) {
  if (!c.quiet || c.quietStart === c.quietEnd) return false;
  const hour = new Date(t).getHours();
  return c.quietStart < c.quietEnd
    ? hour >= c.quietStart && hour < c.quietEnd
    : hour >= c.quietStart || hour < c.quietEnd;
}
export function due(store, name, ms, now) {
  const last = store.db
    .prepare("SELECT last FROM schedule WHERE name=?")
    .get(name);
  if (last && last.last + ms > now) return false;
  store.db.prepare("REPLACE INTO schedule VALUES(?,?)").run(name, now);
  return true;
}
