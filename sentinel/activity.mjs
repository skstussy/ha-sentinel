// No payloads, keys, user names or addresses in lookup counters or job history.
export function activity(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS cache_hours(hour INTEGER PRIMARY KEY,hits INTEGER); CREATE TABLE IF NOT EXISTS lookup_totals(service TEXT PRIMARY KEY,hits INTEGER,fresh INTEGER,failed INTEGER,elapsed INTEGER,lastOk INTEGER);
 CREATE TABLE IF NOT EXISTS run_log(id TEXT PRIMARY KEY,batch TEXT,started INTEGER,finished INTEGER,phase TEXT,total INTEGER,done INTEGER,hits INTEGER,fresh INTEGER);
 CREATE INDEX IF NOT EXISTS run_log_date ON run_log(started);
 CREATE TABLE IF NOT EXISTS listing_log(ip TEXT,source TEXT,at INTEGER,score INTEGER,PRIMARY KEY(ip,source,at));`);
  const q = (s) => db.prepare(s);
  const result =
    q(`INSERT INTO lookup_totals VALUES(?,?,?,?,?,?) ON CONFLICT(service) DO UPDATE SET
 hits=hits+excluded.hits,fresh=fresh+excluded.fresh,failed=failed+excluded.failed,elapsed=elapsed+excluded.elapsed,lastOk=max(lastOk,excluded.lastOk)`);
  const log = q("INSERT OR REPLACE INTO run_log VALUES(?,?,?,?,?,?,?,?,?)");
  const latest = q(
    "SELECT score FROM listing_log WHERE ip=? AND source=? ORDER BY at DESC LIMIT 1",
  );
  const listing = q("INSERT OR IGNORE INTO listing_log VALUES(?,?,?,?)");
  const totals = q("SELECT * FROM lookup_totals");
  const past =
    q(`SELECT batch,min(started) started,max(finished) finished,count(*) sources,sum(total) total,sum(done) done,sum(hits) hits,sum(fresh) fresh,
 sum(phase='Interrupted') interrupted,sum(phase='Stopped') stopped,sum(finished IS NULL) active FROM run_log WHERE started>=? GROUP BY batch ORDER BY started DESC LIMIT 50`);
  const recent = q(
    "SELECT source,at,score FROM listing_log WHERE ip=? AND at>=? ORDER BY at DESC LIMIT 500",
  );
  const trim = q("DELETE FROM run_log WHERE started<?"),
    prune = q("DELETE FROM listing_log WHERE at<?");
  return {
    recover() {
      q(
        "UPDATE run_log SET phase='Interrupted',finished=? WHERE finished IS NULL",
      ).run(Date.now());
    },
    record(name, category, ms, at) {
      if (!db.isOpen || !["success", "cache", "failed"].includes(category))
        return;
      const fresh = category === "success";
      if (category === "cache")
        q(
          "INSERT INTO cache_hours VALUES(?,1) ON CONFLICT(hour) DO UPDATE SET hits=hits+1",
        ).run(Math.floor(at / 3600000));
      result.run(
        name,
        Number(category === "cache"),
        Number(fresh),
        Number(category === "failed"),
        fresh ? Math.round(ms) : 0,
        fresh ? at : 0,
      );
    },
    job(j) {
      const values = Object.values(j.status);
      log.run(
        j.id,
        j.batch || j.id,
        j.start,
        j.end ?? null,
        j.phase,
        j.providers.length,
        j.done,
        values.filter((s) => s.startsWith("Cached")).length,
        values.filter((s) => s.startsWith("Checked")).length,
      );
    },
    snapshot(cutoff) {
      return {
        totals: Object.fromEntries(totals.all().map((r) => [r.service, r])),
        runs: past.all(cutoff),
      };
    },
    purge(cutoff) {
      q("DELETE FROM cache_hours WHERE hour<?").run(
        Math.floor(cutoff / 3600000),
      );
      trim.run(cutoff);
      prune.run(cutoff);
    },
    compare(ip, files, hits, now) {
      for (const f of files) {
        if (
          !f.usable ||
          f.stale ||
          (f.family && f.family !== (ip.includes(":") ? 6 : 4))
        )
          continue;
        const score =
          hits.find((h) => h.feed === f.feed && h.operator === f.operator)
            ?.score || 0;
        const prev = latest.get(ip, f.id);
        if (prev ? prev.score !== score : score)
          listing.run(ip, f.id, now, score);
      }
    },
    history(ip, cutoff) {
      return recent.all(ip, cutoff);
    },
  };
}
