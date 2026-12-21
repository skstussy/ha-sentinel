import { Worker } from "node:worker_threads";
import { day, utcDay } from "./shared.mjs";
import { ip, addressKind } from "./security.mjs";
function decode(bytes, month, signal) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(
      new URL("./archive-worker.mjs", import.meta.url),
      {
        workerData: { archive: bytes, month },
        execArgv: [],
        resourceLimits: { maxOldGenerationSizeMb: 192 },
      },
    );
    function finish(value) {
      signal.removeEventListener("abort", abort);
      void worker.terminate();
      if (value) resolve(value);
      else reject(Error("Invalid archive"));
    }
    const abort = () => finish(null);
    worker.once("message", finish);
    worker.once("error", abort);
    worker.once("exit", (code) => {
      if (code !== 0) reject(Error("Worker stopped"));
    });
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
  });
}
export function collector(
  store,
  reviews,
  budget,
  fetcher = fetch,
  clock = Date.now,
  parse = decode,
) {
  const db = store.db,
    q = (s) => db.prepare(s);
  db.exec(
    "CREATE TABLE IF NOT EXISTS tor_months(month TEXT PRIMARY KEY,checked INTEGER,snapshots INTEGER,bytes INTEGER);CREATE TABLE IF NOT EXISTS tor_days(date TEXT PRIMARY KEY,month TEXT REFERENCES tor_months ON DELETE CASCADE,addresses TEXT)",
  );
  db.exec(
    "CREATE TABLE IF NOT EXISTS archive_retry(month TEXT PRIMARY KEY,until INTEGER)",
  );
  const retry = q("SELECT until FROM archive_retry WHERE month=?");
  // Bound the automatic queue to the same number of months as the cache.
  const dates = q(
    "SELECT ip,strftime('%Y-%m-%d',time/1000,'unixepoch') date FROM monitor_events WHERE time<? GROUP BY date,ip ORDER BY date DESC LIMIT 25000",
  );
  function cases() {
    const latestDay = Date.parse(utcDay(clock())) - day;
    const items = new Map();
    function add(address, date) {
      if (
        !date ||
        Date.parse(date) >= latestDay ||
        addressKind(address) !== "public"
      )
        return;
      items.set(date + " " + address, { ip: address, date });
    }
    for (const b of reviews.state().items)
      if (b.review && b.banned) add(b.ip, utcDay(b.banned));
    for (const r of dates.all(latestDay)) add(r.ip, r.date);
    return [...items.values()].sort((a, b) => b.date.localeCompare(a.date));
  }
  let summary = { eligible: 0, checked: 0, hits: 0, matches: [] };
  function tick(priorities) {
    if (closed || job || !store.config.archiveAuto) {
      if (!store.config.archiveAuto)
        summary = { eligible: 0, checked: 0, hits: 0, matches: [] };
      return;
    }
    const rows = cases(),
      months = new Map(),
      valid = new Map(
        loaded
          .all()
          .filter((m) => m.checked >= cutoff())
          .map((m) => [m.month, m]),
      );
    const priority = rows.length && priorities ? priorities() : new Set();
    for (const r of rows)
      if (
        priority.has(r.ip) &&
        months.size < 6 &&
        !months.has(r.date.slice(0, 7))
      )
        months.set(r.date.slice(0, 7), r);
    let date, addresses;
    summary = { eligible: rows.length, checked: 0, hits: 0, matches: [] };
    for (const r of rows) {
      const m = r.date.slice(0, 7);
      if (months.size < 6 && !months.has(m)) months.set(m, r);
      if (!valid.has(m)) continue;
      if (r.date !== date) {
        date = r.date;
        const data = saved.get(date);
        addresses = data && new Set(JSON.parse(data.addresses));
      }
      if (!addresses) continue;
      summary.checked++;
      if (addresses.has(r.ip)) {
        summary.hits++;
        if (summary.matches.length < 100) summary.matches.push(r);
      }
    }
    for (const [month, row] of [...months].sort(
      ([a, x], [b, y]) =>
        Number(valid.has(a)) - Number(valid.has(b)) ||
        Number(priority.has(y.ip)) - Number(priority.has(x.ip)) ||
        (valid.get(a)?.checked || 0) - (valid.get(b)?.checked || 0),
    )) {
      const item = info(row.ip, row.date);
      if (!item.error && item.next <= clock()) {
        start(row.ip, row.date);
        break;
      }
    }
  }
  const latest = q("SELECT * FROM tor_months WHERE month=?"),
    saved = q("SELECT addresses FROM tor_days WHERE date=?");
  const remove = q("DELETE FROM tor_months WHERE checked<?"),
    insert = q("INSERT INTO tor_days VALUES(?,?,?)");
  const loaded = q("SELECT * FROM tor_months ORDER BY checked DESC");
  let job,
    closed = false,
    phase = "Idle",
    current = "";
  const cutoff = () => clock() - Math.min(store.config.retention, 180) * day;
  function eligible(address, date) {
    if (
      !address ||
      ip(address) !== address ||
      addressKind(address) !== "public" ||
      typeof date !== "string" ||
      !/^\d{4}-\d\d-\d\d$/.test(date) ||
      !(Date.parse(date) <= Date.parse(utcDay(clock())) - 2 * day)
    )
      return false;
    return (
      reviews
        .state()
        .items.some(
          (b) =>
            b.ip === address &&
            b.review &&
            b.banned &&
            utcDay(b.banned) === date,
        ) || store.source(address).some((e) => utcDay(e.time) === date)
    );
  }
  function info(address, date) {
    if (!eligible(address, date))
      return {
        error:
          "Choose an actual reviewed ban or retained failure at least two UTC days old.",
      };
    const month = date.slice(0, 7),
      meta = latest.get(month),
      valid = meta && meta.checked >= cutoff(),
      record = valid && saved.get(date);
    const next = valid
      ? meta.checked +
        (month === utcDay(clock()).slice(0, 7) ||
        utcDay(meta.checked).slice(0, 7) === month
          ? day
          : 30 * day)
      : 0;
    return {
      date,
      month,
      checked: valid ? meta.checked : 0,
      snapshots: valid ? meta.snapshots : 0,
      match: record ? JSON.parse(record.addresses).includes(address) : null,
      next: Math.max(next, retry.get(month)?.until || 0),
      retry: retry.get(month)?.until || 0,
      phase,
      current,
    };
  }
  async function download(month) {
    const signal = AbortSignal.any([job.signal, AbortSignal.timeout(150000)]);
    try {
      const r = await fetcher(
        "https://collector.torproject.org/archive/exit-lists/exit-list-" +
          month +
          ".tar.xz",
        { redirect: "error", signal },
      );
      if (closed) return;
      budget.observe("CollecTor", r);
      const max = 32 * 1024 * 1024;
      if (r.status !== 200 || Number(r.headers.get("content-length")) > max) {
        await r.body?.cancel();
        throw Error("Download failed");
      }
      let bytes = 0;
      const chunks = [];
      for await (const chunk of r.body) {
        bytes += chunk.length;
        if (bytes > max) throw Error("Download too large");
        chunks.push(chunk);
      }
      if (closed) return;
      phase = "Indexing";
      const data = await parse(Buffer.concat(chunks), month, signal);
      if (closed) return;
      db.exec("BEGIN IMMEDIATE");
      try {
        q("DELETE FROM tor_months WHERE month=?").run(month);
        q("INSERT INTO tor_months VALUES(?,?,?,?)").run(
          month,
          clock(),
          data.snapshots,
          bytes,
        );
        for (const [date, addresses] of data.days)
          insert.run(date, month, JSON.stringify(addresses));
        q(
          "DELETE FROM tor_months WHERE month IN (SELECT month FROM tor_months ORDER BY checked DESC LIMIT -1 OFFSET 6)",
        ).run();
        q("DELETE FROM archive_retry WHERE month=?").run(month);
        db.exec("COMMIT");
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
      phase = "Ready";
      budget.outcome("CollecTor", "Checked");
    } catch {
      if (!closed) {
        phase = "Archive unavailable or invalid";
        budget.outcome("CollecTor", "Invalid archive");
      }
    } finally {
      job = null;
    }
  }
  function start(address, date) {
    const row = info(address, date);
    if (row.error) return row;
    if (row.retry > clock()) return { error: "Archive retry pending." };
    if (row.next > clock()) return { phase: "Cached" };
    if (job || closed) return { error: "Another archive is running." };
    try {
      budget.take("CollecTor");
    } catch {
      return { error: "Archive quota or cooldown active." };
    }
    q("REPLACE INTO archive_retry VALUES(?,?)").run(row.month, clock() + day);
    job = new AbortController();
    phase = "Downloading";
    current = row.month;
    void download(row.month);
    return { phase };
  }
  return {
    info,
    start,
    tick,
    phase: () => phase,
    state() {
      return {
        phase,
        current,
        summary: store.config.archiveAuto ? summary : null,
        archives: loaded.all().filter((m) => m.checked >= cutoff()),
      };
    },
    purge() {
      remove.run(cutoff());
      q("DELETE FROM archive_retry WHERE until<=?").run(clock());
    },
    stop() {
      closed = true;
      job?.abort();
    },
  };
}
