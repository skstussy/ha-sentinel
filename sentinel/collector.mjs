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
      next,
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
  return {
    info,
    start(address, date) {
      const row = info(address, date);
      if (row.error) return row;
      if (row.next > clock()) return { phase: "Cached" };
      if (job || closed) return { error: "Another archive is running." };
      try {
        budget.take("CollecTor");
      } catch {
        return { error: "Archive quota or cooldown active." };
      }
      job = new AbortController();
      phase = "Downloading";
      current = row.month;
      void download(row.month);
      return { phase };
    },
    state() {
      return {
        phase,
        current,
        archives: loaded.all().filter((m) => m.checked >= cutoff()),
      };
    },
    purge() {
      remove.run(cutoff());
    },
    stop() {
      closed = true;
      job?.abort();
    },
  };
}
