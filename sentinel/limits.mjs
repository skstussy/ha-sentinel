import { DatabaseSync } from "node:sqlite";
import { quotaWindows, quotaDefaults, day } from "./shared.mjs";

// Counts attempts, including failures. No addresses, URLs, keys or responses are stored here.
export function requestBudget(
  db = new DatabaseSync(":memory:"),
  settings = () => quotaDefaults,
  clock = Date.now,
) {
  db.exec(`
   CREATE TABLE IF NOT EXISTS provider_calls(service TEXT NOT NULL, at INTEGER NOT NULL);
   CREATE INDEX IF NOT EXISTS by_service_time ON provider_calls(service,at);
   CREATE TABLE IF NOT EXISTS provider_outcomes(service TEXT,hour INTEGER,ok INTEGER,failed INTEGER,PRIMARY KEY(service,hour));
   CREATE TABLE IF NOT EXISTS provider_status(service TEXT PRIMARY KEY,consecutive INTEGER,lastError TEXT,errorAt INTEGER,lastGood INTEGER,backoff INTEGER);
   CREATE TABLE IF NOT EXISTS provider_wait(service TEXT PRIMARY KEY,until INTEGER NOT NULL);
 `);
  const getStatus = db.prepare("SELECT * FROM provider_status WHERE service=?");
  const hist = db.prepare(
    "SELECT hour,ok,failed FROM provider_outcomes WHERE service=? AND hour>=? ORDER BY hour",
  );
  const upsert = db.prepare(
    "INSERT INTO provider_outcomes VALUES(?,?,?,?) ON CONFLICT(service,hour) DO UPDATE SET ok=ok+excluded.ok,failed=failed+excluded.failed",
  );
  const setStatus = db.prepare(
    "INSERT OR REPLACE INTO provider_status VALUES(?,?,?,?,?,?)",
  );
  const trimHist = db.prepare("DELETE FROM provider_outcomes WHERE hour<?");
  // Only fixed, sanitized categories. Never store request URLs, response bodies or addresses.
  function outcome(name, status) {
    if (!db.isOpen || !Object.hasOwn(quotaDefaults, name)) return;
    const now = clock(),
      ok = status === "Checked",
      old = getStatus.get(name);
    const reason = [
      "Timed out",
      "Unavailable",
      "Access denied",
      "Historical database error",
      "Unverified historical response",
      "Inconclusive history",
      "Connection error",
      "Invalid archive",
      "Upstream error",
    ].includes(status)
      ? status
      : "Unavailable";
    const failures = ok ? 0 : Math.min(8, (old?.consecutive || 0) + 1);
    const backoff =
      failures < 3
        ? 0
        : now + Math.min(6 * 3600000, 900000 * 2 ** (failures - 3));
    upsert.run(name, Math.floor(now / 3600000), Number(ok), Number(!ok));
    setStatus.run(
      name,
      failures,
      ok ? old?.lastError || "" : reason,
      ok ? old?.errorAt || 0 : now,
      ok ? now : old?.lastGood || 0,
      backoff,
    );
    if (backoff) wait.run(name, backoff);
  }
  const record = db.prepare(
    "INSERT INTO provider_calls(service,at) VALUES(?,?)",
  );
  const remove = db.prepare("DELETE FROM provider_calls WHERE at<=?");
  const paused = db.prepare("SELECT until FROM provider_wait WHERE service=?");
  const wait = db.prepare(
    "INSERT INTO provider_wait(service,until) VALUES(?,?) ON CONFLICT(service) DO UPDATE SET until=max(until,excluded.until)",
  );
  const recent = db.prepare(
    "SELECT at FROM provider_calls WHERE service=? AND at>? ORDER BY at DESC LIMIT 1 OFFSET ?",
  );
  const total = db.prepare(
    "SELECT count(*) n FROM provider_calls WHERE service=? AND at>?",
  );
  let lastCleanup = 0;
  const sessions = new Map();
  let keyless = false;
  function state(service, now, includeCounts) {
    const limits = { ...settings()[service] };
    if (keyless && service === "ProxyCheck")
      for (const k of ["day", "week", "month"])
        limits[k] = Math.min(limits[k], quotaDefaults.ProxyCheck[k]);
    let until = paused.get(service)?.until || 0;
    const used = {};
    let disabled = false;
    for (const [key, span] of Object.entries(quotaWindows)) {
      const max = limits[key];
      if (!max) disabled = true;
      if (includeCounts) used[key] = total.get(service, now - span).n;
      if (max && (!includeCounts || used[key] >= max)) {
        const row = recent.get(service, now - span, max - 1);
        if (row) until = Math.max(until, row.at + span);
      }
    }
    return {
      disabled,
      until: until > now ? until : 0,
      used,
      ...(keyless && service === "ProxyCheck" && { limits }),
    };
  }
  function take(service) {
    const now = clock();
    if (now - lastCleanup >= 3600000) {
      remove.run(now - quotaWindows.month);
      trimHist.run(Math.floor(now / 3600000) - 167);
      lastCleanup = now;
    }
    const gate = state(service, now, false);
    if (gate.disabled || gate.until) throw Error("Rate limited");
    // Reserve synchronously before handing off to the transport.
    record.run(service, now);
    sessions.set(service, (sessions.get(service) || 0) + 1);
    return sessions.get(service);
  }
  function observe(service, res) {
    if (!db.isOpen || !res?.headers?.get) return;
    const now = clock(),
      h = res.headers;
    const retry = h.get("retry-after");
    const remaining =
      h.get("x-ratelimit-remaining") ?? h.get("ratelimit-remaining");
    const spent =
      remaining !== null && remaining.trim() !== "" && Number(remaining) === 0;
    const limited =
      res.status === 429 ||
      spent ||
      (service === "ipapi.is" && res.status === 403);
    let until = 0;
    if (retry)
      until = /^\d+$/.test(retry.trim())
        ? now + Number(retry) * 1000
        : Date.parse(retry) || 0;
    if (limited) {
      const reset = Number(h.get("x-ratelimit-reset"));
      const delta = Number(h.get("ratelimit-reset"));
      if (reset > 0) until = Math.max(until, reset * (reset > 1e12 ? 1 : 1000));
      if (delta > 0) until = Math.max(until, now + delta * 1000);
      if (!(until > now))
        until = now + (service === "GreyNoise" ? 7 * day : day);
    }
    if (until > now)
      wait.run(service, Math.min(Math.ceil(until), 8640000000000000));
  }
  return {
    setKeylessProxyCheck(value) {
      keyless = value;
    },
    take,
    observe,
    outcome,
    history() {
      const now = clock();
      return Object.fromEntries(
        Object.keys(quotaDefaults).map((p) => [
          p,
          {
            ...getStatus.get(p),
            hours: hist.all(p, Math.floor(now / 3600000) - 167),
          },
        ]),
      );
    },
    usage() {
      const now = clock();
      return Object.fromEntries(
        Object.keys(quotaDefaults).map((service) => [
          service,
          {
            ...state(service, now, true),
            requests: sessions.get(service) || 0,
          },
        ]),
      );
    },
  };
}
