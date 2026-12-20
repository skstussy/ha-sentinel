import { day, vpnProfile, reviewProviders } from "./shared.mjs";
import { addressKind } from "./security.mjs";

const hour = 3600000;
const kinds = {
  vpn: "VPN",
  proxy: "Proxy",
  tor: "Tor",
  abuse: "Abuse",
  asn: "ASN",
  cc: "Country",
};
function changes(ip, name, a, b) {
  if (!b) return [];
  const result = [];
  for (const [k, label] of Object.entries(kinds)) {
    if (a[k] == null || b[k] == null || a[k] === b[k]) continue;
    const value = (x) =>
      typeof x === "boolean"
        ? x
          ? "Detected"
          : name === "X4BNet"
            ? "No range match"
            : "Negative"
        : x;
    result.push({
      ip,
      name,
      at: a.at,
      label,
      from: value(b[k]),
      to: value(a[k]),
    });
  }
  return result;
}

export function monitoring(
  store,
  reviews,
  feeds,
  intel,
  usage,
  alert,
  clock = Date.now,
) {
  const db = store.db;
  db.exec(`CREATE TABLE IF NOT EXISTS review_jobs(ip TEXT,provider TEXT,attempt INTEGER,status TEXT,PRIMARY KEY(ip,provider));
 CREATE TABLE IF NOT EXISTS review_budget(ip TEXT PRIMARY KEY,at INTEGER);
 CREATE TABLE IF NOT EXISTS review_watermark(id INTEGER PRIMARY KEY,at INTEGER);`);
  const q = (s) => db.prepare(s);
  const history = q(`WITH ranked AS (
 SELECT *,row_number() OVER(PARTITION BY ip,provider ORDER BY at DESC) AS seq FROM (
  SELECT ip,provider,at,data FROM manual_verdicts
  UNION ALL SELECT r.ip,r.provider,r.at,r.data FROM reputation r WHERE r.at>=? AND NOT EXISTS
  (SELECT 1 FROM manual_verdicts m WHERE m.ip=r.ip AND m.provider=r.provider AND m.at=r.at)))
 SELECT ip,provider,at,ranked.data, c.data AS cached FROM ranked LEFT JOIN provider_cache c ON
 c.address=ip AND c.service=provider AND c.observed=at AND c.expires>? WHERE seq<=2`);
  const jobs = q("SELECT * FROM review_jobs");
  const budget = q("SELECT * FROM review_budget WHERE at>? ORDER BY at");
  const reserve = q("INSERT OR REPLACE INTO review_budget VALUES(?,?)");
  const record = q("INSERT OR REPLACE INTO review_jobs VALUES(?,?,?,?)");
  const watermark = q("SELECT at FROM review_watermark WHERE id=1");
  const mark = q("INSERT OR REPLACE INTO review_watermark VALUES(1,?)");
  let closed = false,
    busy = false,
    lastPurge = 0;
  function safe(b) {
    return (
      b.review &&
      b.eligible &&
      addressKind(b.ip) === "public" &&
      !store.protectedSource(b.ip) &&
      store.policy(b.ip)?.status !== "trusted"
    );
  }
  function services() {
    const c = store.config;
    if (!c.reviewAuto || c.osintMode !== "active") return [];
    return reviewProviders.filter(
      (n) => c.reviewServices.includes(n) && c.providers.includes(n),
    );
  }
  function snapshot(bans, threats, events = []) {
    const now = clock(),
      c = store.config,
      sources = new Map(),
      profiles = {},
      updates = [],
      queue = [];
    const limits = usage(),
      enabled = services(),
      spent = budget.all(now - day);
    const recent = new Set(spent.map((r) => r.ip));
    const attempts = new Map(
      jobs.all().map((j) => [j.ip + "/" + j.provider, j]),
    );
    function put(ip, name, o, at) {
      if (!o || !Number.isSafeInteger(at) || at <= 0 || at > now + 60000)
        return;
      if (!sources.has(ip)) sources.set(ip, new Map());
      const src = sources.get(ip);
      if (!src.has(name)) src.set(name, []);
      const rows = src.get(name);
      const same = rows.find((x) => x.at === at);
      if (same) Object.assign(same, o, { at });
      else if (rows.length < 2 || at > rows[1].at) {
        rows.push({ ...o, at });
        rows.sort((a, b) => b.at - a.at);
        rows.length = Math.min(rows.length, 2);
      }
    }
    for (const e of events)
      for (const [name, o] of Object.entries(e.observations || {}))
        put(e.ip, name, o, o.at ?? e.checkedAt);
    const reviewed = new Map(
      bans.items.filter((b) => b.review).map((b) => [b.ip, b]),
    );
    for (const b of reviewed.values()) {
      if (!sources.has(b.ip)) sources.set(b.ip, new Map());
      for (const [name, r] of Object.entries(b.review))
        put(b.ip, name, r.evidence, r.evidence?.at ?? r.checked);
    }
    for (const r of history.all(now - c.retention * day, now)) {
      put(
        r.ip,
        r.provider,
        { ...JSON.parse(r.cached || "{}"), ...JSON.parse(r.data) },
        r.at,
      );
    }
    for (const ip of Object.keys(threats))
      if (!sources.has(ip)) sources.set(ip, new Map());
    for (const [ip, src] of sources) {
      const latest = {},
        b = reviewed.get(ip),
        threat = threats[ip];
      for (const [name, [a, previous]] of src) {
        latest[name] = a;
        updates.push(...changes(ip, name, a, previous));
      }
      for (const h of threat?.changes || [])
        if (!h.stale)
          updates.push({
            ip,
            name: h.operator || h.feed,
            at: h.at,
            label: h.feed === "IPsum" ? "IPsum" : "Listing",
            from: h.prior || "Absent",
            to: h.score || "Removed",
          });
      const vpn = vpnProfile(latest, threat, now, c.staleHours);
      const abuse = latest.AbuseIPDB;
      const high =
        (abuse?.abuse >= 75 && now - abuse.at <= c.staleHours * hour) ||
        !!threat?.hits?.some(
          (h) =>
            !h.stale &&
            (h.feed === "DROP" || (h.feed === "IPsum" && h.score >= 3)),
        );
      const tier = high ? "High" : vpn.disputed ? "Disputed" : "Routine";
      const profile = (profiles[ip] = {
        ...vpn,
        abuse: abuse?.abuse,
        abuseAt: abuse?.at,
        tier,
      });
      if (b?.banned && c.commercialVPN)
        profile.historical = feeds.historical(ip, b.banned);
      if (!b || !enabled.length || !safe(b)) continue;
      for (const provider of enabled) {
        const gate = limits[provider];
        if (gate?.disabled) continue;
        const job = attempts.get(ip + "/" + provider);
        const interval = c["review" + tier] * hour;
        const due = Math.max(
          (latest[provider]?.at || 0) + interval,
          (job?.attempt || 0) +
            (job?.status === "Rate limited" ? hour : interval),
        );
        const allowed =
          recent.has(ip) || spent.length < c.reviewDaily
            ? 0
            : spent[spent.length - c.reviewDaily].at + day;
        const next = Math.max(due, allowed, gate?.until || 0);
        queue.push({
          ip,
          provider,
          tier,
          next,
          due,
          status: job?.status,
          attempt: job?.attempt,
        });
        profile.next = Math.min(profile.next ?? Infinity, next);
      }
    }
    const order = { High: 0, Disputed: 1, Routine: 2 };
    const ready = queue
      .filter((j) => j.next <= now)
      .sort((a, b) => order[a.tier] - order[b.tier] || a.due - b.due);
    const schedule = {
      enabled,
      used: spent.length,
      ready: ready.length,
      total: queue.length,
      next: queue.length
        ? queue.reduce((m, r) => Math.min(m, r.next), Infinity)
        : null,
      last: queue
        .filter((j) => j.attempt)
        .sort((a, b) => b.attempt - a.attempt)
        .slice(0, 5),
    };
    return {
      profiles,
      updates: updates.sort((a, b) => b.at - a.at).slice(0, 200),
      schedule,
      ready,
    };
  }
  async function tick() {
    if (closed || busy) return;
    busy = true;
    try {
      const now = clock(),
        c = store.config;
      if (now - lastPurge >= hour) {
        q("DELETE FROM review_budget WHERE at<=?").run(now - day);
        q("DELETE FROM review_jobs WHERE attempt<?").run(
          now - Math.max(30, c.retention) * day,
        );
        lastPurge = now;
      }
      if (!services().length && !c.reviewAlerts) {
        if (watermark.get()) db.exec("DELETE FROM review_watermark");
        return;
      }
      const bans = reviews.state(),
        threats = {},
        lookup = feeds.snapshot().lookup;
      for (const b of bans.items) if (safe(b)) threats[b.ip] = lookup(b.ip);
      const { ready, updates } = snapshot(bans, threats);
      const since = watermark.get()?.at;
      const latest = updates.find((u) => Object.hasOwn(threats, u.ip));
      if (!c.reviewAlerts && since) db.exec("DELETE FROM review_watermark");
      if (c.reviewAlerts && (!since || latest?.at > since)) {
        mark.run(now);
        if (since && c.reviewAlerts && latest) alert();
      }
      const first = ready[0];
      if (!first) return;
      const { ip } = first;
      // Count each distinct address from its most recent attempt, including a
      // provider that was deferred until later in the rolling window.
      for (const job of ready.filter((j) => j.ip === ip)) {
        const p = job.provider;
        if (
          closed ||
          !services().includes(p) ||
          !reviews.state().items.some((b) => b.ip === ip && safe(b))
        )
          break;
        reserve.run(ip, clock());
        record.run(ip, p, clock(), "Interrupted");
        const result = await intel(ip, [p]);
        if (closed) return;
        const status = result.diagnostics?.[p] || "Unavailable";
        record.run(ip, p, clock(), status);
        store.remember(ip, result.observations, { silent: true });
        if (
          c.reviewAlerts &&
          store.config.reviewAlerts &&
          result.observations?.[p]
        ) {
          const o = result.observations[p];
          const prior = store
            .reputation(ip)
            .find((x) => x.provider === p && x.at < o.at);
          if (changes(ip, p, o, prior).length) {
            alert();
            mark.run(clock());
          }
        }
      }
    } finally {
      busy = false;
    }
  }
  return {
    tick,
    stop() {
      closed = true;
    },
    dashboard(state, bans, feeds) {
      const { ready, ...data } = snapshot(bans, feeds.threats, state.all);
      return data;
    },
  };
}
