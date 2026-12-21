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
  db.exec(`CREATE TABLE IF NOT EXISTS review_deadlines(ip TEXT,provider TEXT,baseline INTEGER,deadline INTEGER,PRIMARY KEY(ip,provider));
 CREATE TABLE IF NOT EXISTS review_jobs(ip TEXT,provider TEXT,attempt INTEGER,status TEXT,PRIMARY KEY(ip,provider));
 CREATE TABLE IF NOT EXISTS review_budget(ip TEXT PRIMARY KEY,at INTEGER);
 CREATE TABLE IF NOT EXISTS review_control(id INTEGER PRIMARY KEY,paused INTEGER);
 CREATE TABLE IF NOT EXISTS review_requests(ip TEXT,provider TEXT,requested INTEGER,PRIMARY KEY(ip,provider));
 CREATE TABLE IF NOT EXISTS review_watermark(id INTEGER PRIMARY KEY,at INTEGER);`);
  const q = (s) => db.prepare(s);
  const history = q(`WITH ranked AS (
 SELECT *,row_number() OVER(PARTITION BY ip,provider ORDER BY at DESC) AS seq FROM (
  SELECT ip,provider,at,data FROM manual_verdicts
  UNION ALL SELECT r.ip,r.provider,r.at,r.data FROM reputation r WHERE r.at>=? AND NOT EXISTS
  (SELECT 1 FROM manual_verdicts m WHERE m.ip=r.ip AND m.provider=r.provider AND m.at=r.at)))
 SELECT ip,provider,at,ranked.data, c.data AS cached FROM ranked LEFT JOIN provider_cache c ON
 c.address=ip AND c.service=provider AND c.observed=at AND c.expires>? WHERE seq<=2`);
  const ownership = q(`WITH owners AS (SELECT ip,provider,at,asn,org,
    lag(asn) OVER w previous,lag(org) OVER w prior,
    row_number() OVER (PARTITION BY ip,provider ORDER BY at DESC) n
    FROM ownership WHERE at>=? AND at<=? WINDOW w AS (PARTITION BY ip,provider ORDER BY at))
    SELECT * FROM owners WHERE n=1 AND previous IS NOT NULL AND
    (asn<>previous OR (org<>'' AND prior<>'' AND lower(org)<>lower(prior)))`);
  const plans = q("SELECT * FROM review_deadlines");
  const pin = q("INSERT OR REPLACE INTO review_deadlines VALUES(?,?,?,?)");
  const forget = q("DELETE FROM review_deadlines WHERE ip=? AND provider=?");
  const jobs = q("SELECT * FROM review_jobs");
  const budget = q("SELECT * FROM review_budget WHERE at>? ORDER BY at");
  const reserve = q("INSERT OR REPLACE INTO review_budget VALUES(?,?)");
  const record = q("INSERT OR REPLACE INTO review_jobs VALUES(?,?,?,?)");
  const paused = () =>
    !!q("SELECT paused FROM review_control WHERE id=1").get()?.paused;
  const requests = q("SELECT * FROM review_requests");
  const consume = q("DELETE FROM review_requests WHERE ip=? AND provider=?");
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
    if (!c.reviewAuto || c.osintMode !== "active" || paused()) return [];
    return reviewProviders.filter(
      (n) => c.reviewServices.includes(n) && c.providers.includes(n),
    );
  }
  function snapshot(bans, threats, events = [], planning = false) {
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
    const requested = new Map(
      requests.all().map((j) => [j.ip + "/" + j.provider, j.requested]),
    );
    const pinned = new Map(
      plans.all().map((j) => [j.ip + "/" + j.provider, j]),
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
    const ownerChanges = new Set();
    for (const row of ownership.all(now - c.retention * day, now)) {
      if (!sources.has(row.ip)) continue;
      const changed = row.asn !== row.previous;
      if (changed) ownerChanges.add([row.ip, row.provider, row.at].join("/"));
      updates.push({
        ip: row.ip,
        name: row.provider,
        at: row.at,
        label: changed ? "ASN" : "Organisation",
        from: changed ? row.previous : row.prior,
        to: changed ? row.asn : row.org,
      });
    }
    for (const [ip, src] of sources) {
      const latest = {},
        b = reviewed.get(ip),
        threat = threats[ip];
      for (const [name, [a, previous]] of src) {
        latest[name] = a;
        updates.push(
          ...changes(ip, name, a, previous).filter(
            (v) =>
              v.label !== "ASN" ||
              !ownerChanges.has([ip, name, v.at].join("/")),
          ),
        );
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
        signals: Object.fromEntries(
          [
            "vpn",
            "proxy",
            "residentialProxy",
            "tor",
            "relay",
            "cloud",
            "mobile",
            "residential",
            "hosting",
          ].map((k) => [
            k,
            k === "vpn"
              ? vpn.positive > 0
              : Object.values(latest).some(
                  (o) =>
                    o[k] === true &&
                    o.at > 0 &&
                    now - o.at <= c.staleHours * hour,
                ),
          ]),
        ),
        evidence: Object.keys(latest).filter((k) => latest[k]?.at),
        asn: latest.GeoLite2?.asn || latest.IPinfo?.asn,
        cc: latest.GeoLite2?.cc || latest.IPinfo?.cc || abuse?.cc,
        org: latest.GeoLite2?.org || latest.IPinfo?.org || abuse?.isp,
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
        // Refresh unsettled evidence as it goes stale, never more than daily.
        const interval =
          hour *
          (!c.reviewAdaptive || tier === "Routine"
            ? c["review" + tier]
            : Math.min(c["review" + tier], Math.max(24, c.staleHours)));
        const key = ip + "/" + provider;
        const prior = pinned.get(key);
        pinned.delete(key);
        const observed = latest[provider]?.at || 0;
        const baseline = Math.max(job?.attempt || 0, observed);
        const retry =
          job &&
          job.attempt >= observed &&
          [
            "Interrupted",
            "Rate limited",
            "Timed out",
            "Unavailable",
            "Connection error",
            "Upstream error",
          ].includes(job.status);
        // A missed deadline stays due even when the supporting evidence ages out.
        let due = baseline
          ? baseline + (retry ? hour : interval)
          : b.banned || 1;
        if (prior?.baseline === baseline) due = Math.min(prior.deadline, due);
        if (
          planning &&
          (prior?.deadline !== due || prior.baseline !== baseline)
        )
          pin.run(ip, provider, baseline, due);
        const immediate = requested.get(key);
        if (
          immediate &&
          immediate > now - day &&
          immediate >= baseline &&
          !retry
        )
          due = Math.min(due, immediate);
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
          reason:
            next <= now
              ? "Ready"
              : next === gate?.until
                ? "Provider cooldown"
                : next === allowed
                  ? "Daily budget"
                  : retry
                    ? "Retry backoff"
                    : "Review interval",
          due,
          status: job?.status,
          attempt: job?.attempt,
        });
        profile.next = Math.min(profile.next ?? Infinity, next);
      }
    }
    if (planning) for (const j of pinned.values()) forget.run(j.ip, j.provider);
    const order = { High: 0, Disputed: 1, Routine: 2 };
    // Ensures an older item can overtake new high priority work after a day.
    const priority = (j) => (j.due <= now - day ? -1 : order[j.tier]);
    const ready = queue
      .filter((j) => j.next <= now)
      .sort((a, b) => priority(a) - priority(b) || a.due - b.due);
    const targetTiers = new Map(queue.map((j) => [j.ip, j.tier]));
    const schedule = {
      enabled,
      disagreements: [...targetTiers.keys()].filter(
        (a) => profiles[a]?.disputed,
      ).length,
      recent: queue
        .filter((j) => j.attempt > now - day)
        .reduce(
          (acc, j) => {
            acc[
              j.status === "Cached"
                ? "cached"
                : j.status === "Checked"
                  ? "fresh"
                  : "other"
            ]++;
            return acc;
          },
          { cached: 0, fresh: 0, other: 0 },
        ),
      addresses: targetTiers.size,
      counts: Object.fromEntries(
        Object.keys(order).map((t) => [
          t,
          [...targetTiers.values()].filter((k) => k === t).length,
        ]),
      ),
      lastSuccess: queue.reduce(
        (latest, j) =>
          ["Checked", "Cached"].includes(j.status)
            ? Math.max(latest, j.attempt)
            : latest,
        0,
      ),
      paused: paused(),
      used: spent.length,
      upcoming: queue
        .slice()
        .sort((a, b) => a.next - b.next)
        .slice(0, 200),
      running: busy,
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
        q("DELETE FROM review_requests WHERE requested<=?").run(now - day);
        lastPurge = now;
      }
      const bans = reviews.state(),
        threats = {},
        view = feeds.snapshot();
      for (const b of bans.items)
        if (b.review && b.eligible) {
          const info = view.lookup(b.ip);
          if (info) store.activity.compare(b.ip, view.files, info.hits, now);
          if (safe(b)) threats[b.ip] = info;
        }
      if (!services().length && !c.reviewAlerts) {
        if (requests.get()) db.exec("DELETE FROM review_requests");
        if (!c.reviewAuto && plans.get())
          db.exec("DELETE FROM review_deadlines");
        if (watermark.get()) db.exec("DELETE FROM review_watermark");
        return;
      }
      const { ready, updates } = snapshot(bans, threats, [], true);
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
        consume.run(ip, p);
        forget.run(ip, p);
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
    priorities() {
      const bans = reviews.state(),
        view = feeds.snapshot(),
        threats = {};
      for (const b of bans.items)
        if (b.review && b.eligible) threats[b.ip] = view.lookup(b.ip);
      const { profiles } = snapshot(bans, threats);
      return new Set(
        Object.keys(profiles).filter((ip) => profiles[ip].tier !== "Routine"),
      );
    },
    tick,
    pause(value) {
      q("INSERT OR REPLACE INTO review_control VALUES(1,?)").run(Number(value));
      if (value) db.exec("DELETE FROM review_requests");
    },
    async preview() {
      const providers = services(),
        gates = usage();
      const addresses = reviews
        .state()
        .items.filter(safe)
        .map((b) => b.ip);
      return intel.preview(
        addresses,
        providers.filter((p) => !gates[p]?.disabled),
      );
    },
    request() {
      const now = clock(),
        allowed = services(),
        gates = usage();
      let count = 0;
      const add = q("INSERT OR REPLACE INTO review_requests VALUES(?,?,?)");
      for (const b of reviews.state().items)
        if (safe(b))
          for (const p of allowed)
            if (!gates[p]?.disabled) {
              add.run(b.ip, p, now);
              count++;
            }
      return count;
    },
    stop() {
      closed = true;
    },
    dashboard(state, bans, feeds) {
      const { ready, ...data } = snapshot(bans, feeds.threats, state.all);
      return data;
    },
  };
}
