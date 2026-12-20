import ipaddr from "ipaddr.js";
import { day } from "../shared.mjs";
export function canonical(value) {
  try {
    const text = value.trim();
    if (
      text.includes("%") ||
      (!text.includes(":") && !ipaddr.IPv4.isValidFourPartDecimal(text))
    )
      return null;
    return ipaddr.process(text).toString();
  } catch {
    return null;
  }
}
export function prefix(address) {
  try {
    const a = ipaddr.process(address);
    if (a.kind() === "ipv4") return a.octets.slice(0, 3).join(".") + ".0/24";
    return (
      new ipaddr.IPv6([...a.parts.slice(0, 3), 0, 0, 0, 0, 0]).toString() +
      "/48"
    );
  } catch {
    return "Unknown";
  }
}

export function groupSources(records, mode) {
  const result = new Map(),
    ranges = new Map();
  for (const e of records) {
    let key;
    if (mode === "prefix") {
      if (!ranges.has(e.ip)) ranges.set(e.ip, prefix(e.ip));
      key = ranges.get(e.ip);
    } else if (mode === "asn") key = e.asn ? "AS" + e.asn : "Unknown";
    else key = e.org || e.isp || "Unknown";
    if (!result.has(key))
      result.set(key, {
        key,
        ips: new Set(),
        attempts: 0,
        bans: 0,
        high: 0,
        last: 0,
      });
    const g = result.get(key);
    g.ips.add(e.ip);
    g.last = Math.max(g.last, e.time || 0);
    if (e.ban) g.bans++;
    else {
      g.attempts++;
      if (e.score >= 60) g.high++;
    }
  }
  return [...result.values()].sort(
    (a, b) => b.high - a.high || b.ips.size - a.ips.size || b.last - a.last,
  );
}

export function banRecords(bans) {
  return (bans?.items || [])
    .filter((b) => b.review && b.eligible)
    .map(({ ip, review, banned }) => {
      const facts = {};
      for (const row of Object.values(review))
        Object.assign(facts, row.evidence);
      return {
        ...facts,
        ...review.GeoLite2?.evidence,
        ban: true,
        time: banned,
        ip,
        review,
      };
    });
}
export function daily(state, offset = 0) {
  const t = new Date(state.now);
  t.setHours(0, 0, 0, 0);
  t.setDate(t.getDate() - offset);
  const start = +t;
  const end = Math.min(state.now + 1, t.setDate(t.getDate() + 1));
  t.setDate(t.getDate() - 2);
  const prev = +t;
  const seen = new Set(),
    current = new Set(),
    high = [],
    rows = [];
  const trusted = new Set(
    state.policy.filter((p) => p.status === "trusted").map((p) => p.ip),
  );
  let prior = 0;
  for (const e of state.all) {
    if (e.time < start) {
      seen.add(e.ip);
      if (e.time >= prev) prior++;
    } else if (e.time < end) {
      current.add(e.ip);
      rows.push(e);
      if (e.score >= state.config.threshold && !e.status && !trusted.has(e.ip))
        high.push(e);
    }
  }
  const fresh = [...current].filter((ip) => !seen.has(ip)).length;
  const bans = (state.bans?.items || []).filter(
    (b) => b.banned != null && b.banned >= start && b.banned < end,
  );
  high.sort((a, b) => b.score - a.score || b.time - a.time);
  return {
    rows,
    high,
    start,
    end,
    prior,
    bans,
    fresh,
    unique: current.size,
    peak: high[0]?.score || 0,
  };
}
export function bookmarkKeys(records) {
  const ordinal = new Map();
  return records.map((e) => {
    if (!e.ban) return e.time + "-event-" + e.id;
    const n = (ordinal.get(e.time) || 0) + 1;
    ordinal.set(e.time, n);
    return e.time + "-ban-" + n;
  });
}
export function timeBins(rows, count, incidents) {
  if (!rows.length) return [];
  const min = rows[0].time,
    max = rows.at(-1).time;
  const slots = Array.from({ length: max === min ? 1 : count }, () => ({
    attempts: 0,
    bans: 0,
    high: 0,
    incidents: 0,
  }));
  const seen = new Set();
  rows.forEach((e, i) => {
    const idx = Math.min(
      slots.length - 1,
      Math.floor(((e.time - min) * slots.length) / Math.max(1, max - min)),
    );
    const s = slots[idx];
    s.first ??= i;
    s.last = i;
    if (e.ban) s.bans++;
    else {
      s.attempts++;
      if (e.score >= 60) s.high++;
      if (incidents.has(e.incident) && !seen.has(e.incident)) {
        s.incidents++;
        s.firstIncident ??= i;
        seen.add(e.incident);
      }
    }
  });
  return slots;
}
export function deviceEvidence(events, ip, at, reference, when) {
  const matches = events.filter(
    (e) =>
      e.ip === ip &&
      (e.source === "Home Assistant log" || e.source === "Simulation"),
  );
  const nearby =
    at == null
      ? []
      : matches.filter((e) => Math.abs(e.time - at) <= 15 * 60000);
  const names = (rows) => [
    ...new Set(rows.map((e) => e.agent).filter(Boolean)),
  ];
  const ref = canonical(reference);
  return {
    count: matches.length,
    agents: names(matches),
    nearby,
    nearAgents: names(nearby),
    same: ref ? ref === canonical(ip) : null,
    gap:
      at != null && Number.isFinite(when) ? Math.abs(when - at) / 60000 : null,
  };
}
export function reputation(rows, ban, history = []) {
  const byTime = new Map();
  function add(fallback, obs) {
    for (const [name, d] of Object.entries(obs || {})) {
      if (!d) continue;
      const at = d.at ?? fallback;
      if (!Number.isFinite(at)) continue;
      const label =
        d.abuse != null
          ? d.abuse + "% abuse confidence"
          : d.malicious != null
            ? d.malicious + " malicious detections"
            : d.noise != null
              ? d.noise
                ? "Scanner observed"
                : "No scanner signal"
              : d.tor != null
                ? d.tor
                  ? "Tor exit"
                  : "No Tor signal"
                : null;
      if (label)
        byTime.set(name + "-" + at, {
          name,
          at,
          label,
          score: d.abuse,
          reports: d.reports,
        });
    }
  }
  for (const r of history) add(r.at, { [r.provider]: r });
  for (const e of rows) {
    if (e.source === "Simulation") add(e.time, { Simulation: e });
    else add(e.checkedAt, e.observations);
  }
  for (const [name, r] of Object.entries(ban?.review || {}))
    add(r.checked, { [name]: r.evidence });
  return [...byTime.values()].sort((a, b) => b.at - a.at);
}
