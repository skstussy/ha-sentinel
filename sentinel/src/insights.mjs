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
export function reputation(rows, ban, history = [], initial) {
  const byTime = new Map();
  function add(name, data, fallback) {
    if (!name || !data) return;
    const at = data.at ?? fallback;
    if (!Number.isSafeInteger(at) || at <= 0 || at > 8640000000000000) return;
    const key = name + "-" + at;
    const row = byTime.get(key) || { name, at };
    for (const field of ["abuse", "reports", "malicious"])
      if (Number.isFinite(data[field]) && data[field] >= 0)
        row[field] = data[field];
    for (const field of ["noise", "tor", "vpn", "proxy", "relay"])
      if (typeof data[field] === "boolean") row[field] = data[field];
    if (
      name === "ExoneraTor" &&
      data.historyDate &&
      typeof data.historicalRelay === "boolean"
    ) {
      row.historyDate = data.historyDate;
      row.historicalRelay = data.historicalRelay;
      row.historicalExit = data.historicalExit;
    }
    if (
      name === "ipapi.is" &&
      ["vpn_server", "exit_node"].includes(data.vpnKind)
    )
      row.vpnKind = data.vpnKind;
    if (Number.isSafeInteger(data.vpnSeen)) row.vpnSeen = data.vpnSeen;
    if (["IP Tools", "Recovered cache"].includes(data.origin))
      row.origin = data.origin;
    // Offline database lookups are repeatable reads, not provider checks.
    if (name !== "GeoLite2") byTime.set(key, row);
  }
  function event(e) {
    if (e.source === "Simulation") add("Simulation", e, e.time);
    else
      for (const [name, obs] of Object.entries(e.observations || {}))
        add(name, obs, e.checkedAt);
  }
  function review(entries) {
    for (const [name, r] of Object.entries(entries || {}))
      add(name, r?.evidence, r?.checked);
  }
  // The same cached observation may survive in several places after an upgrade.
  if (initial?.event) event(initial.event);
  review(initial?.review);
  for (const e of rows) event(e);
  review(ban?.review);
  for (const r of history) add(r.provider, r);
  const series = [];
  for (const {
    name,
    at,
    abuse,
    malicious,
    reports,
    tor,
    noise,
    vpn,
    vpnKind,
    vpnSeen,
    proxy,
    relay,
    origin,
    historyDate,
    historicalRelay,
    historicalExit,
  } of byTime.values()) {
    const labels = [];
    if (historyDate)
      labels.push(
        historyDate +
          " UTC ±1 day · " +
          (!historicalRelay
            ? "No relay found"
            : historicalExit === true
              ? "Relay · Exit allowed"
              : historicalExit === false
                ? "Relay · Exit disallowed"
                : "Relay · Exit unknown"),
      );
    if (abuse != null) labels.push(abuse + "% abuse confidence");
    if (malicious != null) labels.push(malicious + " malicious detections");
    if (noise != null)
      labels.push(noise ? "Scanner observed" : "No scanner signal");
    if (tor != null) labels.push(tor ? "Tor exit" : "No Tor signal");
    if (vpn != null)
      labels.push(
        vpn
          ? vpnKind === "vpn_server"
            ? "VPN server"
            : vpnKind === "exit_node"
              ? "VPN exit reported"
              : "VPN detected"
          : name === "X4BNet"
            ? "No range match"
            : "No VPN signal",
      );
    if (relay != null)
      labels.push(relay ? "Privacy relay detected" : "No relay signal");
    if (proxy != null)
      labels.push(proxy ? "Proxy detected" : "No proxy signal");
    if (!labels.length && reports == null) continue;
    series.push({
      name,
      at,
      label: labels.join(" · "),
      score: abuse,
      reports,
      ...(origin && { origin }),
      ...(vpn != null && { vpn, vpnKind, vpnSeen }),
      ...(tor != null && { tor }),
    });
  }
  return series.sort((a, b) => b.at - a.at || a.name.localeCompare(b.name));
}

// Observed network characteristics are independent of abuse and login scores.
export function networkContext(record = {}, profile = {}) {
  const rows =
    record.networkEvidence ||
    Object.values(record.review || {})
      .map((r) => r.evidence)
      .filter(Boolean);
  const all = [
    record,
    ...rows,
    ...Object.values(record.observations || {}),
    profile.signals || {},
  ].filter(Boolean);
  const operator = all
    .flatMap((r) => [r.org, r.isp, r.owner])
    .find(
      (name) =>
        typeof name === "string" &&
        /\b(amazon (?:aws|web services|technologies)|google cloud|microsoft azure|digitalocean|linode|akamai connected cloud|ovh(?:cloud)?|hetzner|vultr|cloudflare|oracle cloud|contabo)\b/i.test(
          name,
        ),
    );
  const hosting =
    !!operator ||
    all.some(
      (o) =>
        o.cloud === true ||
        o.hosting === true ||
        !!(typeof o.hosting === "string" && o.hosting.trim()) ||
        o.networkType === "Data Center/Web Hosting/Transit",
    );
  const residential = all.some(
    (o) =>
      o.residential === true ||
      o.mobile === true ||
      ["Residential ISP", "Mobile ISP", "Fixed Line ISP"].includes(
        o.networkType,
      ),
  );
  const tags = [];
  if (hosting) tags.push("Hosting");
  if (residential) tags.push("Residential or mobile");
  for (const [key, name] of [
    ["vpn", "VPN"],
    ["proxy", "Proxy"],
    ["residentialProxy", "Residential proxy"],
    ["tor", "Tor exit"],
    ["relay", "Privacy relay"],
  ]) {
    if (
      profile.signals?.[key] ??
      (key === "vpn" && profile.positive != null
        ? profile.positive > 0
        : all.some((r) => r[key] === true))
    )
      tags.push(name);
  }
  return { hosting, residential, operator, tags };
}

export function decisionClues(state, ip, rows, ban, facts) {
  const logs = rows.filter(
    (e) => e.source === "Home Assistant log" && e.ip === ip,
  );
  const near = ban?.time
    ? logs.filter((e) => Math.abs(e.time - ban.time) <= 900000)
    : [];
  const clients = new Map();
  for (const r of logs)
    if (r.agent) clients.set(r.agent, (clients.get(r.agent) || 0) + 1);
  const devices = (state.registry || []).filter(
    (d) => d.kind === "Device" && d.target === ip,
  );
  const same = (d, e) =>
    !!(d.agent && e.agent && d.agent.toLowerCase() === e.agent.toLowerCase());
  const linked = near.some((e) => devices.some((d) => same(d, e)));
  const networks = new Set(
    (state.registry || [])
      .filter((d) => d.kind === "Device")
      .map((d) => d.target),
  );
  const agents = new Set([...clients.keys()].map((x) => x.toLowerCase()));
  const peer = state.all.find(
    (e) =>
      e.ip !== ip &&
      networks.has(e.ip) &&
      facts.asn &&
      String(e.asn) === String(facts.asn) &&
      e.source === "Home Assistant log" &&
      e.agent &&
      agents.has(e.agent.toLowerCase()),
  );
  const stale = logs.filter(
    (e) =>
      ["Token exchange", "WebSocket"].includes(e.method) &&
      e.time >= state.now - 7 * day,
  );
  const repeated = new Map();
  const recurring = stale.some((e) => {
    if (!e.agent) return false;
    const k = e.agent.toLowerCase();
    repeated.set(k, (repeated.get(k) || 0) + 1);
    return repeated.get(k) >= 3;
  });
  return {
    logs: logs.length,
    near: near.length,
    linked,
    registered: !!devices.length,
    peer: !!peer,
    recurring,
    clients: [...clients].sort((a, b) => b[1] - a[1]).slice(0, 5),
    mismatch:
      devices.some((d) => d.agent) && near.some((e) => e.agent) && !linked,
  };
}

// Same-provider repeats measure persistence. Only compare providers in the
// same freshness window and require a new reading from both sides to resolve.
export function compareVPN(series, now, days, hours = 72) {
  const byName = new Map(),
    latest = new Map(),
    seen = new Set();
  let conflict,
    resolved = 0;
  for (const r of series
    .filter(
      (r) =>
        typeof r.vpn === "boolean" &&
        r.at > 0 &&
        r.at >= now - days * day &&
        r.at <= now,
    )
    .sort((a, b) => a.at - b.at)) {
    const k = r.name + "/" + r.at;
    if (seen.has(k)) continue;
    seen.add(k);
    if (!byName.has(r.name))
      byName.set(r.name, {
        name: r.name,
        yes: 0,
        no: 0,
        neutral: 0,
        changes: 0,
        points: [],
      });
    const item = byName.get(r.name);
    const vote = r.vpn ? 1 : r.name === "X4BNet" ? 0 : -1;
    item[vote > 0 ? "yes" : vote < 0 ? "no" : "neutral"]++;
    if (item.points.length && item.points.at(-1).vote !== vote) item.changes++;
    item.points.push({ at: r.at, vote });
    latest.set(r.name, { vote, at: r.at });
    const active = [...latest].filter(
      ([name, x]) =>
        x.vote &&
        r.at - x.at <=
          Math.min(hours, name === "X4BNet" ? 24 : hours) * 3600000,
    );
    if (new Set(active.map(([, x]) => x.vote)).size > 1) {
      // Preserve the baseline for this disagreement. The first provider to
      // refresh may still disagree with a peer whose new check is pending.
      conflict ??= new Map();
      for (const [name, vote] of active)
        if (!conflict.has(name)) conflict.set(name, vote);
      resolved = 0;
    } else if (
      conflict &&
      [...conflict].every(([name, x]) =>
        active.some(([n, y]) => name === n && y.at > x.at),
      )
    ) {
      resolved = r.at;
      conflict = null;
    }
  }
  return {
    providers: [...byName.values()],
    checks: seen.size,
    resolved,
    unresolved: !!conflict,
  };
}

export function campaignGroups(state, days = 0) {
  const groups = new Map(),
    changed = new Set((state.updates || []).map((u) => u.ip));
  const rows = [...state.all, ...banRecords(state.bans)];
  for (const [index, e] of rows.entries()) {
    if (!e.ip || (days && (!e.time || e.time < state.now - days * day)))
      continue;
    const p = state.profiles?.[e.ip],
      net = prefix(e.ip),
      asn = e.asn || p?.asn,
      org = String(e.org || e.isp || p?.org || "").trim();
    for (const key of new Set([
      net !== "Unknown" && net,
      asn && "AS" + asn,
      org && !/^(unknown|n\/a|none)$/i.test(org) && org,
    ])) {
      if (!key) continue;
      if (!groups.has(key))
        groups.set(key, { key, ips: new Set(), rows: [], indices: [] });
      const group = groups.get(key);
      group.ips.add(e.ip);
      group.rows.push(e);
      group.indices.push(index);
    }
  }
  const unique = new Map();
  for (const g of groups.values()) {
    if (g.ips.size < 2) continue;
    const ips = [...g.ips].sort(),
      id = g.indices.join(","),
      previous = unique.get(id);
    if (previous && previous.count === g.rows.length) {
      previous.links.push(g.key);
      continue;
    }
    const clues = new Map(),
      countries = new Set(),
      dates = new Set();
    function add(label, ip) {
      if (!clues.has(label)) clues.set(label, new Set());
      clues.get(label).add(ip);
    }
    let last = 0,
      prior,
      bursts = 0,
      attempts = 0,
      first = Infinity,
      undated = 0;
    for (const r of g.rows.sort((a, b) => a.time - b.time)) {
      if (r.cc) countries.add(r.cc);
      if (!r.ban) {
        attempts++;
        if (r.method && r.method !== "Unknown")
          add("Method · " + r.method, r.ip);
        const family = String(r.agent || "").match(
          /Firefox|Chrome|Safari|curl|python[- ]requests|Home Assistant|Edge|okhttp/i,
        )?.[0];
        if (family) add("Client · " + family.toLowerCase(), r.ip);
      }
      if (!r.time) {
        undated++;
        continue;
      }
      if (last && prior !== r.ip && r.time - last <= 10 * 60000) bursts++;
      first = Math.min(first, r.time);
      last = r.time;
      prior = r.ip;
      dates.add(Math.floor(last / day));
    }
    let disputes = 0,
      changes = 0,
      high = 0;
    for (const ip of ips) {
      if (changed.has(ip)) changes++;
      if (state.profiles?.[ip]?.disputed) disputes++;
      if (state.profiles?.[ip]?.tier === "High") high++;
      for (const h of state.threats?.[ip]?.hits || [])
        if (!h.stale && h.feed !== "Commercial") add("List · " + h.feed, ip);
    }
    const common = [...clues]
      .filter(([, set]) => set.size > 1)
      .map(([label, set]) => label + " (" + set.size + ")");
    unique.set(id, {
      key: g.key,
      links: [g.key],
      ips,
      attempts,
      count: g.rows.length,
      first: last ? first : 0,
      last,
      undated,
      bursts,
      common,
      countries: [...countries],
      days: dates.size,
      disputes,
      changes,
      high,
      strength:
        bursts && common.length
          ? "Timing and shared signals"
          : bursts
            ? "Timing overlap"
            : common.length
              ? "Shared signals"
              : "Network only",
    });
  }
  return [...unique.values()].sort(
    (a, b) =>
      b.high - a.high ||
      b.disputes - a.disputes ||
      b.bursts - a.bursts ||
      b.last - a.last,
  );
}
