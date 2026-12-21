import { prefix } from "./insights.mjs";
import { day, vpnProfile } from "../shared.mjs";
// Overlapping indicators help scope a review. No identity attribution or automatic enforcement.
export function campaigns(rows, threats = {}) {
  const buckets = new Map(),
    groups = new Map(),
    ranges = new Map();
  for (const row of rows) {
    if (!row.ip || !row.time) continue;
    if (!ranges.has(row.ip)) ranges.set(row.ip, prefix(row.ip));
    const nets = [row.asn && "AS" + row.asn, ranges.get(row.ip)].filter(
      (x) => x && x !== "Unknown",
    );
    const clues = [
      row.method && "Method · " + row.method,
      row.agent && "Client · " + row.agent,
      ...(threats[row.ip]?.hits || [])
        .filter((h) => !h.stale && h.feed !== "Commercial")
        .map((h) => "List · " + (h.operator || h.feed)),
    ].filter(Boolean);
    for (const net of nets)
      for (const clue of clues) {
        // Overlapping windows also catch groups across a clock-hour boundary.
        for (const shift of [0, 1800000]) {
          const k = JSON.stringify([
            net,
            clue,
            Math.floor((row.time + shift) / 3600000),
          ]);
          let b = buckets.get(k);
          if (!b) {
            b = { net, clue, first: row.time, last: row.time, ips: new Set() };
            buckets.set(k, b);
          }
          b.ips.add(row.ip);
          b.first = Math.min(row.time, b.first);
          b.last = Math.max(row.time, b.last);
        }
      }
  }
  for (const b of buckets.values())
    if (b.ips.size > 1) {
      const ips = [...b.ips].sort(),
        k = JSON.stringify(ips);
      let g = groups.get(k);
      if (
        !g ||
        (b.last > g.last &&
          Math.max(b.last, g.last) - Math.min(b.first, g.first) > 3600000)
      ) {
        g = {
          ips,
          first: b.first,
          last: b.last,
          networks: new Set(),
          clues: new Set(),
        };
        groups.set(k, g);
      }
      if (Math.max(b.last, g.last) - Math.min(b.first, g.first) > 3600000)
        continue;
      g.first = Math.min(g.first, b.first);
      g.networks.add(b.net);
      g.clues.add(b.clue);
      g.last = Math.max(g.last, b.last);
    }
  return [...groups.values()].sort((a, b) => b.last - a.last).slice(0, 20);
}
export function historyMatrix(series, at, now, hours, entries = []) {
  const ordered = series
    .filter((r) => r.at <= now)
    .slice()
    .sort((a, b) => a.at - b.at);
  function column(time, prior = false) {
    if (!time) return {};
    const pairs = new Map();
    for (const r of ordered)
      if (r.at <= time) {
        const rows = pairs.get(r.name) || [];
        rows.push(r);
        pairs.set(r.name, rows);
      }
    const latest = [...pairs.values()]
      .map((list) => list.at(prior ? -2 : -1))
      .filter(Boolean);
    const vpns = latest.filter((r) => r.vpn != null);
    const tor = latest.find((r) => r.name === "Tor" && r.tor != null);
    const abuse = latest.find((r) => r.name === "AbuseIPDB" && r.score != null);
    const snapshot = prior ? Math.max(0, ...latest.map((r) => r.at)) : time;
    const vpn = vpns.length
      ? vpnProfile(
          Object.fromEntries(vpns.map((r) => [r.name, r])),
          {},
          snapshot,
          hours,
        )
      : null;
    const feed = new Map(),
      found = new Set();
    for (const r of entries
      .filter((x) => x.at <= time)
      .slice()
      .sort((a, b) => b.at - a.at)) {
      if (prior && !found.has(r.source)) {
        found.add(r.source);
        continue;
      }
      if (!feed.has(r.source)) feed.set(r.source, r);
    }
    const stale = (r) => (snapshot - r.at > hours * 3600000 ? " · stale" : "");
    return {
      abuse: abuse && abuse.score + "%" + stale(abuse),
      vpn: vpn?.label,
      tor:
        tor &&
        (tor.tor ? "Listed" : "No match") +
          (snapshot - tor.at > 3600000 ? " · stale" : ""),
      lists: feed.size
        ? [...feed.values()].filter((r) => r.score > 0).length + " listed"
        : undefined,
    };
  }
  return [column(at), column(now, true), column(now)];
}
export function deviceContext(state, ip, rows, facts) {
  const known = new Set(
    (state.registry || [])
      .filter((d) => d.kind === "Device")
      .map((d) => d.target),
  );
  const family = new Set(
    rows
      .filter((e) => e.source === "Home Assistant log" && e.agent)
      .map((e) => e.agent.toLowerCase()),
  );
  const peers = state.all.filter(
    (e) =>
      e.ip !== ip &&
      known.has(e.ip) &&
      e.source === "Home Assistant log" &&
      e.time >= state.now - 90 * day,
  );
  const sameASN = (e) => !!facts.asn && String(e.asn) === String(facts.asn);
  return {
    networks: new Set(peers.filter(sameASN).map((e) => e.ip)).size,
    client: peers.some((e) => e.agent && family.has(e.agent.toLowerCase())),
    operator: peers.some(
      (e) =>
        !!(facts.org || facts.isp) &&
        (facts.org || facts.isp) === (e.org || e.isp),
    ),
  };
}
export function providerStatus(u, h, now, enabled) {
  if (!enabled || u?.disabled) return "Off";
  if (h?.backoff > now) return "Backoff";
  if (u?.until > now) return "Cooldown";
  if (h?.consecutive) return "Attention";
  return h?.lastGood ? "Healthy" : "Untested";
}
export const advice = {
  "Historical database error":
    "Tor returned a server problem. No relay conclusion is possible. Wait before checking again.",
  "Unverified historical response":
    "The result did not verify the address and date. Check for a provider format change.",
  "Inconclusive history":
    "Coverage for the requested day is incomplete. Try a local archive.",
  "Access denied": "Check your plan and credentials in the app configuration.",
  "Timed out":
    "No response within the time limit. Wait for the next eligible window.",
  "Connection error": "Check DNS and outbound connectivity.",
  "Invalid archive":
    "No usable archive was installed. The last verified index stays intact.",
  "Upstream error":
    "The provider returned a server error. Let the cooldown finish.",
  Unavailable: "Check connectivity and provider availability before retrying.",
};
