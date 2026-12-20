import { randomUUID } from "node:crypto";
import ipaddr from "ipaddr.js";
import { z } from "zod";
import { ip, addressKind } from "./security.mjs";
import {
  providerNames,
  confidence,
  networkEvidence,
  countryConflict,
} from "./shared.mjs";
import { prefix, reputation } from "./src/insights.mjs";

const target = z.string().trim().max(64).transform(ip).refine(Boolean);
const command = z.union([
  z.strictObject({ ip: target }),
  z.strictObject({
    ip: target,
    providers: z.array(z.enum(providerNames)).min(1).max(providerNames.length),
    confirmed: z.literal(true),
  }),
  z.strictObject({ cancel: z.uuid() }),
]);

export function assessment(observations, attempts, matches) {
  const evidence = confidence(observations);
  const signals = networkEvidence({ observations });
  const flags = ["vpn", "proxy", "hosting", "tor"].filter((k) =>
    signals.some((r) => r[k] === true),
  );
  const lines = [
    attempts === 1 ? "One retained failure." : attempts + " retained failures.",
  ];
  if (countryConflict({ observations }))
    lines.push("Providers disagree on country.");
  if (flags.includes("hosting")) lines.push("Hosting infrastructure reported.");
  if (flags.includes("vpn")) lines.push("A provider flagged VPN use.");
  if (flags.includes("proxy")) lines.push("A provider flagged a proxy.");
  if (flags.includes("tor")) lines.push("An exit node was reported.");
  if (!signals.some((r) => r.vpn != null || r.proxy != null))
    lines.push("VPN and proxy status unknown.");
  const devices = matches.filter((r) => r.kind === "Device").length;
  lines.push(
    devices
      ? "A local device label matches this IP. Check the client and time."
      : "No registered device matches this IP.",
  );
  return { evidence, flags, devices, summary: lines.join(" ") };
}

export function ipTools(store, intel, bans = () => [], usage = () => ({})) {
  const jobs = new Map();
  let running = false,
    closed = false;
  const latest = store.db.prepare(
    "SELECT ip, json_extract(data,'$.asn') as asn, time FROM monitor_events ORDER BY time DESC,id DESC LIMIT 25001",
  );
  const cacheExpiry = store.db.prepare(
    "SELECT expires FROM provider_cache WHERE service=? AND address=? AND observed=?",
  );
  function list() {
    for (const [id, j] of jobs)
      if (j.end && j.end < Date.now() - 600000) jobs.delete(id);
    return [...jobs.values()]
      .reverse()
      .map((j) => ({ ...j, status: { ...j.status } }));
  }
  async function processQueue() {
    if (running) return;
    running = true;
    try {
      for (const job of jobs.values()) {
        if (closed) break;
        if (job.end) continue;
        job.phase = "Running";
        for (const provider of job.providers) {
          if (closed || job.end) break;
          job.current = provider;
          let status = "Disabled";
          if (
            store.config.osintMode === "active" &&
            store.config.providers.includes(provider)
          ) {
            try {
              const result = await intel(job.ip, [provider]);
              status = result.diagnostics?.[provider] || "No match";
            } catch {
              status = "Unavailable";
            }
          }
          if (closed || job.end) break;
          job.status[provider] = status;
          job.done++;
        }
        if (!job.end) {
          job.phase = "Complete";
          job.current = "";
          job.end = Date.now();
        }
      }
    } finally {
      running = false;
    }
  }

  async function evaluate(address) {
    const kind = addressKind(address),
      isPublic = kind === "public";
    const local =
      isPublic && intel
        ? await intel(address, store.config.providers, false, true)
        : {};
    if (closed) throw Error("Stopped");
    const rows = store.source(address);
    const items = bans(),
      ban = items.find((b) => b.ip === address);
    const initial = store.hub.file(address)?.initial;
    const observations = {},
      origin = {};
    function add(provider, e, source, fallback) {
      if (!e || !providerNames.includes(provider)) return;
      const at = e.at ?? fallback;
      if (
        observations[provider] &&
        (observations[provider].at || 0) >= (at || 0)
      )
        return;
      observations[provider] = { ...e, at };
      origin[provider] = source;
    }
    for (const [name, e] of Object.entries(local.observations || {}))
      add(name, e, name === "GeoLite2" ? "Local" : "Cached");
    for (const [name, r] of Object.entries(ban?.review || {}))
      add(name, r.evidence, "Ban review", r.checked);
    for (const row of rows)
      for (const [name, e] of Object.entries(row.observations || {}))
        add(name, e, "Event", row.checkedAt);
    const asn =
      providerNames.map((p) => observations[p]?.asn).find(Boolean) ||
      rows[0]?.asn;
    const subnet = prefix(address),
      related = new Map();
    const recent = latest.all();
    const ranges = new Map();
    function consider(other, otherASN, time) {
      if (other === address) return;
      const sameASN = !!asn && String(asn) === String(otherASN);
      if (!ranges.has(other)) ranges.set(other, prefix(other));
      const sameRange = ranges.get(other) === subnet;
      if (!sameASN && !sameRange) return;
      const prev = related.get(other);
      related.set(other, {
        ip: other,
        sameASN: sameASN || !!prev?.sameASN,
        sameRange,
        time: Math.max(time || 0, prev?.time || 0),
      });
    }
    for (const b of items)
      if (b.review)
        consider(
          b.ip,
          b.review.GeoLite2?.evidence?.asn || b.review.IPinfo?.evidence?.asn,
          b.banned,
        );
    for (const r of recent.slice(0, 25000)) consider(r.ip, r.asn, r.time);
    const labels = store.hub
      .match({ ip: address, asn })
      .map(({ kind, label }) => ({ kind, label }));
    const analysis = assessment(observations, rows.length, labels);
    const history = reputation(
      [...rows, { observations }],
      ban,
      store.reputation(address),
      initial,
    );
    const budget = usage();
    const services = providerNames
      .filter((p) => observations[p] || store.config.providers.includes(p))
      .map((name) => {
        const data = observations[name];
        const expires =
          data?.at && name !== "GeoLite2"
            ? cacheExpiry.get(name, address, data.at)?.expires
            : undefined;
        return {
          name,
          data,
          origin: origin[name] || local.diagnostics?.[name] || "No evidence",
          expires: expires
            ? Math.min(
                expires,
                data.at +
                  (name === "Tor" ? 1 : store.config.cacheHours) * 3600000,
              )
            : undefined,
          retryAt: budget[name]?.until,
          paused: budget[name]?.disabled,
        };
      });
    const parsed = ipaddr.process(address);
    const logged = rows.filter((r) => r.source === "Home Assistant log");
    const clients = [...new Set(logged.map((r) => r.agent).filter(Boolean))];
    // Never export arbitrary provider strings, identifiers, coordinates or local labels.
    const redacted = {
      attempts: rows.length,
      forwarded: logged.length,
      reviewed: !!ban?.review,
      related: related.size,
      summary: analysis.summary,
      agreement: analysis.evidence.label,
      disagreement: analysis.evidence.disagreement,
      verdicts: history
        .filter((x) => providerNames.includes(x.name))
        .slice(0, 50)
        .map((x) => ({
          provider: x.name,
          verdict: x.label,
          reports: x.reports,
        })),
      flags: analysis.flags,
      deviceMatches: analysis.devices,
      checks: history.length,
      providers: services.filter((r) => r.data).map((r) => r.name),
    };
    return {
      ip: address,
      kind,
      scope: parsed.range(),
      family: parsed.kind() === "ipv4" ? "IPv4" : "IPv6",
      subnet,
      asn,
      observations,
      services,
      labels,
      analysis,
      redacted,
      history,
      attempts: rows.length,
      forwarded: logged.length,
      clients,
      first: rows.at(-1)?.time,
      last: rows[0]?.time,
      banned: ban?.banned,
      reviewed: !!ban?.review,
      nearBan: ban?.banned
        ? logged.filter((r) => Math.abs(r.time - ban.banned) <= 900000).length
        : null,
      relatedCount: related.size,
      truncated: recent.length > 25000,
      related: [...related.values()]
        .sort((a, b) => b.time - a.time)
        .slice(0, 50),
    };
  }
  return {
    list,
    evaluate,
    stop() {
      closed = true;
      jobs.clear();
    },
    async run(body) {
      const parsed = command.safeParse(body);
      if (!parsed.success)
        return {
          error:
            "Enter one IPv4 or IPv6 address and choose supported providers.",
        };
      const { ip: address, providers, cancel } = parsed.data;
      if (cancel) {
        const job = jobs.get(cancel);
        if (!job || job.end) return { error: "No active job." };
        job.end = Date.now();
        job.phase = "Stopped";
        job.current = "";
        return { ok: true };
      }
      if (!providers) return { result: await evaluate(address) };
      if (
        !intel ||
        store.config.osintMode !== "active" ||
        addressKind(address) !== "public" ||
        providers.some(
          (p) => p === "GeoLite2" || !store.config.providers.includes(p),
        )
      )
        return {
          error:
            "Active OSINT requires a public IP and saved external providers.",
        };
      const current = list();
      if (current.some((j) => j.ip === address && !j.end))
        return { error: "Already queued." };
      if (current.filter((j) => !j.end).length >= 24)
        return { error: "Queue full. Try again later." };
      if (jobs.size >= 64) jobs.delete(current.reverse().find((j) => j.end).id);
      const job = {
        id: randomUUID(),
        ip: address,
        providers: [...new Set(providers)],
        status: {},
        done: 0,
        phase: "Queued",
        start: Date.now(),
      };
      jobs.set(job.id, job);
      void processQueue();
      return { job: job.id };
    },
  };
}
