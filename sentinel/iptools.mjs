import { historicalDays, lifetime } from "./anonymity.mjs";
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
  z.strictObject({
    ip: target,
    providers: z.tuple([z.literal("ExoneraTor")]),
    date: z.iso.date(),
    confirmed: z.literal(true),
  }),
  z.strictObject({
    preview: z.literal(true),
    ips: z.array(target).min(1).max(24),
    providers: z.array(z.enum(providerNames)).min(1).max(providerNames.length),
  }),
  z.strictObject({ cancel: z.uuid() }),
  z.strictObject({ cancelBatch: z.uuid() }),
  z.strictObject({
    ips: z.array(target).min(1).max(24),
    providers: z.array(z.enum(providerNames)).min(1).max(providerNames.length),
    confirmed: z.literal(true),
  }),
]);

export function assessment(observations, attempts, matches) {
  const evidence = confidence(observations);
  const signals = networkEvidence({ observations });
  const flags = [
    "vpn",
    "proxy",
    "hosting",
    "tor",
    "relay",
    "residentialProxy",
  ].filter((k) => signals.some((r) => r[k] === true));
  const lines = [
    attempts === 1 ? "One retained failure." : attempts + " retained failures.",
  ];
  if (countryConflict({ observations }))
    lines.push("Providers disagree on country.");
  if (flags.includes("hosting")) lines.push("Hosting infrastructure reported.");
  if (flags.includes("vpn")) lines.push("A provider flagged VPN use.");
  if (flags.includes("proxy")) lines.push("A provider flagged a proxy.");
  if (flags.includes("tor")) lines.push("An exit node was reported.");
  if (flags.includes("relay")) lines.push("A privacy relay was reported.");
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

export function ipTools(
  store,
  intel,
  bans = () => [],
  usage = () => ({}),
  feeds,
) {
  const jobs = new Map();
  store.db.exec(
    "CREATE TABLE IF NOT EXISTS bulk_queue(id TEXT PRIMARY KEY, batch TEXT,ip TEXT,start INTEGER,pending TEXT)",
  );
  const checkpoint = store.db.prepare(
    "REPLACE INTO bulk_queue VALUES (?,?,?,?,?)",
  );
  const remove = store.db.prepare("DELETE FROM bulk_queue WHERE id=?");
  function persist(j) {
    if (!j.batch || closed) return;
    const remaining = j.providers.filter(
      (p) => !Object.hasOwn(j.status, p) || j.waits[p],
    );
    if (j.end || !remaining.length) remove.run(j.id);
    else
      checkpoint.run(j.id, j.batch, j.ip, j.start, JSON.stringify(remaining));
  }
  let resumed = false;
  function resume() {
    if (resumed || closed) return;
    resumed = true;
    for (const row of store.db
      .prepare("SELECT * FROM bulk_queue ORDER BY start")
      .all()) {
      const { id, ip, batch, start } = row;
      const providers = JSON.parse(row.pending).filter(
        (p) =>
          providerNames.includes(p) &&
          p !== "ExoneraTor" &&
          p !== "GeoLite2" &&
          store.config.providers.includes(p),
      );
      if (
        !intel ||
        !providers.length ||
        store.config.osintMode !== "active" ||
        addressKind(ip) !== "public" ||
        !retained(ip) ||
        store.protectedSource(ip) ||
        store.policy(ip)?.status === "trusted"
      ) {
        remove.run(id);
        continue;
      }
      jobs.set(id, {
        id,
        batch,
        start,
        ip,
        providers,
        waits: {},
        status: {},
        done: 0,
        saved: [],
        phase: "Resuming",
      });
    }
    if (jobs.size) void processQueue();
  }
  let timer,
    running = false,
    closed = false;
  const savedEvent = store.db.prepare(
    "SELECT 1 FROM monitor_events WHERE ip=? LIMIT 1",
  );
  function retained(address) {
    return (
      !!savedEvent.get(address) ||
      store.hasManual(address) ||
      bans().some((b) => b.ip === address && b.review)
    );
  }
  const latest = store.db.prepare(
    "SELECT ip, json_extract(data,'$.asn') as asn, json_extract(data,'$.org') as org, json_extract(data,'$.isp') as isp, time FROM monitor_events ORDER BY time DESC,id DESC LIMIT 25001",
  );
  const cacheExpiry = store.db.prepare(
    "SELECT expires FROM provider_cache WHERE service=? AND address=? AND observed=?",
  );
  function days(address) {
    return historicalDays(
      store.source(address),
      bans().find((b) => b.ip === address),
    );
  }
  function list() {
    for (const [id, j] of jobs)
      if (j.end && j.end < Date.now() - 600000) jobs.delete(id);
    return [...jobs.values()].reverse().map(({ waits, ...j }) => ({
      ...j,
      status: { ...j.status },
      saved: [...j.saved],
    }));
  }
  async function processQueue() {
    if (running || closed) return;
    clearTimeout(timer);
    running = true;
    try {
      for (const job of jobs.values()) {
        if (closed) break;
        if (job.end) continue;
        if (job.batch && !retained(job.ip)) {
          job.phase = "Source no longer retained";
          job.end = Date.now();
          persist(job);
          store.activity.job(job);
          continue;
        }
        job.phase = "Running";
        for (const provider of job.providers) {
          if (closed || job.end) break;
          if (Object.hasOwn(job.status, provider) && !job.waits[provider])
            continue;
          const enabled =
            store.config.osintMode === "active" &&
            store.config.providers.includes(provider) &&
            !usage()[provider]?.disabled;
          if (enabled && job.waits[provider] > Date.now()) continue;
          delete job.waits[provider];
          job.current = provider;
          let status = "Disabled";
          if (enabled) {
            try {
              // The shared lookup checks its cache before reserving a request.
              // Other providers and cached addresses can finish during a cooldown.
              if (
                provider === "ExoneraTor" &&
                !days(job.ip).some((d) => d.date === job.date)
              )
                throw Error("Date expired");
              const result = await intel(
                job.ip,
                [provider],
                false,
                false,
                job.date,
              );
              status = result.diagnostics?.[provider] || "No match";
              if (
                job.batch &&
                status === "Rate limited" &&
                !job.end &&
                !closed
              ) {
                const gate = usage()[provider];
                if (!gate?.disabled && gate?.until > Date.now()) {
                  job.waits[provider] = gate.until;
                  job.status[provider] = "Waiting for quota";
                  continue;
                }
              }
              if (
                !closed &&
                !job.end &&
                ["Checked", "Cached"].includes(status)
              ) {
                try {
                  if (
                    store.saveManual(
                      job.ip,
                      provider,
                      result.observations?.[provider],
                    )
                  )
                    job.saved.push(provider);
                } catch {
                  status += " · Could not save verdict";
                }
              }
            } catch {
              status = "Unavailable";
            }
          }
          if (closed || job.end) break;
          job.status[provider] = status;
          job.done++;
          persist(job);
          store.activity.job(job);
        }
        if (!job.end) {
          job.current = "";
          if (job.done === job.providers.length) {
            job.phase = "Complete";
            job.end = Date.now();
            delete job.retryAt;
          } else {
            job.phase = "Waiting for quota";
            job.retryAt = Math.min(...Object.values(job.waits));
          }
          persist(job);
          store.activity.job(job);
        }
      }
    } finally {
      running = false;
      const next = Math.min(
        ...[...jobs.values()]
          .filter((j) => !j.end && j.retryAt)
          .map((j) => j.retryAt),
      );
      if (!closed && Number.isFinite(next)) {
        timer = setTimeout(
          processQueue,
          Math.max(100, Math.min(60000, next - Date.now() + 20)),
        );
        timer.unref();
      }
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
    // A newer DNS miss supersedes an older hostname in the tools panel.
    const savedNetwork = store.networks.list(address, store.config);
    for (const n of savedNetwork) {
      if ((observations[n.service]?.at || 0) > n.at) continue;
      const fields =
        n.service === "RDAP"
          ? {
              owner: n.owner,
              registrant: n.registrant,
              registry: n.registry,
              abuseContact: n.abuseContact,
            }
          : { host: n.host, names: n.names, noPtr: n.noPtr };
      if (observations[n.service]?.at === n.at)
        Object.assign(observations[n.service], fields);
      else add(n.service, fields, "Saved lookup", n.at);
    }
    const retained = store.reputation(address);
    // Keep the original observation time when only a saved privacy verdict
    // remains. Never attach it to a newer observation or renew the cache.
    for (const { provider, origin: source, ...obs } of retained)
      if (
        [
          "AbuseIPDB",
          "IPinfo",
          "ProxyCheck",
          "ipapi.is",
          "X4BNet",
          "Tor",
        ].includes(provider)
      )
        add(provider, obs, source || "Retained");
    const asn =
      providerNames.map((p) => observations[p]?.asn).find(Boolean) ||
      rows[0]?.asn;
    const subnet = prefix(address),
      related = new Map();
    const recent = latest.all();
    const ranges = new Map();
    const operators = new Set(
      Object.values(observations)
        .flatMap((o) => [o.org, o.isp, o.owner])
        .filter((x) => typeof x === "string" && x.trim())
        .map((x) => x.trim().toLowerCase()),
    );
    function consider(other, otherASN, time, names) {
      if (other === address) return;
      const sameASN = !!asn && String(asn) === String(otherASN);
      if (!ranges.has(other)) ranges.set(other, prefix(other));
      const sameRange = ranges.get(other) === subnet;
      const sameProvider = names.some(
        (x) => typeof x === "string" && operators.has(x.trim().toLowerCase()),
      );
      if (!sameASN && !sameRange && !sameProvider) return;
      const prev = related.get(other);
      related.set(other, {
        ip: other,
        sameASN: sameASN || !!prev?.sameASN,
        sameRange,
        sameProvider: sameProvider || !!prev?.sameProvider,
        time: Math.max(time || 0, prev?.time || 0),
      });
    }
    for (const b of items)
      if (b.review)
        consider(
          b.ip,
          b.review.GeoLite2?.evidence?.asn || b.review.IPinfo?.evidence?.asn,
          b.banned,
          Object.values(b.review).flatMap((r) => [
            r.evidence?.org,
            r.evidence?.isp,
            r.evidence?.owner,
          ]),
        );
    for (const r of recent.slice(0, 25000))
      consider(r.ip, r.asn, r.time, [r.org, r.isp]);
    const labels = store.hub
      .match({ ip: address, asn })
      .map(({ kind, label }) => ({ kind, label }));
    const analysis = assessment(observations, rows.length, labels);
    const history = reputation(
      [...rows, { observations }],
      ban,
      retained,
      initial,
    );
    const budget = usage();
    const services = providerNames
      .filter(
        (p) =>
          p !== "ExoneraTor" &&
          (observations[p] || store.config.providers.includes(p)),
      )
      .map((name) => {
        const data = observations[name];
        const expires =
          data?.at && name !== "GeoLite2"
            ? name === "X4BNet"
              ? data.at + lifetime(name, data, store.config)
              : cacheExpiry.get(name, address, data.at)?.expires
            : undefined;
        return {
          name,
          data,
          origin: origin[name] || local.diagnostics?.[name] || "No evidence",
          expires: expires
            ? Math.min(expires, data.at + lifetime(name, data, store.config))
            : undefined,
          retryAt: budget[name]?.until,
          paused: budget[name]?.disabled,
        };
      });
    const parsed = ipaddr.process(address);
    const logged = rows.filter((r) => r.source === "Home Assistant log");
    const clients = [...new Set(logged.map((r) => r.agent).filter(Boolean))];
    const mobile = Object.values(observations).some(
      (o) => o.networkType === "Mobile ISP" || o.mobile === true,
    );
    // Cross-address hints require both a shared network and a matching
    // forwarded client family. Never infer a device from a carrier alone.
    const deviceClues = store.hub
      .registry()
      .filter((d) => d.kind === "Device" && d.agent)
      .flatMap((d) => {
        const link = related.get(d.target);
        if (d.target !== address && !link?.sameASN && !link?.sameRange)
          return [];
        const hits = logged.filter(
          (e) => e.agent && e.agent.toLowerCase() === d.agent.toLowerCase(),
        );
        if (!hits.length) return [];
        return [
          {
            label: d.label,
            exact: d.target === address,
            near: hits.some(
              (e) =>
                ban?.banned != null && Math.abs(e.time - ban.banned) <= 900000,
            ),
            count: hits.length,
          },
        ];
      });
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
          verdict:
            x.name === "ExoneraTor"
              ? x.label.split(" · ").slice(1).join(" · ")
              : x.label,
          reports: x.reports,
        })),
      flags: analysis.flags,
      deviceMatches: analysis.devices,
      checks: history.length,
      deviceClues: deviceClues.length,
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
      mobile,
      deviceClues,
      threat: {
        ...feeds?.lookup(address),
        attempts: rows.length,
        known: deviceClues.some((d) => d.exact),
      },
      analysis,
      redacted,
      history,
      hasManual: store.hasManual(address),
      attempts: rows.length,
      forwarded: logged.length,
      clients,
      first: rows.at(-1)?.time,
      last: rows[0]?.time,
      historicalDays: isPublic ? historicalDays(rows, ban) : [],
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
    resume,
    evaluate,
    stop() {
      closed = true;
      clearTimeout(timer);
      jobs.clear();
    },
    async run(body) {
      const parsed = command.safeParse(body);
      if (!parsed.success)
        return {
          error:
            "Enter one IPv4 or IPv6 address and choose supported providers.",
        };
      const { ip: address, ips, providers, cancel, cancelBatch } = parsed.data;
      if (closed) return { error: "Queue stopped." };
      if (cancel || cancelBatch) {
        const pending = [...jobs.values()].filter(
          (j) => !j.end && (cancel ? j.id === cancel : j.batch === cancelBatch),
        );
        if (!pending.length) return { error: "No active job." };
        for (const job of pending) {
          job.end = Date.now();
          job.phase = "Stopped";
          persist(job);
          store.activity.job(job);
          job.current = "";
          delete job.retryAt;
        }
        return { ok: true };
      }
      if (!providers) return { result: await evaluate(address) };
      const { date } = parsed.data;
      if (
        providers.includes("ExoneraTor") &&
        (!date || ips || !days(address).some((d) => d.date === date))
      )
        return {
          error:
            "Choose a retained event or ban date at least two UTC days ago.",
        };
      const addresses = [...new Set(ips || [address])];
      if (ips && addresses.some((a) => !retained(a)))
        return {
          error:
            "Bulk checks require retained sources. Refresh your selection.",
        };
      if (
        !intel ||
        store.config.osintMode !== "active" ||
        addresses.some((a) => addressKind(a) !== "public") ||
        providers.some(
          (p) => p === "GeoLite2" || !store.config.providers.includes(p),
        )
      )
        return {
          error:
            "Active OSINT requires a public IP and saved external providers.",
        };
      if (parsed.data.preview)
        return { estimate: await intel.preview(addresses, providers) };
      resume();
      const current = list();
      if (current.some((j) => addresses.includes(j.ip) && !j.end))
        return { error: "Already queued." };
      if (current.filter((j) => !j.end).length + addresses.length > 24)
        return { error: "Queue full. Try again later." };
      const batch = ips ? randomUUID() : undefined,
        ids = [];
      const finished = current.reverse().filter((j) => j.end);
      for (const item of addresses) {
        if (jobs.size >= 64) jobs.delete(finished.shift().id);
        const job = {
          id: randomUUID(),
          batch,
          waits: {},
          ip: item,
          date,
          providers: [...new Set(providers)],
          status: {},
          saved: [],
          done: 0,
          phase: "Queued",
          start: Date.now(),
        };
        jobs.set(job.id, job);
        persist(job);
        store.activity.job(job);
        ids.push(job.id);
      }
      void processQueue();
      return batch ? { batch, jobs: ids } : { job: ids[0] };
    },
  };
}
