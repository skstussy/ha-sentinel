import { randomUUID } from "node:crypto";
import { z } from "zod";
import { addressKind, ip } from "./security.mjs";
import { day } from "./shared.mjs";

export function installReports(db) {
  db.exec(
    "CREATE TABLE IF NOT EXISTS abuse_reports(id INTEGER PRIMARY KEY,ip TEXT,at INTEGER,lastEvent INTEGER,total INTEGER,status TEXT,UNIQUE(ip,lastEvent)); CREATE TABLE IF NOT EXISTS successful_sessions(ip TEXT PRIMARY KEY,at INTEGER)",
  );
  db.prepare(
    "UPDATE abuse_reports SET status='Delivery unknown' WHERE status='Sending'",
  ).run();
}
const edit = z.strictObject({
  ip: z.string(),
  includeStart: z.boolean(),
  includeCount: z.boolean(),
});
const approval = z.strictObject({
  ip: z.string(),
  token: z.string().uuid(),
  confirmed: z.literal(true),
});
const iso = (t) => new Date(t).toISOString();
export function reportCentre(
  store,
  { budget, key, demo = false, send = fetch, clock = Date.now },
) {
  const drafts = new Map();
  const q = (s) => store.db.prepare(s);
  const provider = "AbuseIPDB";
  function inspect(address, now, peer) {
    const config = store.config;
    const history = q(
      "SELECT at,total,status FROM abuse_reports WHERE ip=? ORDER BY at DESC LIMIT 50",
    ).all(address);
    const session = q(
      "SELECT at FROM successful_sessions WHERE ip=? AND at>=?",
    ).get(address, now - config.retention * day);
    const previous =
      q("SELECT max(lastEvent) AS id FROM abuse_reports WHERE ip=?").get(
        address,
      ).id ?? 0;
    const evidence = q(
      "SELECT count(*) AS total,min(time) AS first,max(time) AS last,max(id) AS lastEvent FROM monitor_events WHERE ip=? AND id>? AND time BETWEEN ? AND ? AND (status IS NULL OR status='reviewed') AND json_extract(data,'$.source')='Home Assistant log' AND json_extract(data,'$.method')='Web login'",
    ).get(address, previous, now - day, now);
    const matches = store.hub
      .match({ ip: address })
      .filter((r) => ["Device", "Network"].includes(r.kind));
    const stage = q("SELECT stage FROM dossiers WHERE ip=?").get(
      address,
    )?.stage;
    const gate = budget?.usage()[provider];
    let reason = "";
    if (demo) reason = "Simulation only. Reporting is disabled.";
    else if (
      addressKind(address) !== "public" ||
      store.protectedSource(address) ||
      peer === address ||
      store.policy(address)?.status === "trusted" ||
      matches.length ||
      ["Legitimate", "Resolved"].includes(stage) ||
      session
    )
      reason =
        "Known, protected, resolved or recently authenticated source. Review locally.";
    else if (history[0]?.status === "Sending" || history[0]?.at > now - 900000)
      reason =
        "Already attempted. Wait at least 15 minutes and check the report history.";
    else if (evidence.total < 3)
      reason =
        "Requires three new HA web login failures within 24 hours. Bans and reputation alone are insufficient.";
    else if (
      !config.allowReporting ||
      config.osintMode !== "active" ||
      !config.providers.includes(provider) ||
      !key
    )
      reason =
        "Enable manual reporting, Active OSINT and AbuseIPDB with a key in Settings.";
    else if (!gate || gate.disabled || gate.until > now)
      reason = "AbuseIPDB quota paused. Check System Health.";
    return { evidence, reason, sessionAt: session?.at, history };
  }
  function read(address, peer) {
    const now = clock();
    return {
      ...inspect(address, now, peer),
      network: store.networks.list(address, store.config, now),
    };
  }
  function build(address, options, peer) {
    const { reason, evidence: e } = inspect(address, clock(), peer);
    if (reason) return { error: reason };
    // Structured edits only. Never pass through logs, account labels, headers or arbitrary text.
    const comment =
      (options.includeCount
        ? e.total + " failed web login attempts"
        : "Repeated failed web login attempts") +
      (options.includeStart ? " observed from " + iso(e.first) : " observed") +
      ".";
    return {
      payload: {
        ip: address,
        categories: "18",
        timestamp: iso(e.last),
        comment,
      },
      lastEvent: e.lastEvent,
      total: e.total,
    };
  }
  function preview(input, actor, peer) {
    const result = edit.safeParse(input);
    if (!result.success || !ip(input.ip))
      return { error: "Invalid report options." };
    const address = ip(input.ip);
    const draft = build(address, result.data, peer);
    if (draft.error) return draft;
    const now = clock(),
      token = randomUUID(),
      expires = now + 300000;
    for (const [k, item] of drafts)
      if (item.expires <= now || item.actor === actor) drafts.delete(k);
    if (drafts.size >= 100) return { error: "Too many pending approvals." };
    drafts.set(token, { ...draft, actor, expires, options: result.data });
    return { token, expires, payload: draft.payload };
  }
  async function submit(input, actor, peer, user) {
    const invalid = {
      error: "Approval expired or evidence changed. Prepare a new preview.",
    };
    if (!approval.safeParse(input).success) return invalid;
    const pending = drafts.get(input.token);
    if (!pending || pending.actor !== actor || pending.payload.ip !== input.ip)
      return invalid;
    drafts.delete(input.token);
    const now = clock();
    if (pending.expires <= now) return invalid;
    const current = build(input.ip, pending.options, peer);
    if (
      current.error ||
      current.lastEvent !== pending.lastEvent ||
      current.total !== pending.total ||
      JSON.stringify(current.payload) !== JSON.stringify(pending.payload)
    )
      return invalid;
    try {
      budget.take(provider);
    } catch {
      return { error: "Provider quota paused." };
    }
    // Persist before the first await. An interrupted delivery is never automatically replayed.
    const id = q(
      "INSERT INTO abuse_reports(ip,at,lastEvent,total,status) VALUES(?,?,?,?,'Sending')",
    ).run(input.ip, now, current.lastEvent, current.total).lastInsertRowid;
    store.audit(user, "Approved AbuseIPDB report", "#" + id);
    let status = "Delivery unknown";
    try {
      const response = await send("https://api.abuseipdb.com/api/v2/report", {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(10000),
        headers: {
          Key: key,
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(current.payload),
      });
      budget.observe(provider, response);
      if (response.ok) {
        const body = await response.json();
        if (ip(body?.data?.ipAddress) === input.ip) status = "Submitted";
      } else {
        if (response.status === 429) status = "Rate limited";
        else if (response.status >= 400 && response.status < 500)
          status = "Rejected";
        await response.body?.cancel();
      }
    } catch {
      /* Never echo provider payloads or secrets. */
    }
    if (store.db.isOpen) {
      q("UPDATE abuse_reports SET status=? WHERE id=?").run(status, id);
      store.audit(user, "AbuseIPDB · " + status, "#" + id);
    }
    return { status };
  }
  return { read, preview, submit };
}
