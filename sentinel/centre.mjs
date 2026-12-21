import { z } from "zod";
import { day } from "./shared.mjs";
import { ip, cleanNote, addressKind, networks, matches } from "./security.mjs";

const stages = ["New", "Investigating", "Suspicious", "Legitimate", "Resolved"];
const annotation = z
  .string()
  .max(600)
  .refine((v) => !v || !!cleanNote(v))
  .transform((v) => cleanNote(v));
const entry = z.strictObject({
  action: z.literal("case-file"),
  ip: z.string(),
  stage: z.enum(stages),
  revision: z.int().nonnegative(),
  note: annotation,
  reason: annotation,
  attachment: z.string().max(4096).default(""),
});
const rule = z.strictObject({
  action: z.literal("registry"),
  kind: z.enum(["Device", "Network", "Watch IP", "Watch ASN"]),
  target: z.string().trim().max(100),
  label: annotation,
  agent: z.string().max(40).default(""),
  days: z.union([z.literal(0), z.literal(1), z.literal(7)]),
  provider: z.enum(["", "AbuseIPDB", "GreyNoise", "VirusTotal", "Tor"]),
  confirmed: z.boolean().optional(),
});
function network(raw) {
  let [a, n, ...rest] = raw.split("/");
  if (rest.length || !ip(a) || !/^\d{1,3}$/.test(n)) return "";
  const cidr = ip(a) + "/" + Number(n);
  try {
    networks(cidr);
    return cidr;
  } catch {
    return "";
  }
}
export function worse(previous, next) {
  return (
    !!previous &&
    (["abuse", "malicious"].some(
      (k) => Number.isFinite(previous[k]) && next[k] > previous[k],
    ) ||
      ["tor", "noise"].some((k) => previous[k] === false && next[k] === true))
  );
}
export function centre(db, audit, config) {
  db.exec(`CREATE TABLE IF NOT EXISTS dossiers(ip TEXT PRIMARY KEY,updated INTEGER,stage TEXT,revision INTEGER,initial TEXT,changes TEXT);
 CREATE TABLE IF NOT EXISTS registry(id INTEGER PRIMARY KEY AUTOINCREMENT,kind TEXT,target TEXT,label TEXT,agent TEXT,days INTEGER,provider TEXT,due INTEGER,result TEXT, UNIQUE(kind,target));`);
  const q = (s) => db.prepare(s);
  db.exec(
    "CREATE TABLE IF NOT EXISTS case_meta(ip TEXT PRIMARY KEY REFERENCES dossiers(ip) ON DELETE CASCADE,pinned INTEGER,tags TEXT,due INTEGER)",
  );
  const metadata = z.strictObject({
    action: z.literal("case-meta"),
    items: z
      .array(
        z.strictObject({ ip: z.string(), revision: z.int().nonnegative() }),
      )
      .min(1)
      .max(100),
    pin: z.boolean().optional(),
    tag: z
      .string()
      .trim()
      .min(1)
      .max(28)
      .refine((v) => !!cleanNote(v) && /^[\p{L}\p{N} _-]+$/u.test(v))
      .optional(),
    remove: z.boolean().optional(),
    days: z
      .union([z.literal(0), z.literal(1), z.literal(7), z.literal(30)])
      .optional(),
  });
  function manage(body, actor, now) {
    const parsed = metadata.safeParse(body);
    if (!parsed.success) return "Invalid case selection or tag.";
    const { items, pin, tag, remove, days } = parsed.data;
    if (
      [pin, tag, days].filter((v) => v != null).length !== 1 ||
      (remove != null && !tag)
    )
      return "Choose a single action.";
    db.exec("SAVEPOINT case_edit");
    try {
      for (const item of items) {
        const address = ip(item.ip),
          old = address && file(address),
          initial = old?.initial || (address && evidence(address));
        if (
          !initial ||
          (old?.revision || 0) !== item.revision ||
          old?.changes.length >= 200
        )
          throw Error();
        const prior = q("SELECT * FROM case_meta WHERE ip=?").get(address),
          tags = new Set(JSON.parse(prior?.tags || "[]"));
        if (tag) {
          if (remove) tags.delete(tag);
          else tags.add(tag);
        }
        if (tags.size > 12) throw Error();
        const stage = old?.stage || "New",
          changes = old?.changes || [];
        const reason =
          pin != null
            ? pin
              ? "Pinned"
              : "Unpinned"
            : tag
              ? (remove ? "Removed tag " : "Added tag ") + tag
              : days
                ? "Reminder in " + days + " days"
                : "Reminder cleared";
        changes.push({ time: now, stage, reason, note: "", attachment: "" });
        q(
          "INSERT INTO dossiers VALUES(?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET updated=excluded.updated,revision=excluded.revision,changes=excluded.changes",
        ).run(
          address,
          now,
          stage,
          item.revision + 1,
          JSON.stringify(initial),
          JSON.stringify(changes),
        );
        q("INSERT OR REPLACE INTO case_meta VALUES(?,?,?,?)").run(
          address,
          Number(pin ?? prior?.pinned ?? false),
          JSON.stringify([...tags]),
          days == null ? prior?.due || 0 : days ? now + days * day : 0,
        );
      }
      audit(actor, "Updated case organisation", String(items.length));
      db.exec("RELEASE case_edit");
    } catch {
      db.exec("ROLLBACK TO case_edit;RELEASE case_edit");
      return "No cases changed. Check retained evidence, revisions and the 12-tag limit.";
    }
  }
  const registry = () => q("SELECT * FROM registry ORDER BY id DESC").all();
  const file = (address) => {
    const row = q("SELECT * FROM dossiers WHERE ip=?").get(address);
    return row
      ? {
          ...row,
          initial: JSON.parse(row.initial),
          changes: JSON.parse(row.changes),
        }
      : null;
  };
  function evidence(address) {
    const ban = q("SELECT banned,data FROM ban_reviews WHERE ip=?").get(
      address,
    );
    const last = q(
      "SELECT data FROM monitor_events WHERE ip=? ORDER BY time DESC,id DESC LIMIT 1",
    ).get(address);
    const e = last && JSON.parse(last.data);
    if (
      !ban &&
      !last &&
      !q("SELECT 1 FROM manual_verdicts WHERE ip=?").get(address)
    )
      return null;
    return {
      ban: ban?.banned,
      review: ban && JSON.parse(ban.data),
      event: e && {
        time: e.time,
        score: e.score,
        method: e.method,
        agent: e.agent,
        type: e.type,
        observations: e.observations,
      },
    };
  }
  function change(body, actor) {
    const now = Date.now();
    if (body.action === "case-meta") return manage(body, actor, now);
    if (body.action === "case-file") {
      const parsed = entry.safeParse(body),
        address = ip(body.ip);
      if (!parsed.success || !address)
        return "Invalid case details. Keep credentials out of notes.";
      const { stage, note, reason, attachment, revision } = parsed.data;
      if (["Legitimate", "Resolved"].includes(stage) && !reason)
        return "Supply a decision reason.";
      if (
        attachment &&
        (Buffer.byteLength(attachment) > 4096 ||
          /[<>\uFFFD]/.test(attachment) ||
          !attachment.trim() ||
          attachment
            .split(/\r?\n/)
            .some((line) => line.trim() && !cleanNote(line)) ||
          /[\x00-\x08\x0b-\x1f]/.test(attachment.replace(/\r\n/g, "\n")))
      )
        return "Attach plain text only, with short lines and no credentials.";
      const old = file(address);
      if ((old?.revision || 0) !== revision)
        return "This file changed. Reload before saving.";
      const initial = old?.initial || evidence(address);
      if (!initial)
        return "Select a retained event, reviewed ban or saved manual verdict.";
      const changes = old?.changes || [];
      if (changes.length >= 200) return "Case history is full.";
      changes.push({ time: now, stage, note, reason, attachment });
      q(
        "INSERT INTO dossiers VALUES(?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET updated=excluded.updated,revision=excluded.revision,stage=excluded.stage,changes=excluded.changes",
      ).run(
        address,
        now,
        stage,
        revision + 1,
        JSON.stringify(initial),
        JSON.stringify(changes),
      );
      audit(actor, "Case · " + stage, address);
      return;
    }
    if (body.action === "remove-registry") {
      if (
        !Number.isSafeInteger(body.id) ||
        body.confirmed !== true ||
        !q("DELETE FROM registry WHERE id=?").run(body.id).changes
      )
        return "Confirm the selected entry.";
      audit(actor, "Removed registry entry", "#" + body.id);
      return;
    }
    const data = rule.safeParse(body);
    if (!data.success) return "Check the registry fields.";
    const { kind, label, agent, days, provider, confirmed } = data.data,
      raw = data.data.target;
    const target =
      kind === "Network"
        ? network(raw)
        : kind === "Watch ASN"
          ? raw.replace(/^AS/i, "")
          : ip(raw);
    if (
      !label ||
      label.length > 64 ||
      !target ||
      (kind === "Watch ASN" &&
        (!/^[1-9]\d{0,9}$/.test(target) || Number(target) > 4294967295)) ||
      (agent && !cleanNote(agent))
    )
      return "Check label, IP, CIDR or ASN.";
    if (
      days &&
      (!confirmed ||
        kind !== "Watch IP" ||
        config().osintMode !== "active" ||
        !provider ||
        !config().providers.includes(provider) ||
        addressKind(target) !== "public" ||
        !evidence(target))
    )
      return "Schedules require a confirmed public source with retained evidence and one saved provider.";
    if (registry().length >= 256) return "Registry limit reached.";
    if (
      !q(
        "INSERT OR IGNORE INTO registry(kind,target,label,agent,days,provider,due,result) VALUES(?,?,?,?,?,?,?,?)",
      ).run(
        kind,
        target,
        label,
        kind === "Device" ? cleanNote(agent) : "",
        days,
        days ? provider : "",
        days ? now + days * day : 0,
        "",
      ).changes
    )
      return "Already registered.";
    audit(actor, "Added " + kind, target);
  }
  function match(e) {
    return registry().filter((r) =>
      r.kind === "Network"
        ? matches(e.ip, networks(r.target))
        : r.kind === "Watch ASN"
          ? String(e.asn) === r.target
          : r.target === e.ip,
    );
  }
  let running = false;
  async function recheck(
    intel,
    remember,
    stopped = () => false,
    now = Date.now(),
  ) {
    if (running || stopped() || config().osintMode !== "active") return;
    const r = q(
      "SELECT * FROM registry WHERE days>0 AND due<=? ORDER BY due,id LIMIT 1",
    ).get(now);
    if (!r) return;
    const update = (result, due) =>
      q("UPDATE registry SET result=?,due=? WHERE id=?").run(result, due, r.id);
    if (
      !config().providers.includes(r.provider) ||
      addressKind(r.target) !== "public" ||
      !evidence(r.target)
    )
      return update(
        "Paused · provider disabled or evidence expired",
        now + 3600000,
      );
    running = true;
    update("Checking", now + r.days * day);
    try {
      const details = await intel(r.target, [r.provider]);
      if (
        stopped() ||
        !q("SELECT id FROM registry WHERE id=?").get(r.id) ||
        !config().providers.includes(r.provider)
      )
        return;
      const obs = details.observations?.[r.provider],
        status = details.diagnostics?.[r.provider] || "Unavailable";
      if (obs) remember(r.target, details.observations);
      update(status, now + r.days * day);
      audit("system", "Watch check · " + status, r.target);
    } catch {
      if (!stopped()) update("Unavailable", now + r.days * day);
    } finally {
      running = false;
    }
  }
  return {
    change,
    file,
    registry,
    match,
    recheck,
    summary: () =>
      q(
        "SELECT d.ip,stage,revision,updated,pinned,tags,m.due FROM dossiers d LEFT JOIN case_meta m ON d.ip=m.ip ORDER BY updated DESC",
      )
        .all()
        .map(({ pinned, tags, due, ...row }) =>
          tags
            ? { ...row, pinned: !!pinned, tags: JSON.parse(tags), due }
            : row,
        ),
    purge: (cutoff) => q("DELETE FROM dossiers WHERE updated<?").run(cutoff),
  };
}
