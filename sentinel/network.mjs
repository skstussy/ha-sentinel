import { ip, external } from "./security.mjs";
import { day } from "./shared.mjs";

// Only DNS queries through the configured resolver. Never connect to a returned host.
export const maxNames = 8;
function hostname(value) {
  if (typeof value !== "string") return;
  const name = value.toLowerCase().replace(/\.$/, "");
  if (
    name.length > 253 ||
    ip(name) ||
    !name.includes(".") ||
    !name
      .split(".")
      .every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) ||
    !/[a-z]/.test(name.split(".").at(-1)) ||
    /\.(local|localhost|internal|home|lan|arpa|onion|corp)$/.test(name)
  )
    return;
  return name;
}
const absent = (e) => ["ENODATA", "ENOTFOUND"].includes(e.code);
export async function dnsEvidence(address, dns, reserve) {
  reserve();
  let records;
  try {
    records = await dns.reverse(address);
  } catch (e) {
    if (!absent(e)) throw e;
    records = [];
  }
  if (!records.length) return { noPtr: true, names: [] };
  const unique = [...new Set(records.map(hostname).filter(Boolean))].sort();
  if (!unique.length) throw Error("Invalid DNS answer");
  const names = [];
  const kind = address.includes(":") ? "AAAA" : "A";
  for (const name of unique.slice(0, maxNames)) {
    let status = "Unverified";
    if (!/\.(invalid|example|test)$/.test(name)) {
      try {
        reserve();
        const answers = await (kind === "A"
          ? dns.resolve4(name + ".")
          : dns.resolve6(name + "."));
        status = answers.some((a) => external(a) && ip(a) === address)
          ? "Confirmed"
          : "Mismatch";
      } catch (e) {
        status = absent(e)
          ? "No address"
          : e.message === "Rate limited"
            ? "Deferred"
            : e.message === "Disabled"
              ? "Disabled"
              : "Unavailable";
      }
    }
    names.push({ name, status });
  }
  return {
    host: names[0].name,
    names,
    kind,
    omitted: unique.length - names.length,
  };
}
function text(v) {
  return typeof v === "string"
    ? v
        .replace(/[\p{C}<>]/gu, "")
        .trim()
        .slice(0, 140) || undefined
    : undefined;
}
function date(d, action) {
  const when = d.events?.find?.((e) => e?.eventAction === action)?.eventDate;
  if (typeof when === "string" && Number.isFinite(Date.parse(when)))
    return new Date(when).toISOString();
}
export function registryEvidence(d, registry) {
  const fields = {
    owner: text(d.name) || text(d.handle),
    registry,
    handle: text(d.handle),
    parent: text(d.parentHandle),
    start: ip(d.startAddress) || undefined,
    end: ip(d.endAddress) || undefined,
    registered: date(d, "registration"),
    updated: date(d, "last changed"),
    registryCountry: /^[A-Z]{2}$/.test(d.country) ? d.country : undefined,
  };
  // Keep public organization names and explicitly designated abuse mailboxes only.
  let remaining = 64;
  function entities(items, depth = 0) {
    if (depth > 3 || !Array.isArray(items)) return;
    for (const e of items) {
      if (--remaining < 0) return;
      const cards = e?.vcardArray?.[1];
      if (Array.isArray(cards) && Array.isArray(e.roles)) {
        const field = (k) => cards.find((x) => x?.[0] === k)?.[3];
        if (e.roles.includes("registrant")) {
          const org = field("org");
          fields.registrant ??=
            text(Array.isArray(org) ? org[0] : org) ||
            (field("kind") === "org" ? text(field("fn")) : undefined);
        }
        if (e.roles.includes("abuse")) {
          const mail = field("email");
          if (
            typeof mail === "string" &&
            /^[a-z0-9._+-]{1,64}@[a-z0-9.-]+\.[a-z]{2,}$/i.test(mail) &&
            mail.length <= 140
          )
            fields.abuseContact ??= mail;
        }
      }
      entities(e?.entities, depth + 1);
    }
  }
  entities(d.entities);
  if (!fields.owner && !fields.start && !fields.registrant)
    throw Error("Missing registration");
  return fields;
}
export function networkHistory(db) {
  db.exec(
    "CREATE TABLE IF NOT EXISTS network_history(ip TEXT,service TEXT,at INTEGER,expires INTEGER,data TEXT,PRIMARY KEY(ip,service,at))",
  );
  const add = db.prepare(
    "INSERT OR IGNORE INTO network_history VALUES(?,?,?,?,?)",
  );
  const trim = db.prepare(
    "DELETE FROM network_history WHERE ip=? AND service=? AND at < (SELECT at FROM network_history WHERE ip=? AND service=? ORDER BY at DESC LIMIT 1 OFFSET 49)",
  );
  return {
    record(address, provider, at, expires, data) {
      if (!db.isOpen || !["RDAP", "Reverse DNS"].includes(provider)) return;
      add.run(address, provider, at, expires, JSON.stringify(data));
      trim.run(address, provider, address, provider);
    },
    list(address, config, now = Date.now()) {
      return db
        .prepare(
          "SELECT service,at,expires,data FROM network_history WHERE ip=? AND at>=? ORDER BY at DESC",
        )
        .all(address, now - config.retention * day)
        .map(({ service, at, expires, data }) => ({
          service,
          at,
          expires: Math.min(
            expires,
            at +
              3600000 *
                Math.min(
                  config.cacheHours,
                  config.providerHours?.[service] ?? 24,
                ),
          ),
          ...JSON.parse(data),
        }));
    },
  };
}
