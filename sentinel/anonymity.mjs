import { gzipSync, gunzipSync } from "node:zlib";
import ipaddr from "ipaddr.js";
import { ip, external } from "./security.mjs";
import { day, utcDay } from "./shared.mjs";

const bool = (value) => (typeof value === "boolean" ? value : undefined);
function signals(data) {
  if (
    ![data.vpn, data.proxy, data.tor, data.relay].some(
      (v) => typeof v === "boolean",
    )
  )
    throw Error("Missing detection flags");
  if (
    typeof data.privacyService !== "string" ||
    !(data.vpn || data.proxy || data.relay)
  )
    delete data.privacyService;
  return data;
}

// Select only documented metadata. Operator strings stay in the expiring cache.
const stamp = (value) => {
  const date =
    typeof value === "number"
      ? value
      : typeof value === "string" && /^\d{4}-\d\d-\d\dT/.test(value)
        ? Date.parse(value)
        : NaN;
  return Number.isSafeInteger(date) && date > 0 && date <= Date.now() + 60000
    ? date
    : undefined;
};
function operatorName(value) {
  return typeof value === "string" &&
    /^[\p{L}\p{N} .,&()_+'-]{1,70}$/u.test(value) &&
    !ip(value)
    ? value.trim()
    : undefined;
}
export async function proxyCheck(address, key, request) {
  const url = new URL(
    "https://proxycheck.io/v3/" + encodeURIComponent(address),
  );
  if (key) url.searchParams.set("key", key);
  const response = await request(url.href);
  if (response.status === "denied") throw Error("HTTP 403");
  if (!["ok", "warning"].includes(response.status))
    throw Error("Invalid lookup");
  const result = Object.entries(response).find(
    ([name]) => ip(name) === address,
  )?.[1];
  const d = result?.detections;
  if (!d) throw Error("Missing detections");
  const count = (v, max = 1000000000) =>
    Number.isSafeInteger(v) && v >= 0 && v <= max ? v : undefined;
  const history = result.detection_history?.anonymous;
  const additional = result.operator?.additional_operators;
  return signals({
    detectionConfidence: count(d.confidence, 100),
    deviceEstimate: count(result.device_estimate?.address),
    subnetEstimate: count(result.device_estimate?.subnet),
    loginReports: count(result.attack_history?.login_attempt),
    registrationReports: count(result.attack_history?.registration_attempt),
    delisted: bool(history?.delisted),
    withdrawal: history?.delisted === true ? stamp(history.date) : undefined,
    otherOperators: Array.isArray(additional)
      ? additional.slice(0, 4).map(operatorName).filter(Boolean).join(", ")
      : undefined,
    vpn: bool(d.vpn),
    proxy: bool(d.proxy),
    residentialProxy: bool(d.residential_proxy),
    tor: bool(d.tor),
    cloud: bool(d.hosting),
    anonymous: bool(d.anonymous),
    detectedFrom: stamp(d.first_seen),
    detectedUntil: stamp(d.last_seen),
    operatorServices: Array.isArray(result.operator?.services)
      ? result.operator.services
          .filter((v) =>
            [
              "vpn",
              "proxy",
              "residential_proxy",
              "hosting",
              "tor",
              "public_proxy",
              "datacenter",
              "corporate_vpn",
              "datacenter_vpns",
              "residential_proxies",
            ].includes(v),
          )
          .slice(0, 6)
          .join(", ")
      : undefined,
    privacyService: operatorName(result.operator?.name),
  });
}

export async function ipapi(address, key, request) {
  const d = await request(
    "https://api.ipapi.is/?q=" + encodeURIComponent(address),
    { Authorization: "Bearer " + key },
  );
  if (d.error || ip(d.ip) !== address) throw Error("Invalid lookup");
  const relay = d.egress_service?.type === "privacy_relay";
  const vpn =
    (["exit_node", "vpn_server"].includes(d.vpn?.type) &&
    ![false, "false", 0, "0"].includes(d.is_vpn)
      ? true
      : undefined) ??
    bool(d.is_vpn) ??
    (d.is_vpn === 1 ||
    d.is_vpn === "1" ||
    d.is_vpn === "true" ||
    d.is_vpn?.is_vpn === true
      ? true
      : undefined);
  return signals({
    vpn,
    proxy: bool(d.is_proxy),
    residentialProxy: bool(d.is_residential_proxy),
    tor: bool(d.is_tor),
    cloud: bool(d.is_datacenter),
    mobile: bool(d.is_mobile),
    relay: relay || undefined,
    vpnKind:
      vpn && ["exit_node", "vpn_server"].includes(d.vpn?.type)
        ? d.vpn.type
        : undefined,
    vpnSeen: vpn
      ? (stamp(d.vpn?.last_seen) ?? stamp(d.vpn?.last_seen_str))
      : undefined,
    privacyService: vpn
      ? operatorName(d.vpn?.service)
      : relay
        ? operatorName(d.egress_service.provider)
        : undefined,
  });
}

export function historicalDays(rows, ban, now = Date.now()) {
  // Tor Metrics needs completed days. Never substitute the review or import date.
  const cutoff = utcDay(now - 2 * day);
  const dates = new Map();
  for (const { time } of rows) {
    const date = utcDay(time);
    if (date && date <= cutoff) dates.set(date, "Event");
  }
  const date = utcDay(ban?.banned);
  if (date && date <= cutoff)
    dates.set(date, dates.has(date) ? "Event and ban" : "Ban");
  return [...dates]
    .sort(([a], [b]) => b.localeCompare(a))
    .map(([date, source]) => ({ date, source }));
}

export async function exonerator(address, date, request) {
  const url = new URL("https://metrics.torproject.org/exonerator.html");
  url.search = new URLSearchParams({
    ip: address,
    timestamp: date,
    lang: "en",
  });
  const html = await request(url.href, {}, true);
  // Require the English result summary to identify this exact IP and date.
  // An unavailable database, incomplete answer or format change is never a negative.
  const text = html
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/\s+/g, " ");
  if (/Server problem|database appears to be empty/i.test(text))
    throw Error("Historical database error");
  if (/Result is inconclusive/i.test(text)) throw Error("Inconclusive history");
  const m = text.match(
    /Result is (negative|positive) (We did not find|We found one or more Tor relays on) IP address \[?([a-fA-F0-9:.]+)\]? on or within a day of (\d{4}-\d\d-\d\d)/,
  );
  if (
    !m ||
    ip(m[3]) !== address ||
    m[4] !== date ||
    (m[1] === "negative") !== (m[2] === "We did not find")
  )
    throw Error("Unverified historical response");
  if (m[1] === "negative") return { historyDate: date, historicalRelay: false };
  const rows = html.match(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi) || [];
  const permissions = rows
    .map((row) =>
      [...row.matchAll(/<td\b[^>]*>([\s\S]*?)<\/td>/gi)].map((m) =>
        m[1].replace(/<[^>]*>/g, "").trim(),
      ),
    )
    .filter((c) => c.length === 5 && /^\d{4}-\d\d-\d\d /.test(c[0]))
    .map((c) => c[4]);
  const historicalExit = permissions.includes("Yes")
    ? true
    : permissions.length && permissions.every((v) => v === "No")
      ? false
      : undefined;
  return { historyDate: date, historicalRelay: true, historicalExit };
}

// Download only the VPN ranges, never the combined hosting list. Parse once per family.
export function vpnLists(db) {
  const lists = new Map(),
    pending = new Map();
  db?.exec(
    "CREATE TABLE IF NOT EXISTS vpn_lists(family TEXT PRIMARY KEY,observed INTEGER NOT NULL,body TEXT NOT NULL)",
  );
  db?.exec(
    "CREATE TABLE IF NOT EXISTS vpn_snapshots(family TEXT,at INTEGER,body BLOB,PRIMARY KEY(family,at))",
  );
  function parse(family, raw, at) {
    const lines = raw.trim().split(/\s+/);
    if (!raw.trim() || lines.length > 60000) throw Error("Invalid list");
    const ranges = lines.map((line) => {
      const [net, n] = ipaddr.parseCIDR(line);
      if (
        net.kind() !== family ||
        n < (family === "ipv4" ? 8 : 16) ||
        !external(net.toString())
      )
        throw Error("Invalid network");
      return [net, n];
    });
    return { at, ranges };
  }
  function read(family) {
    if (!lists.has(family) && db?.isOpen) {
      const row = db
        .prepare("SELECT observed,body FROM vpn_lists WHERE family=?")
        .get(family);
      if (row && row.observed + day > Date.now())
        lists.set(family, parse(family, row.body, row.observed));
    }
    const list = lists.get(family);
    if (list?.at <= Date.now() && list.at + day > Date.now()) return list;
  }
  async function update(family, request) {
    const raw = await request(
      "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/" +
        family +
        ".txt",
      {},
      true,
    );
    const list = parse(family, raw, Date.now());
    if (db?.isOpen) {
      const prior = db
        .prepare("SELECT observed,body FROM vpn_lists WHERE family=?")
        .get(family);
      if (
        prior &&
        prior.observed < list.at &&
        prior.observed >= list.at - 90 * day
      ) {
        db.prepare("INSERT OR IGNORE INTO vpn_snapshots VALUES(?,?,?)").run(
          family,
          prior.observed,
          gzipSync(prior.body, { level: 1 }),
        );
      }
      db.prepare(
        "DELETE FROM vpn_snapshots WHERE family=? AND at NOT IN (SELECT at FROM vpn_snapshots WHERE family=? ORDER BY at DESC LIMIT 30)",
      ).run(family, family);
      db.prepare("INSERT OR REPLACE INTO vpn_lists VALUES(?,?,?)").run(
        family,
        list.at,
        raw.trim(),
      );
    }
    lists.set(family, list);
    return list;
  }
  const lookup = async (address, request) => {
    const target = ipaddr.process(address),
      family = target.kind();
    let list = read(family),
      status = "Cached";
    if (!list) {
      if (!request) return { status: "Not cached" };
      if (!pending.has(family)) {
        pending.set(
          family,
          update(family, request).finally(() => pending.delete(family)),
        );
        status = "Checked";
      }
      list = await pending.get(family);
    }
    return {
      at: list.at,
      until: list.at + day,
      status,
      data: { vpn: list.ranges.some(([net, n]) => target.match(net, n)) },
    };
  };
  lookup.historical = (address, time) => {
    if (
      !db?.isOpen ||
      !Number.isSafeInteger(time) ||
      time > Date.now() ||
      time <= 0
    )
      return null;
    const target = ipaddr.process(address),
      family = target.kind();
    const latest = db
      .prepare(
        "SELECT observed AS at,body FROM vpn_lists WHERE family=? AND observed<=? AND observed>?",
      )
      .get(family, time, time - day);
    const row =
      latest ||
      db
        .prepare(
          "SELECT at,body FROM vpn_snapshots WHERE family=? AND at<=? AND at>? ORDER BY at DESC LIMIT 1",
        )
        .get(family, time, time - day);
    if (!row) return null;
    const raw = latest
      ? row.body
      : gunzipSync(row.body, { maxOutputLength: 4000000 }).toString();
    const list = parse(family, raw, row.at);
    return {
      at: row.at,
      match: list.ranges.some(([net, n]) => target.match(net, n)),
    };
  };
  return lookup;
}

export function lifetime(p, data, config) {
  if (
    p === "Reverse DNS" &&
    (data.noPtr ||
      data.names?.some((n) =>
        ["Deferred", "Unavailable", "Disabled"].includes(n.status),
      ))
  )
    return (
      Math.min(config?.cacheHours ?? 24, config?.providerHours?.[p] ?? 24, 1) *
      3600000
    );
  if (p === "Tor") return 3600000;
  if (p === "X4BNet") return day;
  if (p === "ProxyCheck")
    return (
      60000 *
      (data.vpn || data.proxy || data.tor || data.anonymous
        ? (config?.proxyMinutes ?? 15)
        : (config?.cleanMinutes ?? 60))
    );
  return (
    Math.min(config?.cacheHours ?? 24, config?.providerHours?.[p] ?? 24) *
    3600000
  );
}
