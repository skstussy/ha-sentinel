import { isIP } from "node:net";
import ipaddr from "ipaddr.js";
import { external } from "./security.mjs";
import { day } from "./shared.mjs";

const hour = day / 24;
const github = "https://raw.githubusercontent.com/";
const scanner = github + "OpenFilters/internet-scanners/main/cidr/scanners_v";
const warning = github + "MISP/misp-warninglists/main/lists/";
const drop = "https://www.spamhaus.org/drop/drop_v";
const commercialOperators = {
  airvpn: "AirVPN",
  ivpn: "IVPN",
  mullvad: "Mullvad",
  nordvpn: "NordVPN",
  ovpn: "OVPN",
  pia: "Private Internet Access",
  protonvpn: "Proton VPN",
  riseupvpn: "Riseup VPN",
  surfshark: "Surfshark",
  windscribe: "Windscribe",
};
const assets = [
  ...Object.entries(commercialOperators).map(([slug, operator]) => ({
    feed: "Commercial",
    operator,
    url: github + "Joe12387/open-source-vpn-ip-lists/master/" + slug + ".txt",
    min: 5,
  })),
  ...[4, 6].map((family) => ({
    feed: "OpenFilters",
    family,
    url: scanner + family + ".txt",
    min: 100,
  })),
  ...["Censys", "Shodan"].map((operator) => ({
    feed: "MISP",
    operator,
    url: warning + operator.toLowerCase() + "-scanning/list.json",
    min: 5,
  })),
  { feed: "IPsum", url: github + "stamparm/ipsum/master/ipsum.txt", min: 1000 },
  ...[4, 6].map((family) => ({
    feed: "DROP",
    family,
    url: drop + family + ".json",
    min: 10,
  })),
].map((a) => ({
  ...a,
  id: [a.feed, a.operator || (a.family && "IPv" + a.family)]
    .filter(Boolean)
    .join(" "),
  host: new URL(a.url).host,
}));

// One index per prefix length. No linear scan through the CIDRs for each event.
function bits(address) {
  return BigInt(
    "0x" + Buffer.from(ipaddr.parse(address).toByteArray()).toString("hex"),
  );
}
function parse(asset, body) {
  const index = new Map(),
    scores = new Map();
  let count = 0,
    attribution,
    published;
  function range(line) {
    const [address, length, ...rest] = line.split("/");
    const family = isIP(address),
      width = family === 4 ? 32 : 128;
    const n = length === undefined ? width : Number(length);
    if (
      !family ||
      (asset.family && family !== asset.family) ||
      rest.length ||
      (length !== undefined && !/^\d{1,3}$/.test(length)) ||
      n < (family === 4 ? 8 : 16) ||
      n > width ||
      address.includes("%")
    )
      throw Error("Invalid range");
    const shift = BigInt(width - n);
    const key = family + ":" + n;
    if (!index.has(key)) index.set(key, { family, shift, set: new Set() });
    const { set } = index.get(key);
    const prefix = bits(address) >> shift;
    if (!set.has(prefix)) count++;
    set.add(prefix);
  }
  if (asset.feed === "MISP") {
    const data = JSON.parse(body);
    if (
      data.type !== "cidr" ||
      !Array.isArray(data.list) ||
      data.list.length > 20000
    )
      throw Error("Invalid list");
    for (const line of data.list) range(line);
  } else {
    for (const line of body.split(/\r?\n/)) {
      const s = line.trim();
      if (!s || s.startsWith("#")) continue;
      if (s.length > 2048 || count > 500000) throw Error("Oversized list");
      if (asset.feed === "IPsum") {
        const [address, score, ...rest] = s.split(/\s+/);
        if (
          rest.length ||
          !isIP(address) ||
          address.includes("%") ||
          !/^[1-9]\d{0,3}$/.test(score)
        )
          throw Error("Invalid score");
        scores.set(
          isIP(address) === 4 ? address : ipaddr.process(address).toString(),
          Number(score),
        );
        count = scores.size;
      } else if (asset.feed === "DROP") {
        const row = JSON.parse(s);
        if (row.cidr && !attribution) range(row.cidr);
        else if (
          !attribution &&
          typeof row.copyright === "string" &&
          row.copyright.trim() &&
          /^\d{10}$/.test(String(row.timestamp)) &&
          row.timestamp > 0 &&
          row.timestamp < 8640000000000
        ) {
          published = row.timestamp * 1000;
          attribution = row.copyright;
        } else throw Error("Invalid DROP record");
      } else {
        if (asset.feed === "Commercial" && (!isIP(s) || count >= 50000))
          throw Error("Expected individual server");
        range(s);
      }
    }
  }
  if (count < asset.min || (asset.feed === "DROP" && !attribution))
    throw Error("Incomplete feed");
  return {
    count,
    attribution,
    published,
    match(target) {
      if (asset.feed === "IPsum") return scores.get(target.address) || 0;
      for (const { family, shift, set } of index.values())
        if (target.family === family && set.has(target.value >> shift))
          return 1;
      return 0;
    },
  };
}
async function readBody(response, limit) {
  let size = 0;
  const chunks = [];
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > limit) throw Error("Too large");
    chunks.push(chunk);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(
    Buffer.concat(chunks),
  );
}

export function threatFeeds(db, settings, request = fetch, clock = Date.now) {
  db.exec(
    "CREATE TABLE IF NOT EXISTS threat_cache (id TEXT PRIMARY KEY, attempt INTEGER DEFAULT 0, checked INTEGER DEFAULT 0, retry INTEGER DEFAULT 0, requests INTEGER DEFAULT 0, unchanged INTEGER DEFAULT 0, problem TEXT, etag TEXT, body TEXT, prior TEXT, priorAt INTEGER)",
  );
  // Conditional revalidation changes freshness but must not re-date a listing change.
  if (
    !db
      .prepare("PRAGMA table_info(threat_cache)")
      .all()
      .some((r) => r.name === "versionAt")
  ) {
    db.exec(
      "ALTER TABLE threat_cache ADD COLUMN versionAt INTEGER; UPDATE threat_cache SET versionAt=checked",
    );
  }
  // One membership interval per continuous listing. Revalidations store a
  // timestamp only. Never infer coverage between missed downloads.
  db.exec(`
  CREATE TABLE IF NOT EXISTS vpn_checks(id TEXT, at INTEGER, PRIMARY KEY(id,at));
  CREATE TABLE IF NOT EXISTS vpn_servers(id TEXT,ip TEXT,start INTEGER,stop INTEGER, PRIMARY KEY(id,ip,start));
  CREATE INDEX IF NOT EXISTS vpn_open ON vpn_servers(id,stop);`);
  db.exec(
    "CREATE TABLE IF NOT EXISTS feed_downloads(id TEXT, at INTEGER, outcome TEXT, PRIMARY KEY(id,at))",
  );
  const downloaded = db.prepare(
    "INSERT OR REPLACE INTO feed_downloads VALUES(?,?,?)",
  );
  const downloads = db.prepare(
    "SELECT at,outcome FROM feed_downloads WHERE id=? ORDER BY at DESC LIMIT 8",
  );
  const checked = db.prepare("INSERT OR IGNORE INTO vpn_checks VALUES(?,?)");
  const listed = db.prepare(
    "SELECT ip FROM vpn_servers WHERE id=? AND stop IS NULL",
  );
  const add = db.prepare(
    "INSERT OR IGNORE INTO vpn_servers VALUES(?,?,?,NULL)",
  );
  const remove = db.prepare(
    "UPDATE vpn_servers SET stop=? WHERE id=? AND ip=? AND stop IS NULL",
  );
  const lastCheck = db.prepare(
    "SELECT max(at) AS at FROM vpn_checks WHERE id=? AND at<=?",
  );
  const member = db.prepare(
    "SELECT 1 FROM vpn_servers WHERE id=? AND ip=? AND start<=? AND (stop IS NULL OR stop>?)",
  );
  function archive(a, at, body) {
    if (a.feed !== "Commercial") return;
    if (body) {
      const next = new Set(
        body
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter((s) => isIP(s))
          .map((s) => ipaddr.process(s).toString()),
      );
      for (const { ip } of listed.all(a.id))
        if (!next.delete(ip)) remove.run(at, a.id, ip);
      for (const ip of next) add.run(a.id, ip, at);
    }
    checked.run(a.id, at);
  }
  function historical(ip, at) {
    if (
      !settings().commercialVPN ||
      !external(ip) ||
      !Number.isSafeInteger(at) ||
      at > clock()
    )
      return;
    const cutoff = Math.max(
      clock() - Math.min(90, settings().retention ?? 90) * day,
      at - settings().feedHours * hour,
    );
    ip = ipaddr.process(ip).toString();
    const hits = [];
    let coverage = 0;
    for (const a of assets)
      if (a.feed === "Commercial") {
        const t = lastCheck.get(a.id, at).at;
        if (!t || t < cutoff) continue;
        coverage++;
        if (member.get(a.id, ip, t, t))
          hits.push({ operator: a.operator, at: t });
      }
    return { coverage, hits };
  }
  function persist(a, retry, etag, body) {
    const at = clock();
    db.exec("SAVEPOINT vpn_snapshot");
    try {
      archive(a, at, body);
      if (body) save.run(at, at, retry, etag, body, a.id);
      else reuse.run(at, retry, etag, a.id);
      db.exec("RELEASE vpn_snapshot");
    } catch (error) {
      db.exec("ROLLBACK TO vpn_snapshot; RELEASE vpn_snapshot");
      throw error;
    }
  }
  const rows = new Map(),
    indexes = new Map(),
    previous = new Map();
  const metadata = db.prepare(
    "SELECT id,attempt,checked,retry,requests,unchanged,problem,etag,priorAt,versionAt FROM threat_cache WHERE id=?",
  );
  const reload = (a) => rows.set(a.id, metadata.get(a.id));
  const read = db.prepare("SELECT body,prior FROM threat_cache WHERE id=?");
  const reserve = db.prepare(
    "UPDATE threat_cache SET attempt=?, requests=requests+1,problem='Interrupted' WHERE id=?",
  );
  const failed = db.prepare(
    "UPDATE threat_cache SET problem=?,retry=? WHERE id=?",
  );
  const save = db.prepare(
    "UPDATE threat_cache SET checked=?,versionAt=?,problem=NULL,retry=?,etag=?,prior=body,priorAt=checked,body=? WHERE id=?",
  );
  const reuse = db.prepare(
    "UPDATE threat_cache SET checked=?,problem=NULL,retry=?,etag=COALESCE(?,etag),unchanged=unchanged+1 WHERE id=?",
  );
  for (const a of assets) {
    db.prepare("INSERT OR IGNORE INTO threat_cache(id) VALUES(?)").run(a.id);
    reload(a);
  }
  let closed = false,
    job,
    active,
    controller;
  function enabled(a) {
    return a.feed === "Commercial"
      ? !!settings().commercialVPN
      : settings().feeds.includes(a.feed);
  }
  function load(a) {
    if (!enabled(a) || indexes.has(a.id) || !rows.get(a.id).checked) return;
    const cached = read.get(a.id);
    try {
      indexes.set(a.id, parse(a, cached.body));
      if (cached.prior) previous.set(a.id, parse(a, cached.prior));
    } catch {
      if (!indexes.has(a.id)) indexes.set(a.id, null);
    }
  }
  function due(a) {
    const row = rows.get(a.id);
    let next = row.attempt ? row.attempt + settings().feedHours * hour : 0;
    for (const other of assets) {
      if (other.host !== a.host) continue;
      const peer = rows.get(other.id);
      next = Math.max(
        next,
        peer.retry,
        other.feed === "DROP" && peer.attempt ? peer.attempt + hour : 0,
      );
    }
    return next;
  }
  function status(a, now) {
    load(a);
    const data = indexes.get(a.id),
      r = rows.get(a.id);
    const age = now - r.checked,
      interval = settings().feedHours * hour;
    const expired = !!data && age >= interval + 2 * day;
    const stale = !!data && !expired && (age >= interval || !!r.problem);
    return {
      id: a.id,
      feed: a.feed,
      family: a.family,
      operator: a.operator,
      downloads: downloads.all(a.id),
      count: data?.count || 0,
      published: data?.published,
      attribution: data?.attribution,
      checked: r.checked,
      attempt: r.attempt,
      next: due(a),
      requests: r.requests,
      unchanged: r.unchanged,
      problem:
        active === a.id
          ? null
          : r.checked && !data
            ? "Invalid cache"
            : r.problem,
      state:
        active === a.id
          ? "Updating"
          : expired
            ? "Expired"
            : stale
              ? "Stale"
              : data
                ? "Ready"
                : r.attempt
                  ? "Unavailable"
                  : "Pending",
      usable: !!data && !expired,
      stale,
    };
  }
  async function update(a) {
    load(a);
    const old = rows.get(a.id),
      current = indexes.get(a.id);
    const headers = { "User-Agent": "HA-Sentinel/2.0.7" };
    if (current && old.etag) headers["If-None-Match"] = old.etag;
    reserve.run(clock(), a.id);
    reload(a);
    active = a.id;
    controller = new AbortController();
    let problem = "Download failed",
      retry = 0;
    try {
      const response = await request(a.url, {
        headers,
        redirect: "error",
        signal: AbortSignal.any([
          controller.signal,
          AbortSignal.timeout(30000),
        ]),
      });
      if (closed) return;
      const after = response.headers.get("retry-after")?.trim();
      if (after)
        retry = /^\d+$/.test(after)
          ? clock() + Number(after) * 1000
          : Date.parse(after) || 0;
      const remaining =
        response.headers.get("x-ratelimit-remaining") ??
        response.headers.get("ratelimit-remaining");
      if (
        response.status === 429 ||
        response.status === 403 ||
        remaining?.trim() === "0"
      ) {
        const reset = Number(response.headers.get("x-ratelimit-reset"));
        const delta = Number(response.headers.get("ratelimit-reset"));
        retry = Math.max(
          retry,
          clock() + day,
          reset > 0 ? reset * (reset > 1e12 ? 1 : 1000) : 0,
          delta > 0 ? clock() + delta * 1000 : 0,
        );
      }
      retry = Math.min(8640000000000000, Math.ceil(retry));
      const etag = response.headers.get("etag");
      if (response.status === 304 && current && old.etag) {
        persist(a, retry, etag);
        return;
      }
      if (response.status !== 200) {
        problem = "HTTP " + response.status;
        await response.body?.cancel();
        throw Error();
      }
      problem = "Invalid or incomplete data";
      const body = await readBody(
        response,
        a.feed === "IPsum" ? 10000000 : 2500000,
      );
      if (closed) return;
      if (current && read.get(a.id).body === body) {
        persist(a, retry, etag);
        return;
      }
      const fresh = parse(a, body);
      if (current && fresh.count < current.count / 2)
        throw Error("Unexpected shrinkage");
      persist(a, retry, etag, body);
      if (current) previous.set(a.id, current);
      indexes.set(a.id, fresh);
    } catch {
      if (!closed) failed.run(problem, retry, a.id);
    } finally {
      if (!closed) {
        reload(a);
        const result = rows.get(a.id);
        downloaded.run(
          a.id,
          result.attempt,
          result.problem ||
            (result.unchanged > old.unchanged ? "Unchanged" : "Updated"),
        );
      }
      active = controller = undefined;
    }
  }
  let cleanup = 0;
  function tick(manual = false) {
    if (!closed && clock() >= cleanup) {
      const cut = clock() - Math.min(90, settings().retention ?? 90) * day;
      db.prepare("DELETE FROM feed_downloads WHERE at<?").run(cut);
      db.prepare("DELETE FROM vpn_checks WHERE at<?").run(cut);
      db.prepare("DELETE FROM vpn_servers WHERE stop<?").run(cut);
      cleanup = clock() + day;
    }
    if (closed) return Promise.resolve();
    for (const a of assets)
      if (!enabled(a)) {
        indexes.delete(a.id);
        previous.delete(a.id);
      }
    if (!manual && !settings().feedAuto) return Promise.resolve();
    if (job) return job;
    job = (async () => {
      for (const a of [...assets].sort(
        (a, b) => rows.get(a.id).attempt - rows.get(b.id).attempt,
      )) {
        if (closed || (!manual && !settings().feedAuto)) break;
        if (enabled(a) && due(a) <= clock()) await update(a);
      }
    })().finally(() => (job = undefined));
    return job;
  }

  function snapshot() {
    const now = clock(),
      list = assets.filter(enabled);
    const files = list.map((a) => status(a, now));
    function lookup(address) {
      if (!files.length || !external(address)) return;
      address = ipaddr.process(address).toString();
      const target = { address, family: isIP(address), value: bits(address) };
      const hits = [],
        changes = [];
      let coverage = 0,
        complete = 0;
      for (const a of list) {
        if (a.family && target.family !== a.family) continue;
        complete++;
        const file = files.find((f) => f.id === a.id);
        if (!file.usable) continue;
        coverage++;
        const score = indexes.get(a.id).match(target);
        const prior = previous.get(a.id)?.match(target);
        const evidence = {
          feed: a.feed,
          operator: a.operator,
          at: file.checked,
          stale: file.stale,
          score,
        };
        if (score) hits.push(evidence);
        if (prior !== undefined && prior !== score)
          changes.push({
            ...evidence,
            at: rows.get(a.id).versionAt,
            prior,
            priorAt: rows.get(a.id).priorAt,
          });
      }
      return { hits, changes, coverage, complete };
    }
    return { files, lookup };
  }
  function dashboard(state, bans) {
    const { files, lookup } = snapshot();
    const sources = new Map(),
      threats = {};
    const devices = new Map(
      state.registry
        .filter((r) => r.kind === "Device" && r.agent)
        .map((r) => [r.target, r.agent.toLowerCase()]),
    );
    for (const row of state.all) {
      const item = sources.get(row.ip) || { attempts: 0 };
      item.attempts++;
      if (
        row.source === "Home Assistant log" &&
        row.agent &&
        devices.get(row.ip) === row.agent.toLowerCase()
      )
        item.known = true;
      sources.set(row.ip, item);
    }
    for (const ip of [
      ...(bans?.items || []).filter((b) => b.review).map((b) => b.ip),
      ...state.manualSources,
      ...(state.files || []).map((file) => file.ip),
    ])
      if (!sources.has(ip)) sources.set(ip, { attempts: 0 });
    let checked = 0,
      matches = 0,
      comparisons = 0,
      changed = 0;
    for (const [address, summary] of sources) {
      const result = lookup(address);
      if (result?.coverage) {
        checked++;
        comparisons += result.coverage;
      }
      if (result?.hits.length) matches++;
      if (result?.changes.length) changed++;
      if (result || summary.attempts >= 3 || summary.known)
        threats[address] = { ...summary, ...result };
    }
    return {
      threats,
      feedHealth: { files, checked, matches, comparisons, changed },
    };
  }
  return {
    tick,
    historical,
    snapshot,
    dashboard,
    lookup: (address) => snapshot().lookup(address),
    status: () => snapshot().files,
    stop() {
      closed = true;
      controller?.abort();
    },
  };
}
