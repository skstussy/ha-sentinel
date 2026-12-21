import {
  vpnLists,
  proxyCheck,
  ipapi,
  exonerator,
  lifetime,
} from "./anonymity.mjs";
import { dnsEvidence, registryEvidence, maxNames } from "./network.mjs";
import { requestBudget } from "./limits.mjs";
import { Resolver } from "node:dns/promises";
import { external, ip, matches, networks } from "./security.mjs";
import { confidence, providerNames } from "./shared.mjs";
const labels = new Intl.DisplayNames("en", { type: "region" });
const resolver = new Resolver({ timeout: 1500, tries: 1 });
function shorten(s) {
  return typeof s === "string"
    ? s
        .slice(0, 140)
        .replace(/[\p{C}<>]/gu, "")
        .trim()
    : undefined;
}
async function request(url, headers = {}, plain = false, observe) {
  const res = await fetch(url, {
    headers,
    signal: AbortSignal.timeout(
      new URL(url).hostname === "metrics.torproject.org" ? 12000 : 4800,
    ),
    redirect: "error",
  });
  observe(res);
  if (!res.ok) {
    await res.body?.cancel();
    throw Error("HTTP " + res.status);
  }
  let size = 0;
  const chunks = [];
  for await (const chunk of res.body) {
    size += chunk.byteLength;
    if (size > 3000000) throw Error("Response too large");
    chunks.push(chunk);
  }
  const body = Buffer.concat(chunks).toString();
  return plain ? body : JSON.parse(body);
}
export function intelligence(
  env,
  opts,
  health,
  transport = request,
  geo,
  dns = resolver,
  budget = requestBudget(),
  store,
) {
  const keys = {
    "ipapi.is": opts.ipapi_is || env.IPAPI_IS_KEY,
    IPinfo: opts.ipinfo || env.IPINFO_TOKEN,
    AbuseIPDB: opts.abuseipdb || env.ABUSEIPDB_KEY,
    VirusTotal: opts.virustotal || env.VIRUSTOTAL_KEY,
    GreyNoise: opts.greynoise || env.GREYNOISE_KEY,
  };
  for (const [name, key] of Object.entries(keys))
    health[name] = key ? "Key configured" : "No key";
  const proxyKey = opts.proxycheck || env.PROXYCHECK_KEY;
  budget.setKeylessProxyCheck?.(!proxyKey);
  health.ProxyCheck = proxyKey ? "Key configured" : "Keyless · 100/day";
  const lists = vpnLists(store?.db);
  const cache = new Map(),
    pending = new Map();
  // The persistent cache stores selected, normalized fields, never headers or raw responses.
  const db = store?.db;
  const plus = () => store?.config.ipinfoPlus ?? env.IPINFO_PLUS === "true";
  const saved = db?.prepare(
    "SELECT observed, expires, data FROM provider_cache WHERE service=? AND address=?",
  );
  const write = db?.prepare(
    "INSERT OR REPLACE INTO provider_cache VALUES (?,?,?,?,?)",
  );
  const trim = db?.prepare(
    "DELETE FROM provider_cache WHERE rowid IN (SELECT rowid FROM provider_cache ORDER BY expires DESC LIMIT -1 OFFSET 8000)",
  );
  const ttl = (p, data) => lifetime(p, data, store?.config);
  function cached(p, address, now) {
    if (db && !db.isOpen) return;
    const row = saved?.get(p, address);
    const item = row
      ? { at: row.observed, until: row.expires, data: JSON.parse(row.data) }
      : cache.get(p + ":" + address);
    if (p === "IPinfo" && item && (item.data.ipinfoPlus === true) !== plus())
      return;
    if (
      item &&
      item.at <= now &&
      Math.min(item.until, item.at + ttl(p, item.data)) > now
    )
      return item;
  }
  function save(p, address, at, result) {
    const data = Object.fromEntries(
      Object.entries(result || {})
        .map(([k, v]) => [k, typeof v === "string" ? shorten(v) : v])
        .filter(
          ([, v]) =>
            typeof v === "boolean" ||
            Number.isFinite(v) ||
            (typeof v === "string" && v.length),
        ),
    );
    if (p === "Reverse DNS" && Array.isArray(result.names))
      data.names = result.names;
    const until = at + ttl(p, data);
    if (Object.keys(data).length) {
      if (db?.isOpen) {
        write.run(p, address, at, until, JSON.stringify(data));
        trim.run();
      } else if (!db) {
        if (cache.size >= 8000) cache.delete(cache.keys().next().value);
        cache.set(p + ":" + address, { data, at, until });
      }
    }
    return { data, at, until };
  }
  let exitRequest;
  let exits,
    expiry = 0,
    registries = {};
  async function lookup(provider, address, date, localOnly) {
    function reserve() {
      if (
        store &&
        (store.config.osintMode !== "active" ||
          !store.config.providers.includes(provider))
      )
        throw Error("Disabled");
      const count = budget.take(provider);
      health[provider + " usage"] = count + " requests since start";
    }
    function fetchData(url, headers, plain) {
      reserve();
      return transport(url, headers, plain, (res) =>
        budget.observe(provider, res),
      );
    }
    const key = keys[provider],
      encoded = encodeURIComponent(address);
    if (provider in keys && !key) throw Error("No key");
    switch (provider) {
      case "ProxyCheck":
        return proxyCheck(address, proxyKey, fetchData);
      case "ipapi.is":
        return ipapi(address, key, fetchData);
      case "ExoneraTor":
        return exonerator(address, date, fetchData);
      case "X4BNet":
        return lists(address, localOnly ? undefined : fetchData);
      case "GeoLite2":
        if (!geo) throw Error("Missing database");
        return geo.lookup(address);
      case "Reverse DNS":
        return dnsEvidence(address, dns, reserve);
      case "IPinfo": {
        if (plus()) {
          const d = await fetchData("https://api.ipinfo.io/lookup/" + encoded, {
            Authorization: "Bearer " + key,
          });
          const a = d.anonymous || {},
            g = d.geo || {};
          const flag = (v) => (typeof v === "boolean" ? v : undefined);
          return {
            ipinfoPlus: true,
            cc: g.country_code,
            city: g.city,
            region: g.region,
            lat: g.latitude,
            lon: g.longitude,
            zone: g.timezone,
            org: d.as?.name,
            asn: String(d.as?.asn || "").match(/^AS(\d+)$/)?.[1],
            vpn: flag(a.is_vpn),
            proxy: flag(a.is_proxy),
            tor: flag(a.is_tor),
            relay: flag(a.is_relay),
            privacyService: a.name,
            cloud: flag(d.is_hosting),
            mobile: flag(d.is_mobile),
          };
        }
        const d = await fetchData("https://ipinfo.io/" + address + "/json", {
          Authorization: "Bearer " + key,
        });
        const [lat, lon] = (d.loc || "").split(",").map(Number);
        return {
          cc: d.country,
          city: d.city,
          region: d.region,
          lat: d.loc ? lat : undefined,
          lon: d.loc ? lon : undefined,
          zone: d.timezone,
          org: d.org?.replace(/^AS\d+\s*/, ""),
          asn: d.org?.match(/^AS(\d+)/)?.[1],
          host: d.hostname,
          proxy: d.privacy?.proxy,
          vpn: d.privacy?.vpn,
          tor: d.privacy?.tor,
          relay: d.privacy?.relay,
          privacyService: d.privacy?.service,
          cloud: d.privacy?.hosting,
          hosting: d.privacy?.hosting ? d.org : undefined,
        };
      }
      case "AbuseIPDB": {
        const { data: d } = await fetchData(
          "https://api.abuseipdb.com/api/v2/check?ipAddress=" +
            encoded +
            "&maxAgeInDays=90",
          { Key: key, Accept: "application/json" },
        );
        return {
          cc: d.countryCode,
          abuse: d.abuseConfidenceScore,
          reports: d.totalReports,
          isp: d.isp,
          tor: d.isTor,
          networkType: d.usageType,
          hosting: d.usageType?.includes("Hosting") ? d.isp : undefined,
        };
      }
      case "VirusTotal": {
        const {
          data: { attributes: d },
        } = await fetchData(
          "https://www.virustotal.com/api/v3/ip_addresses/" + address,
          { "x-apikey": key },
        );
        const tags = Array.isArray(d.tags) ? d.tags : [];
        return {
          cc: d.country,
          org: d.as_owner,
          asn: d.asn,
          malicious: d.last_analysis_stats?.malicious,
          botnet: tags.find((t) => /botnet/i.test(t)),
          activity: tags.join(", "),
        };
      }
      case "GreyNoise": {
        const d = await fetchData(
          "https://api.greynoise.io/v3/community/" + address,
          { key },
        );
        return {
          activity: [d.classification, d.name].filter(Boolean).join(" · "),
          noise: d.noise,
        };
      }
      case "Tor": {
        if (!exits || Date.now() >= expiry) {
          exitRequest ??= fetchData(
            "https://check.torproject.org/torbulkexitlist",
            {},
            true,
          ).finally(() => {
            exitRequest = undefined;
          });
          const raw = await exitRequest;
          const list = new Set(raw.split(/\s+/).map(ip).filter(Boolean));
          if (!list.size) throw Error("Empty exit list");
          exits = list;
          expiry = Date.now() + 3600000;
        }
        return { tor: exits.has(address) };
      }
      case "RDAP": {
        const version = address.includes(":") ? "ipv6" : "ipv4";
        registries[version] ??= fetchData(
          "https://data.iana.org/rdap/" + version + ".json",
        ).catch((error) => {
          delete registries[version];
          throw error;
        });
        const services = (await registries[version]).services.flatMap(
          ([cidrs, urls]) =>
            cidrs.map((cidr) => [
              cidr,
              urls.find((s) => s.startsWith("https://")),
            ]),
        );
        const match = services
          .filter(([cidr, url]) => url && matches(address, networks(cidr)))
          .sort((a, b) => +b[0].split("/")[1] - +a[0].split("/")[1])[0];
        if (!match) throw Error("Unknown registry");
        const d = await fetchData(new URL("ip/" + address, match[1]));
        return registryEvidence(d, new URL(match[1]).hostname);
      }
    }
  }
  async function get(p, address, force, localOnly, date) {
    if (p === "ExoneraTor" && !date)
      return { status: "Select a retained date in IP Tools" };
    const cacheKey = p === "ExoneraTor" ? address + "@" + date : address;
    const k = p + ":" + cacheKey + (p === "IPinfo" && plus() ? ":plus" : ""),
      now = Date.now(),
      entry = p === "GeoLite2" ? undefined : cached(p, cacheKey, now);
    if (p === "GeoLite2") {
      try {
        return { data: await lookup(p, address), at: now, status: "Local" };
      } catch {
        return { status: "Check local databases" };
      }
    }
    if (p in keys && !keys[p]) return { status: "Missing key" };
    if (
      (!force || ["ProxyCheck", "ipapi.is", "ExoneraTor"].includes(p)) &&
      entry?.until > now
    )
      return { ...entry, status: "Cached" };
    if (!localOnly && store?.config.osintMode === "passive")
      return { status: "Passive mode" };
    if (!localOnly && pending.has(k))
      return { ...(await pending.get(k)), coalesced: true };
    // Tor reuses a single list across all addresses. A newly tested address
    // can be a cache hit even when it has no per-address entry.
    if (p === "Tor" && exits && now < expiry)
      return {
        ...(localOnly
          ? { at: expiry - 3600000, data: { tor: exits.has(address) } }
          : save(p, address, expiry - 3600000, { tor: exits.has(address) })),
        status: "Cached",
      };
    if (localOnly && p !== "X4BNet") return { status: "Not cached" };
    const job = lookup(p, address, date, localOnly)
      .then((result) => {
        if (p === "X4BNet") {
          if (!localOnly && result.data) health[p] = "Available";
          return result;
        }
        health[p] = "Available";
        const value = save(
          p,
          cacheKey,
          p === "Tor" ? expiry - 3600000 : now,
          result,
        );
        return { ...value, status: "Checked" };
      })
      .catch((error) => {
        const status = [
          "Historical database error",
          "Unverified historical response",
          "Inconclusive history",
        ].includes(error.message)
          ? error.message
          : /^HTTP 5/.test(error.message)
            ? "Upstream error"
            : error.cause?.code
              ? "Connection error"
              : /^HTTP (401|403)$/.test(error.message)
                ? "Access denied"
                : error.message === "HTTP 429" ||
                    error.message === "Rate limited"
                  ? "Rate limited"
                  : error.name === "TimeoutError"
                    ? "Timed out"
                    : error.message === "HTTP 404" ||
                        ["ENODATA", "ENOTFOUND"].includes(error.code)
                      ? "No match"
                      : "Unavailable";
        health[p] = status;
        return { status };
      })
      .finally(() => {
        if (!localOnly) pending.delete(k);
      });
    if (!localOnly) pending.set(k, job);
    return job;
  }
  const run = async (
    address,
    providers,
    force = false,
    localOnly = false,
    date,
    testOnly = false,
  ) => {
    address = ip(address);
    if (!external(address) || !providers.length) return {};
    const output = {
      providers: [],
      observations: {},
      conflicts: [],
      diagnostics: {},
      checkedAt: Date.now(),
    };
    await Promise.all(
      [...new Set(providers)]
        .sort((a, b) => providerNames.indexOf(a) - providerNames.indexOf(b))
        .map(async (p) => {
          const start = performance.now();
          const r = await get(p, address, force, localOnly, date);
          return [p, r, performance.now() - start];
        }),
    ).then((results) => {
      for (const [
        p,
        { data, status, at, until, coalesced },
        elapsed,
      ] of results) {
        if (!localOnly && !testOnly && data && until)
          store?.networks?.record(address, p, at, until, data);
        if (
          !localOnly &&
          status !== "Disabled" &&
          (p !== "ExoneraTor" || date)
        ) {
          const category = coalesced
            ? "shared"
            : status === "Cached"
              ? "cache"
              : data
                ? "success"
                : status === "Rate limited"
                  ? "waits"
                  : ["Missing key", "Passive mode"].includes(status)
                    ? "skipped"
                    : "failed";
          if (
            p !== "GeoLite2" &&
            ["success", "failed"].includes(category) &&
            status !== "No match"
          )
            budget.outcome?.(p, data ? "Checked" : status);
          if (p !== "GeoLite2")
            store?.activity?.record(p, category, elapsed, Date.now());
          const key = p + " " + category;
          health[key] = (health[key] || 0) + 1;
        }
        output.diagnostics[p] = status;
        if (data?.noPtr) {
          output.diagnostics[p] = status === "Cached" ? "Cached" : "No match";
          output.noPtr = true;
          continue;
        }
        if (data) {
          output.providers.push(p);
          output.observations[p] = { at };
          for (let [k, v] of Object.entries(data)) {
            if (
              (p === "RDAP" && k !== "owner") ||
              (p === "Reverse DNS" && k !== "host")
            )
              continue;
            if (k === "ipinfoPlus" || k === "anonymous") continue;
            if (
              [
                "vpn",
                "proxy",
                "tor",
                "cloud",
                "relay",
                "residentialProxy",
              ].includes(k) &&
              typeof v !== "boolean"
            )
              continue;
            if (k === "cc" && !/^[A-Z]{2}$/.test(v)) continue;
            if (typeof v === "string") v = shorten(v);
            if (
              v == null ||
              v === "" ||
              !(
                typeof v === "boolean" ||
                typeof v === "string" ||
                Number.isFinite(v)
              )
            )
              continue;
            output.observations[p][k] = v;
            if (p === "X4BNet" && k === "vpn" && v === false) continue;
            if (
              [
                "detectionConfidence",
                "deviceEstimate",
                "subnetEstimate",
                "loginReports",
                "registrationReports",
                "delisted",
                "withdrawal",
                "otherOperators",
                "detectedFrom",
                "detectedUntil",
                "operatorServices",
                "vpnKind",
                "vpnSeen",
              ].includes(k)
            )
              continue;
            if (
              ["cc", "asn", "tor", "vpn", "proxy", "cloud", "city"].includes(
                k,
              ) &&
              output[k] != null &&
              String(output[k]).trim().toLowerCase() !==
                String(v).trim().toLowerCase()
            )
              output.conflicts.push(k);
            if (k === "activity" && output[k]) output[k] += " · " + v;
            else if (output[k] == null || v === true) output[k] = v;
          }
          if (Object.keys(output.observations[p]).length === 1) {
            output.diagnostics[p] = "No match";
            delete output.observations[p];
            output.providers.pop();
          }
        }
      }
    });
    for (const name of providerNames) output.diagnostics[name] ??= "Disabled";
    output.confidence = confidence(output.observations);
    if (!/^[A-Z]{2}$/.test(output.cc)) delete output.cc;
    if (output.cc) output.country = labels.of(output.cc);
    if (
      !Number.isFinite(output.lat) ||
      Math.abs(output.lat) > 90 ||
      !Number.isFinite(output.lon) ||
      Math.abs(output.lon) > 180
    ) {
      delete output.lon;
      delete output.lat;
    }
    return output;
  };
  // Read only the same cache and expiry rules as real lookups. Never reserve quota here.
  run.preview = async (addresses, providers, date) => {
    const result = [];
    const limits = budget.usage();
    for (const name of new Set(providers)) {
      let hits = 0,
        missing = false;
      const groups = new Set();
      for (const address of new Set(addresses)) {
        if (name === "GeoLite2") continue;
        const r = await get(name, address, false, true, date);
        if (r.status === "Cached") hits++;
        else if (r.status === "Missing key") missing = true;
        else
          groups.add(
            name === "Tor"
              ? "list"
              : name === "X4BNet"
                ? address.includes(":")
                  ? "v6"
                  : "v4"
                : address,
          );
      }
      const gate = limits[name];
      result.push({
        name,
        hits,
        requests:
          missing || gate?.disabled || gate?.until
            ? 0
            : groups.size *
              (name === "RDAP" ? 2 : name === "Reverse DNS" ? 1 + maxNames : 1),
        paused: !!gate?.disabled,
        until: gate?.until,
        missing,
      });
    }
    return result;
  };
  run.historical = lists.historical;
  return run;
}
