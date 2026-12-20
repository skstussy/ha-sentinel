import { Resolver } from "node:dns/promises";
import { external, ip, matches, networks } from "./security.mjs";
import { day, confidence, providerNames } from "./shared.mjs";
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
async function request(url, headers = {}, plain = false) {
  const res = await fetch(url, {
    headers,
    signal: AbortSignal.timeout(4800),
    redirect: "error",
  });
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
  fetchData = request,
  geo,
  dns = resolver,
) {
  const keys = {
    IPinfo: opts.ipinfo || env.IPINFO_TOKEN,
    AbuseIPDB: opts.abuseipdb || env.ABUSEIPDB_KEY,
    VirusTotal: opts.virustotal || env.VIRUSTOTAL_KEY,
    GreyNoise: opts.greynoise || env.GREYNOISE_KEY,
  };
  for (const [name, key] of Object.entries(keys))
    health[name] = key ? "Key configured" : "No key";
  const cache = new Map(),
    rates = new Map(),
    pending = new Map();
  let exits,
    expiry = 0,
    registries = {};
  async function lookup(provider, address) {
    const key = keys[provider],
      encoded = encodeURIComponent(address);
    if (provider in keys && !key) throw Error("No key");
    switch (provider) {
      case "GeoLite2":
        if (!geo) throw Error("Missing database");
        return geo.lookup(address);
      case "Reverse DNS":
        return { host: (await dns.reverse(address))[0] };
      case "IPinfo": {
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
        if (!exits || Date.now() > expiry) {
          const raw = await fetchData(
            "https://check.torproject.org/torbulkexitlist",
            {},
            true,
          );
          const list = new Set(raw.split(/\s+/).map(ip).filter(Boolean));
          if (!list.size) throw Error("Empty exit list");
          exits = list;
          expiry = Date.now() + 3600000;
        }
        return { tor: exits.has(address) };
      }
      case "RDAP": {
        const version = address.includes(":") ? "ipv6" : "ipv4";
        registries[version] ??= await fetchData(
          "https://data.iana.org/rdap/" + version + ".json",
        );
        const services = registries[version].services.flatMap(([cidrs, urls]) =>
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
        return { owner: d.name || d.handle };
      }
    }
  }
  const usage = new Map();
  async function get(p, address, force) {
    const k = p + ":" + address,
      now = Date.now(),
      entry = cache.get(k);
    if (p === "GeoLite2") {
      try {
        return { data: await lookup(p, address), at: now, status: "Local" };
      } catch {
        return { status: "Check local databases" };
      }
    }
    if (p in keys && !keys[p]) return { status: "Missing key" };
    if (!force && entry?.until > now) return { ...entry, status: "Cached" };
    if (pending.has(k)) return pending.get(k);
    const local = p === "Tor" && expiry > now;
    const recent = (rates.get(p) || []).filter((x) => x > now - 60000);
    const limit = p === "VirusTotal" ? 4 : p === "AbuseIPDB" ? 10 : 20;
    if (!local && recent.length >= limit) {
      health[p] = "Rate limited";
      return { status: "Rate limited" };
    }
    if (!local) {
      rates.set(p, recent.concat(now));
      usage.set(p, (usage.get(p) || 0) + 1);
      health[p + " usage"] =
        usage.get(p) +
        " requests since start · " +
        (recent.length + 1) +
        " / " +
        limit +
        " in latest request minute";
    }
    const job = lookup(p, address)
      .then((result) => {
        health[p] = "Available";
        if (cache.size >= 8000) cache.delete(cache.keys().next().value);
        const value = {
          data: result,
          at: now,
          until: now + (p === "Tor" ? 3600000 : day),
        };
        cache.set(k, value);
        return { ...value, status: "Checked" };
      })
      .catch((error) => {
        const status = /^HTTP (401|403)$/.test(error.message)
          ? "Access denied"
          : error.message === "HTTP 429"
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
      .finally(() => pending.delete(k));
    pending.set(k, job);
    return job;
  }
  return async (address, providers, force = false) => {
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
        .map(async (p) => [p, await get(p, address, force)]),
    ).then((results) => {
      for (const [p, { data, status, at }] of results) {
        output.diagnostics[p] = status;
        if (data) {
          output.providers.push(p);
          output.observations[p] = { at };
          for (let [k, v] of Object.entries(data)) {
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
}
