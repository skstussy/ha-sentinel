import maxmind from "maxmind";
import { Resolver } from "node:dns/promises";
import { external, ip, matches, networks } from "./security.mjs";
import { day } from "./shared.mjs";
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
  if (!res.ok) throw Error("HTTP " + res.status);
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
export function intelligence(env, opts, health, fetchData = request) {
  const keys = {
    IPinfo: opts.ipinfo || env.IPINFO_TOKEN,
    AbuseIPDB: opts.abuseipdb || env.ABUSEIPDB_KEY,
    VirusTotal: opts.virustotal || env.VIRUSTOTAL_KEY,
    GreyNoise: opts.greynoise || env.GREYNOISE_KEY,
  };
  for (const [name, key] of Object.entries(keys))
    health[name] = key ? "Key configured" : "No key";
  const city = env.GEOLITE_CITY || "/share/GeoLite2-City.mmdb";
  const asn = env.GEOLITE_ASN || "/share/GeoLite2-ASN.mmdb";
  const cache = new Map(),
    rates = new Map(),
    pending = new Map();
  let cityDb,
    asnDb,
    exits,
    expiry = 0,
    registries = {};
  async function lookup(provider, address) {
    const key = keys[provider],
      encoded = encodeURIComponent(address);
    if (provider in keys && !key) throw Error("No key");
    switch (provider) {
      case "GeoLite2": {
        if (!cityDb) cityDb = await maxmind.open(city).catch(() => null);
        if (!asnDb) asnDb = await maxmind.open(asn).catch(() => null);
        if (!cityDb && !asnDb) throw Error("Missing database");
        const g = cityDb?.get(address),
          a = asnDb?.get(address);
        return {
          city: g?.city?.names?.en,
          region: g?.subdivisions?.[0]?.names?.en,
          cc: g?.country?.iso_code,
          lat: g?.location?.latitude,
          lon: g?.location?.longitude,
          zone: g?.location?.time_zone,
          asn: a?.autonomous_system_number,
          org: a?.autonomous_system_organization,
        };
      }
      case "Reverse DNS":
        return { host: (await resolver.reverse(address))[0] };
      case "IPinfo": {
        const d = await fetchData("https://ipinfo.io/" + address + "/json", {
          Authorization: "Bearer " + key,
        });
        const [lat, lon] = (d.loc || "").split(",").map(Number);
        return {
          cc: d.country,
          city: d.city,
          region: d.region,
          lat,
          lon,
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
    if (!force && entry?.until > now) return entry.result;
    if (pending.has(k)) return pending.get(k);
    const local = p === "GeoLite2" || (p === "Tor" && expiry > now);
    const recent = (rates.get(p) || []).filter((x) => x > now - 60000);
    const limit = p === "VirusTotal" ? 4 : p === "AbuseIPDB" ? 10 : 20;
    if (!local && recent.length >= limit) {
      health[p] = "Rate limited";
      return;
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
        cache.set(k, {
          result,
          at: now,
          until: now + (p === "Tor" ? 3600000 : day),
        });
        return result;
      })
      .catch(() => {
        health[p] = "Unavailable or no result";
      })
      .finally(() => pending.delete(k));
    pending.set(k, job);
    return job;
  }
  return async (address, providers, force = false) => {
    if (!external(address) || !providers.length) return {};
    const output = { providers: [], observations: {}, conflicts: [] };
    await Promise.all(
      [...new Set(providers)].map(async (p) => [
        p,
        await get(p, address, force),
      ]),
    ).then((results) => {
      for (const [p, data] of results)
        if (data) {
          output.providers.push(p);
          output.observations[p] = { at: cache.get(p + ":" + address)?.at };
          for (let [k, v] of Object.entries(data)) {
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
              String(output[k]) !== String(v)
            )
              output.conflicts.push(k);
            if (k === "activity" && output[k]) output[k] += " · " + v;
            else if (output[k] == null || v === true) output[k] = v;
          }
        }
    });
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
