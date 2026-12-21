import { requestBudget } from "./limits.mjs";
import { open as readMMDB } from "maxmind";
import { extract } from "tar-stream";
import { createGunzip } from "node:zlib";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { mkdir, stat, rename, rm, utimes } from "node:fs/promises";
import { createWriteStream } from "node:fs";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { day } from "./shared.mjs";

const cdn =
  "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com";
const limit = 256 * 1024 * 1024;
const editions = ["City", "ASN"];
const privacyEditions = ["GeoIP-Anonymous-Plus", "GeoIP2-Anonymous-IP"];
const file = (kind) => "GeoLite2-" + kind + ".mmdb";

function bounded() {
  let size = 0;
  return new Transform({
    transform(chunk, _, done) {
      size += chunk.length;
      done(size > limit ? Error("Size limit") : null, chunk);
    },
  });
}

// Never extract paths, links, ownership or permissions from a downloaded archive.
async function unpack(body, kind, path) {
  let found = false;
  const tar = extract();
  tar.on("entry", (header, input, next) => {
    if (header.type !== "file" || header.name.split("/").pop() !== file(kind)) {
      input.on("end", next);
      input.on("error", next);
      input.resume();
      return;
    }
    if (found || header.size > limit)
      return next(Error("Invalid database archive"));
    found = true;
    pipeline(input, createWriteStream(path, { flags: "wx", mode: 0o600 })).then(
      () => next(),
      next,
    );
  });
  await pipeline(
    Readable.fromWeb(body),
    bounded(),
    createGunzip(),
    bounded(),
    tar,
  );
  if (!found) throw Error("Database missing");
}
async function checked(path, kind) {
  const info = await stat(path);
  if (!info.isFile() || !info.size || info.size > limit)
    throw Error("Invalid size");
  const reader = await readMMDB(path);
  const { databaseType, buildEpoch } = reader.metadata;
  if (
    !(privacyEditions.includes(kind)
      ? databaseType === kind
      : ["GeoLite2-" + kind, "GeoIP2-" + kind].includes(databaseType)) ||
    !Number.isFinite(+buildEpoch) ||
    +buildEpoch > Date.now() + day
  )
    throw Error("Invalid edition");
  return { reader, built: +buildEpoch, mtime: info.mtimeMs, path };
}

export async function geoDatabases(
  env,
  opts,
  health,
  fetcher = fetch,
  budget = requestBudget(),
  db,
) {
  const root = join(
    env.SUPERVISOR_TOKEN ? "/data" : env.DATA_DIR || "./data",
    "geolite",
  );
  const account = opts.maxmind_account_id || env.MAXMIND_ACCOUNT_ID;
  const key = opts.maxmind_license_key || env.MAXMIND_LICENSE_KEY;
  const enabled =
    opts.geolite_auto_update === true || env.GEOLITE_AUTO_UPDATE === "true";
  const configured = !!(account && key);
  const active = {};
  let privacy;
  let pending,
    stopped = false;
  const managed = (kind) => join(root, file(kind));
  const manual = (kind) =>
    env["GEOLITE_" + kind.toUpperCase()] || join("/share", file(kind));
  async function reload() {
    // Optional licensed files are supplied locally. Never request them with
    // GeoLite credentials or send a source address to MaxMind.
    let next,
      invalidPrivacy = false;
    for (const edition of privacyEditions) {
      const path =
        env[
          edition === privacyEditions[0]
            ? "GEOIP_ANONYMOUS_PLUS"
            : "GEOIP_ANONYMOUS_IP"
        ] || join("/share", edition + ".mmdb");
      try {
        const info = await stat(path);
        const candidate =
          privacy?.path === path &&
          privacy.mtime === info.mtimeMs &&
          privacy.reader.metadata.databaseType === edition
            ? privacy
            : await checked(path, edition);
        if (!next || candidate.built > next.built) next = candidate;
      } catch (e) {
        if (e.code !== "ENOENT") invalidPrivacy = true;
      }
    }
    privacy = next;
    health["Network privacy"] = privacy
      ? privacy.reader.metadata.databaseType +
        " · " +
        new Date(privacy.built).toISOString().slice(0, 10) +
        (invalidPrivacy ? " · Invalid alternate file" : "")
      : invalidPrivacy
        ? "Invalid database"
        : "Optional database not installed";
    for (const kind of editions) {
      let best,
        invalid = false;
      for (const path of [manual(kind), managed(kind)]) {
        try {
          const info = await stat(path);
          const old = active[kind];
          const candidate =
            old?.path === path && old.mtime === info.mtimeMs
              ? old
              : await checked(path, kind);
          if (!best || candidate.built > best.built) best = candidate;
        } catch (e) {
          if (e.code !== "ENOENT") invalid = true;
        }
      }
      active[kind] = best;
      health["GeoLite2 " + kind] = best
        ? (best.path === managed(kind) ? "Managed" : "Local") +
          " · " +
          new Date(best.built).toISOString().slice(0, 10) +
          (Date.now() - best.built > 30 * day ? " · Check age" : "") +
          (invalid ? " · Invalid alternate file" : "")
        : invalid
          ? "Invalid database"
          : "Missing database";
    }
  }
  await reload();
  async function request(kind, method, timeout = 120000) {
    const url =
      "https://download.maxmind.com/geoip/databases/GeoLite2-" +
      kind +
      "/download?suffix=tar.gz";
    const options = {
      method,
      redirect: "manual",
      signal: AbortSignal.timeout(timeout),
    };
    budget.take("MaxMind");
    try {
      let res = await fetcher(url, {
        ...options,
        headers: {
          Authorization:
            "Basic " + Buffer.from(account + ":" + key).toString("base64"),
        },
      });
      budget.observe("MaxMind", res);
      if ([301, 302, 303, 307, 308].includes(res.status)) {
        await res.body?.cancel();
        const location = new URL(res.headers.get("location"));
        if (
          location.origin !== "https://" + cdn ||
          location.username ||
          location.password
        )
          throw Error("Unexpected host");
        // Do not send account credentials to storage or follow further redirects.
        res = await fetcher(location.href, options);
        budget.observe("MaxMind", res);
      }
      if (res.status !== 200) {
        await res.body?.cancel();
        throw Error("HTTP " + res.status);
      }
      budget.outcome?.("MaxMind", "Checked");
      return res;
    } catch (e) {
      budget.outcome?.(
        "MaxMind",
        e.name === "TimeoutError"
          ? "Timed out"
          : /HTTP 40[13]/.test(e.message)
            ? "Access denied"
            : "Unavailable",
      );
      throw e;
    }
  }
  async function update(kind) {
    const head = await request(kind, "HEAD");
    const modified = Date.parse(head.headers.get("last-modified"));
    if (!Number.isFinite(modified)) throw Error("Missing date");
    const old = active[kind];
    if (
      old &&
      (old.built >= modified ||
        (old.path === managed(kind) && old.mtime >= modified))
    )
      return "Current";
    await mkdir(root, { recursive: true, mode: 0o700 });
    const tmp = join(root, randomUUID() + ".tmp");
    try {
      const res = await request(kind, "GET");
      await unpack(res.body, kind, tmp);
      const next = await checked(tmp, kind);
      if (old && next.built < old.built) throw Error("Older version");
      const date = new Date(modified);
      await utimes(tmp, date, date);
      if (stopped) return "Stopped";
      await rename(tmp, managed(kind));
      active[kind] = { ...next, mtime: modified, path: managed(kind) };
      return "Updated";
    } finally {
      await rm(tmp, { force: true });
    }
  }
  const automatic = enabled && configured;
  health["Database updates"] = !enabled
    ? "Manual files only"
    : configured
      ? "Daily checks enabled"
      : "Missing MaxMind credentials";
  async function run() {
    await reload();
    if (automatic) {
      for (const kind of editions) {
        if (stopped) return;
        try {
          health[kind + " update"] = await update(kind);
        } catch (e) {
          health[kind + " update"] =
            e.message === "Rate limited"
              ? "Rate limited"
              : /^HTTP \d{3}$/.test(e.message)
                ? "Update failed · " + e.message
                : "Update failed · Check network, disk and archive";
        }
      }
      await reload();
    }
    health["Last database check"] = new Date().toISOString();
  }
  function check() {
    if (!pending)
      pending = run().finally(() => {
        pending = null;
      });
    return pending;
  }
  let testing;
  async function probe() {
    try {
      // Authenticate against the real download endpoint without installing files.
      const response = await request("City", "HEAD", 8000);
      return Number.isFinite(Date.parse(response.headers.get("last-modified")))
        ? "Access verified"
        : "Missing database timestamp";
    } catch (e) {
      if (e.message === "Rate limited" || e.message === "HTTP 429")
        return "Rate limited";
      if (/^HTTP (401|403)$/.test(e.message)) return "Access denied";
      return e.name === "TimeoutError" ? "Timed out" : "Unavailable";
    }
  }
  db?.exec(
    "CREATE TABLE IF NOT EXISTS geo_schedule(id INTEGER PRIMARY KEY,checked INTEGER)",
  );
  let timer;
  function schedule() {
    if (stopped) return;
    const now = Date.now();
    const last =
      db?.prepare("SELECT checked FROM geo_schedule WHERE id=1").get()
        ?.checked || 0;
    let next = last + day;
    if (!automatic || next <= now) {
      if (automatic)
        db?.prepare("REPLACE INTO geo_schedule VALUES(1,?)").run(now);
      void check();
      next = now + day;
    }
    if (automatic) health["Next database check"] = new Date(next).toISOString();
    timer = setTimeout(schedule, Math.max(1000, Math.min(day, next - now)));
    timer.unref();
  }
  if (automatic) schedule();
  else {
    timer = setInterval(check, day);
    timer.unref();
  }
  return {
    check,
    testAccess() {
      if (!enabled) return "Updates disabled";
      if (!configured) return "Missing credentials";
      if (pending) return "Update in progress";
      testing ??= probe().finally(() => {
        testing = null;
      });
      return testing;
    },
    testFiles(address) {
      const status = editions
        .map((kind) => {
          if (!active[kind]) return kind + " unavailable";
          try {
            return (
              kind +
              (active[kind].reader.get(address)
                ? " matched"
                : " read, no match")
            );
          } catch {
            return kind + " read failed";
          }
        })
        .join(" · ");
      if (!privacy) return status;
      try {
        privacy.reader.get(address);
        return status + " · " + privacy.reader.metadata.databaseType + " read";
      } catch {
        return status + " · Privacy database read failed";
      }
    },
    stop() {
      stopped = true;
      clearInterval(timer);
    },
    lookup(address) {
      const g = active.City?.reader.get(address);
      const a = active.ASN?.reader.get(address);
      if (!active.City && !active.ASN && !privacy)
        throw Error("Missing database");
      let signals = {};
      if (privacy) {
        try {
          const d = privacy.reader.get(address) || {};
          // These databases omit negative flags. Absence is not a verdict.
          signals = {
            privacySource: privacy.reader.metadata.databaseType,
            privacyBuilt: privacy.built,
            vpn: d.is_anonymous_vpn === true || undefined,
            proxy:
              d.is_public_proxy === true ||
              d.is_residential_proxy === true ||
              undefined,
            residentialProxy: d.is_residential_proxy === true || undefined,
            tor: d.is_tor_exit_node === true || undefined,
            cloud: d.is_hosting_provider === true || undefined,
            privacyService:
              typeof d.provider_name === "string" ? d.provider_name : undefined,
            vpnConfidence:
              Number.isInteger(d.anonymizer_confidence) &&
              d.anonymizer_confidence > 0 &&
              d.anonymizer_confidence <= 99
                ? d.anonymizer_confidence
                : undefined,
            privacySeen: /^\d{4}-\d{2}-\d{2}$/.test(d.network_last_seen)
              ? d.network_last_seen
              : undefined,
          };
        } catch {
          health["Network privacy"] = "Privacy database read failed";
        }
      }
      return {
        ...signals,
        city: g?.city?.names?.en,
        region: g?.subdivisions?.[0]?.names?.en,
        cc: g?.country?.iso_code,
        lat: g?.location?.latitude,
        lon: g?.location?.longitude,
        accuracyKm: g?.location?.accuracy_radius,
        zone: g?.location?.time_zone,
        asn: a?.autonomous_system_number,
        org: a?.autonomous_system_organization,
      };
    },
  };
}
