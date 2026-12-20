import { createHash } from "node:crypto";
import { parse } from "yaml";
import { ip, addressKind } from "./security.mjs";
import { providerNames } from "./shared.mjs";

function banTime(value) {
  if (typeof value !== "string") return null;
  const parts =
    /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$/.exec(
      value,
    );
  if (!parts) return null;
  const [, date, time, fraction = "", zone = "Z"] = parts;
  const utc = new Date(date + "T" + time + "Z");
  if (
    !Number.isFinite(+utc) ||
    utc.toISOString().slice(0, 19) !== date + "T" + time
  )
    return null;
  const timestamp = Date.parse(date + "T" + time + fraction + zone);
  return Number.isFinite(timestamp) ? timestamp : null;
}

// The input is always the configured read-only HA file, never client-supplied IPs.
export function banReviews(store, intel, budget) {
  const save = store.db.prepare(
    "INSERT OR REPLACE INTO ban_reviews VALUES (?,?,?,?)",
  );
  const saved = store.db.prepare("SELECT * FROM ban_reviews");
  let current = new Map(),
    revision = "",
    job,
    timer;
  function load(raw) {
    const data = parse(raw, { maxAliasCount: 0, mapAsMap: true });
    if (data != null && !(data instanceof Map)) throw Error("Invalid ban list");
    const next = new Map();
    for (const [key, entry] of data || []) {
      const address = ip(key);
      if (address)
        next.set(
          address,
          banTime(entry instanceof Map && entry.get("banned_at")),
        );
    }
    current = next;
    revision = createHash("sha256")
      .update(JSON.stringify([...current]))
      .digest("hex");
    if (job && job.revision !== revision) cancel();
    return [...current.keys()];
  }

  function cancel() {
    clearTimeout(timer);
    job = null;
  }
  function progress() {
    return {
      revision,
      remaining: job?.queue.length || 0,
      retryAt: job?.retryAt || 0,
    };
  }
  function state() {
    const rows = new Map(saved.all().map((row) => [row.ip, row]));
    const items = [];
    for (const [address, banned] of current) {
      const row = rows.get(address);
      const review = row?.banned === banned ? JSON.parse(row.data) : null;
      items.push({
        ip: address,
        banned,
        eligible: addressKind(address) === "public",
        review,
      });
    }
    return { ...progress(), items };
  }
  function schedule(batch, delay) {
    timer = setTimeout(() => {
      processOne(batch).catch(() => {
        if (batch !== job) return;
        cancel();
        store.audit("system", "Ban investigation interrupted");
      });
    }, delay);
    timer.unref();
  }

  async function processOne(batch) {
    if (batch !== job) return;
    // Re-check settings and cooldowns while waiting, without issuing retries.
    if (batch.retryAt > Date.now()) {
      const usage = budget.usage();
      batch.retryAt = Math.min(
        ...batch.queue[0].pending.map((p) =>
          store.config.providers.includes(p) && !usage[p]?.disabled
            ? usage[p]?.until || 0
            : 0,
        ),
      );
      if (batch.retryAt > Date.now()) {
        schedule(batch, Math.min(60000, batch.retryAt - Date.now()));
        return;
      }
    }
    const entry = batch.queue[0];
    const selected = entry.pending.filter(
      (p) =>
        store.config.providers.includes(p) &&
        (p === "GeoLite2" || store.config.osintMode === "active"),
    );
    const result = await intel(entry.ip, selected);
    if (batch !== job) return;
    batch.queue.shift();
    const usage = budget.usage();
    entry.pending = [];
    for (const name of selected) {
      const status = result.diagnostics[name];
      const evidence = result.observations[name];
      if (evidence) {
        store.remember(entry.ip, { [name]: entry.review[name]?.evidence });
        store.remember(entry.ip, { [name]: evidence });
      }
      entry.review[name] = {
        status,
        checked: result.checkedAt,
        evidence: evidence ?? entry.review[name]?.evidence,
      };
      const gate = usage[name];
      if (status === "Rate limited" && gate?.until && !gate.disabled)
        entry.pending.push(name);
    }
    if (selected.length)
      save.run(
        entry.ip,
        current.get(entry.ip),
        Date.now(),
        JSON.stringify(entry.review),
      );
    if (entry.pending.length) batch.queue.push(entry);
    if (!batch.queue.length) return cancel();
    // Complete the first pass for all IPs, then revisit only throttled providers.
    const next = batch.queue[0];
    batch.retryAt = next.started
      ? Math.min(...next.pending.map((p) => usage[p]?.until || 0))
      : 0;
    next.started = true;
    schedule(batch, Math.max(250, Math.min(60000, batch.retryAt - Date.now())));
  }
  function start({ revision: expected, providers }) {
    if (job) return "An investigation is already running.";
    if (!current.size || revision !== expected)
      return "Ban list changed. Review it again.";
    if (
      !Array.isArray(providers) ||
      !providers.length ||
      providers.length > providerNames.length ||
      providers.some(
        (p) =>
          p === "ExoneraTor" ||
          !providerNames.includes(p) ||
          !store.config.providers.includes(p) ||
          (p !== "GeoLite2" && store.config.osintMode !== "active"),
      )
    )
      return "Choose saved providers first.";
    const queue = state()
      .items.filter((row) => row.eligible)
      .map((row) => ({
        ip: row.ip,
        review: row.review || {},
        pending: [...new Set(providers)],
      }));
    if (!queue.length) return "No public IPs to investigate.";
    queue[0].started = true;
    job = { queue, revision };
    schedule(job, 0);
  }
  return { load, start, cancel, state, progress };
}
