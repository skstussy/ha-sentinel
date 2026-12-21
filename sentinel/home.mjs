import { streamLog, weekly } from "./response.mjs";
import { monitoring } from "./monitor.mjs";
import { threatFeeds } from "./feeds.mjs";
import { assessment, ipTools } from "./iptools.mjs";
import { worse } from "./centre.mjs";
import { quiet, due, snapshot } from "./operations.mjs";
import { addressKind, parseLog } from "./security.mjs";
import { randomUUID } from "node:crypto";
import { collector } from "./collector.mjs";
import {
  providerTestIP,
  historicalTestIP,
  historicalTestDay,
} from "./shared.mjs";
import { requestBudget } from "./limits.mjs";
import { geoDatabases } from "./geo.mjs";
import { intelligence } from "./intel.mjs";
import { banReviews } from "./bans.mjs";
import { readFile, stat } from "node:fs/promises";
export async function connect(store, health, env, opts) {
  const addon = !!env.SUPERVISOR_TOKEN;
  const base = addon
    ? "http://supervisor/core"
    : env.HA_URL?.replace(/\/$/, "");
  const token = env.SUPERVISOR_TOKEN || env.HA_TOKEN;
  const banfile = addon ? "/homeassistant/ip_bans.yaml" : env.HA_BAN_FILE;
  const wsURL =
    base?.replace(/^http/, "ws") + (addon ? "/websocket" : "/api/websocket");
  const budget = requestBudget(store.db, () => store.config.quotas);
  const geo = await geoDatabases(
    env,
    opts,
    health,
    undefined,
    budget,
    store.db,
  );
  const stream = streamLog(store);
  const intel = intelligence(
    env,
    opts,
    health,
    undefined,
    geo,
    undefined,
    budget,
    store,
  );
  const reviews = banReviews(store, intel, budget);
  const archives = collector(store, reviews, budget);
  let marker, probeTimer;
  const feeds = threatFeeds(store.db, () => store.config);
  const refreshFeeds = (manual = false) =>
    feeds.tick(manual).catch(() => {
      if (!stopped) health["Threat feeds"] = "Storage unavailable";
    });
  const monitor = monitoring(store, reviews, feeds, intel, budget.usage, () => {
    if (due(store, "review-change", 300000, Date.now()))
      route(
        "Evidence changed for a reviewed ban. Open the Investigation Centre to compare checks.",
      );
  });
  const tools = ipTools(
    store,
    intel,
    () => reviews.state().items,
    budget.usage,
    feeds,
  );
  let ws,
    retry,
    stopped = false,
    native = [],
    heartbeat,
    lastPong = 0,
    ping = 3;
  async function post(path, payload) {
    if (!base || !token) {
      health.delivery = "HA credentials required";
      return;
    }
    try {
      const r = await fetch(base + "/api/" + path, {
        method: "POST",
        headers: {
          Authorization: "Bearer " + token,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(6000),
        redirect: "error",
      });
      health[path.split("/")[0]] = r.ok ? "Delivered" : "HTTP " + r.status;
      return r.ok;
    } catch {
      health.delivery = "Connection error";
    }
  }
  const notified = new Map();
  function route(message, event = null, urgent = false, privateText = message) {
    const c = store.config;
    if (!urgent && quiet(c, Date.now())) return;
    const data = {
      title: urgent ? "HA Sentinel · Escalation" : "HA Sentinel",
      message,
    };
    if (c.notify)
      post("services/persistent_notification/create", {
        ...data,
        notification_id: "ha_sentinel_" + (event?.id || "status"),
      });
    const actions =
      event && c.dashboard
        ? ["Investigate", "Dismiss", "Request block"].map((title, i) => ({
            action: "URI",
            title,
            uri:
              c.dashboard +
              "?sentinel=" +
              event.id +
              "-" +
              ["view", "dismiss", "block"][i],
          }))
        : [];
    if (c.mobile)
      post("services/notify/" + c.mobile, {
        ...data,
        message: c.redactMobile ? privateText : message,
        data: { actions, ...(urgent ? { priority: "high", ttl: 0 } : {}) },
      });
  }
  let batch = 0,
    batchStart = 0;
  function reputation(address, provider, obs) {
    if (stopped || !obs || store.policy(address)?.status === "trusted") return;
    const previous = store
      .reputation(address, false)
      .find((x) => x.provider === provider && x.at < obs.at);
    if (worse(previous, obs)) {
      const latest = store.db
        .prepare(
          "SELECT max(at) latest FROM reputation WHERE ip=? AND provider=?",
        )
        .get(address, provider).latest;
      if (latest !== obs.at) return;
      store.audit("system", "Reputation worsened · " + provider, address);
      if (
        store.config.reputationAlerts &&
        due(store, "rep-" + provider, 300000, Date.now())
      )
        route(
          "Reputation worsened · " + provider + " · " + address,
          null,
          false,
          "Reputation worsened · " + provider,
        );
    }
  }
  store.observeVerdicts(reputation);
  function alert(e) {
    const c = store.config;
    if (store.policy(e.ip)?.status === "trusted") return;
    const reasons = [];
    if (
      c.firstCountry &&
      e.cc &&
      !store.db
        .prepare("SELECT 1 FROM monitor_events WHERE cc=? AND id<? LIMIT 1")
        .get(e.cc, e.id)
    )
      reasons.push("First country in retained history");
    if (
      c.firstNetwork &&
      e.asn &&
      !store.db
        .prepare(
          "SELECT 1 FROM monitor_events WHERE CAST(json_extract(data,'$.asn') AS TEXT)=? AND id<? LIMIT 1",
        )
        .get(String(e.asn), e.id)
    )
      reasons.push("First ASN in retained history");
    if (
      c.watchAlerts &&
      store.hub.match(e).some((x) => x.kind.startsWith("Watch"))
    )
      reasons.push("Watchlist match");

    if (reasons.length) store.audit("system", reasons.join(" · "), e.ip);
    sendAlert(e, reasons);
  }
  function sendAlert(e, reasons) {
    const c = store.config;
    if (
      (!reasons.length && e.score < c.threshold) ||
      store.policy(e.ip)?.status === "trusted" ||
      (notified.get(e.ip)?.at > Date.now() - 300000 &&
        !(c.escalation && e.score >= 80 && notified.get(e.ip).score < 80))
    )
      return;
    if (!(c.notify || c.mobile || c.trigger)) return;
    notified.set(e.ip, { at: Date.now(), score: e.score });
    const message =
      "Failed authentication from " +
      e.ip +
      " · " +
      e.type +
      " (inferred) · " +
      e.score +
      "/100";
    const urgent = c.escalation && e.score >= 80;
    const suffix = reasons.length ? " · " + reasons.join(" · ") : "";
    if (c.consolidate && !urgent) {
      if (!quiet(c, Date.now())) {
        if (!batch) batchStart = Date.now();
        batch++;
      }
    } else
      route(
        message + suffix,
        e,
        urgent,
        "Failed authentication · " + e.score + "/100" + suffix,
      );
    if (c.trigger)
      post("events/ha_sentinel_alert", {
        ip: e.ip,
        score: e.score,
        classification: e.type,
        event_id: e.id,
      });
  }
  function receive(input, forwarded = false) {
    // Commit before making any external request. Retain the original scoring window.
    const e = store.record(input);
    if (!store.config.providers.length) {
      alert(e);
      return;
    }
    intel(
      e.ip,
      store.config.providers,
      false,
      store.config.osintMode === "passive",
    )
      .then((details) => {
        if (stopped) return;
        if (details.providers?.length) {
          const count = store.db
            .prepare("SELECT count(*) n FROM monitor_events WHERE ip=?")
            .get(e.ip).n;
          details.assessment = assessment(
            details.observations,
            count,
            store.hub.match({ ...e, ...details }),
          );
        }
        const updated = store.enrich(e, details);
        if (forwarded && store.config.autoBlock)
          store.guard.consider(store, updated, health, native);
        alert(updated);
      })
      .catch(() => {
        if (!stopped) {
          health.intelligence = "Lookup failed";
          alert(e);
        }
      });
  }
  async function verifyLogs() {
    if (
      !health.connected ||
      marker ||
      !due(store, "log-test", 60000, Date.now())
    )
      return false;
    const message = "HA Sentinel forwarding check " + randomUUID();
    marker = message;
    health.logCheck = "Waiting for forwarded marker";
    probeTimer = setTimeout(() => {
      marker = null;
      health.logCheck =
        "No marker received · check system_log.fire_event and log filtering";
    }, 15000);
    probeTimer.unref();
    const ok = await post("services/system_log/write", {
      logger: "ha_sentinel.diagnostic",
      level: "warning",
      message,
    });
    if (!ok && marker === message) {
      marker = null;
      clearTimeout(probeTimer);
      health.logCheck = "Could not write diagnostic warning";
    }
    return true;
  }
  function start() {
    if (!base || !token) {
      health.stream = "No HA connection configured";
      return;
    }
    health.stream = "Connecting";
    ws = new WebSocket(wsURL);
    lastPong = Date.now();
    ws.onmessage = ({ data }) => {
      try {
        const m = JSON.parse(data);
        if (m.type === "auth_required")
          ws.send(JSON.stringify({ type: "auth", access_token: token }));
        if (m.type === "auth_ok") {
          ws.send(
            JSON.stringify({
              id: 1,
              type: "subscribe_events",
              event_type: "system_log_event",
            }),
          );
          ws.send(
            JSON.stringify({
              id: 2,
              type: "subscribe_events",
              event_type: "ha_sentinel_version",
            }),
          );
        }
        if (
          m.type === "event" &&
          m.id === 2 &&
          m.event?.event_type === "ha_sentinel_version" &&
          /^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(m.event.data?.version)
        ) {
          health.companionVersion = m.event.data.version;
          health.companionSeen = Date.now();
        }
        if (m.type === "result" && m.id === 1) {
          health.connected = !!m.success;
          if (
            stream.transition(health.connected) &&
            store.config.verifyReconnect &&
            due(store, "reconnect-probe", 900000, Date.now())
          )
            void verifyLogs();
          health.stream = m.success
            ? "Subscribed · requires fire_event"
            : "Subscription rejected";
        }
        if (m.type === "pong") lastPong = Date.now();
        if (
          m.type === "event" &&
          m.id === 1 &&
          m.event?.event_type === "system_log_event"
        ) {
          if (marker && [m.event.data?.message].flat().includes(marker)) {
            health.logCheck = "Verified";
            health.logVerified = Date.now();
            marker = null;
            clearTimeout(probeTimer);
            return;
          }
          const input = parseLog(m.event.data);
          if (input) {
            receive(input, true);
            if (addressKind(input.ip) !== "documentation") {
              health.received = true;
              health.lastDelivery = Date.now();
              health.stream = "Receiving failed logins";
            }
          }
        }
      } catch {
        health.stream = "Message processing error";
      }
    };
    ws.onerror = () => {
      health.stream = "Connection error";
    };
    ws.onclose = () => {
      if (stopped) return;
      if (
        !stopped &&
        health.connected &&
        store.config.serviceAlerts &&
        due(store, "disconnect", 300000, Date.now())
      )
        route(
          "Monitoring stream disconnected. Check Home Assistant connectivity.",
        );
      stream.transition(false);
      health.connected = false;
      health.stream = "Disconnected · retrying";
      if (!stopped) retry = setTimeout(start, 15000);
    };
  }
  async function sync() {
    void refreshFeeds();
    for (const [k, v] of notified)
      if (v.at < Date.now() - 300000) notified.delete(k);
    if (banfile) {
      try {
        if ((await stat(banfile)).size > 4000000) throw Error("Too large");
        const raw = await readFile(banfile, "utf8");
        if (stopped) return;
        native = reviews.load(raw);
        health.nativeBans = native.length;
      } catch {
        health.nativeBans = "File unavailable";
        native = reviews.load("");
      }
    }
    if (stopped) return;
    const c = store.config;
    if (batch && Date.now() - batchStart >= 60000) {
      route(batch + " grouped security alerts · Review activity in Sentinel.");
      batch = 0;
    }
    tools.resume();
    archives.purge();
    archives.tick(monitor.priorities);
    monitor.tick().catch(() => {
      if (!stopped) health["Scheduled reviews"] = "Review interrupted";
    });
    await store.hub.recheck(intel, store.remember, () => stopped);
    if (stopped) return;
    if (c.companion)
      await post(
        "events/ha_sentinel_snapshot",
        snapshot(store, health, native),
      );
    for (const [key, days] of [
      ["daily", 1],
      ["weekly", 7],
    ]) {
      const now = Date.now();
      if (
        c[key] &&
        (c.mobile || c.notify) &&
        !quiet(c, now) &&
        due(store, key, days * 86400000, now)
      ) {
        const totals = store.db
          .prepare(
            "SELECT count(*) n,count(distinct ip) sources FROM monitor_events WHERE time>=?",
          )
          .get(now - days * 86400000);
        const bars = Array(12).fill(0);
        if (c.briefingChart)
          for (const row of store.db
            .prepare(
              "SELECT time FROM monitor_events WHERE time>=? AND time<=?",
            )
            .iterate(now - days * 86400000, now))
            bars[
              Math.min(
                11,
                Math.floor(
                  (row.time - now + days * 86400000) / (days * 7200000),
                ),
              )
            ]++;
        const report = days === 7 ? weekly(store.db, 0, now) : null;
        const peak = Math.max(...bars, 1);
        route(
          "Last " +
            days * 24 +
            " hours · " +
            totals.n +
            " failed requests from " +
            totals.sources +
            " sources." +
            (report
              ? " " +
                report.first +
                " first seen, " +
                report.recurring +
                " recurring. " +
                report.changed +
                " changed verdicts, " +
                report.requests +
                " provider requests."
              : "") +
            (c.briefingChart
              ? "\n" +
                bars
                  .map((n) => " ▁▂▃▄▅▆▇█"[Math.ceil((n * 8) / peak)])
                  .join("") +
                " · " +
                days * 2 +
                "h bins · peak " +
                Math.max(...bars)
              : ""),
        );
      }
    }
    if (!store.config.publish || c.companion) return;
    const sensors = store.sensors(native);
    for (const [k, v] of Object.entries(sensors)) {
      const domain = k === "active_attack" ? "binary_sensor" : "sensor";
      await post("states/" + domain + ".ha_sentinel_" + k, {
        state: String(v),
        attributes: {
          friendly_name: "HA Sentinel " + k.replaceAll("_", " "),
          ...(k === "last_attack" ? { device_class: "timestamp" } : {}),
        },
      });
    }
  }
  start();
  heartbeat = setInterval(() => {
    if (ws?.readyState === 1) {
      if (Date.now() - lastPong > 65000) ws.close();
      else ws.send(JSON.stringify({ id: ping++, type: "ping" }));
    }
  }, 20000);
  sync();
  const interval = setInterval(sync, 45000);
  return {
    receive,
    rangeHistory: intel.historical,
    providerHistory: budget.history,
    budget,
    archives,
    verifyLogs,
    streamLog: stream,
    feeds,
    monitor,
    refreshFeeds,
    async testNotification() {
      const c = store.config;
      if (
        !(c.mobile || c.notify) ||
        !due(store, "delivery-test", 60000, Date.now())
      )
        return false;
      const data = {
        title: "HA Sentinel · Test",
        message: "Delivery check only. No security event.",
      };
      const targets = [];
      if (c.notify)
        targets.push(
          post("services/persistent_notification/create", {
            ...data,
            notification_id: "ha_sentinel_test",
          }),
        );
      if (c.mobile) targets.push(post("services/notify/" + c.mobile, data));
      return (await Promise.all(targets)).every(Boolean);
    },
    expired(addresses) {
      if (store.config.expiryAlerts && addresses.length)
        route(
          "Temporary block expired · " + addresses.slice(0, 8).join(", "),
          null,
          false,
          "Temporary block expired.",
        );
    },
    tools,
    reviews,
    usage: budget.usage,
    // Deliberately bypass event ingestion, enrichment writes and alert routing.
    async previewTests() {
      const c = store.config;
      const providers = c.providers.filter(
        (n) => n === "GeoLite2" || c.osintMode === "active",
      );
      const results = await intel.preview(
        [providerTestIP],
        providers.filter((p) => p !== "ExoneraTor"),
      );
      if (providers.includes("ExoneraTor"))
        results.push(
          ...(await intel.preview(
            [historicalTestIP],
            ["ExoneraTor"],
            historicalTestDay,
          )),
        );
      if (health["Database updates"] === "Daily checks enabled") {
        const gate = budget.usage().MaxMind;
        results.push({
          name: "MaxMind",
          requests: gate.disabled || gate.until ? 0 : 2,
          hits: 0,
          paused: gate.disabled,
          until: gate.until,
        });
      }
      return results;
    },
    async testProvider(provider) {
      const start = performance.now();
      let status;
      if (provider === "MaxMind") status = await geo.testAccess();
      else if (provider === "GeoLite2") status = geo.testFiles(providerTestIP);
      else {
        const result = await intel(
          provider === "ExoneraTor" ? historicalTestIP : providerTestIP,
          [provider],
          false,
          false,
          provider === "ExoneraTor" ? historicalTestDay : undefined,
          true,
        );
        status = result.diagnostics[provider];
        if (
          provider === "ExoneraTor" &&
          ["Checked", "Cached"].includes(status) &&
          result.observations?.ExoneraTor?.historicalRelay !== true
        )
          status = "Unexpected historical result";
      }
      return {
        status,
        elapsedMs: Math.round(performance.now() - start),
        retryAt:
          status === "Rate limited"
            ? budget.usage()[provider]?.until
            : undefined,
      };
    },
    async checkGeo() {
      await geo.check();
    },
    async investigate(id) {
      const event = store.event(id);
      if (
        !event ||
        addressKind(event.ip) !== "public" ||
        !store.config.providers.length
      )
        return false;
      const details = await intel(
        event.ip,
        store.config.providers,
        false,
        store.config.osintMode === "passive",
      );
      if (stopped || !store.event(id)) return false;
      if (details.diagnostics) store.enrich(event, details);
      return true;
    },
    async refresh(address) {
      const e = store.source(address)[0];
      if (!e) return false;
      const details = await intel(
        address,
        store.config.providers,
        true,
        store.config.osintMode === "passive",
      );
      if (stopped || !details.diagnostics) return false;
      store.enrich(e, details);
      if (!details.providers.length) return false;
      return true;
    },
    get native() {
      return native;
    },
    stop() {
      stopped = true;
      store.observeVerdicts(null);
      tools.stop();
      clearTimeout(probeTimer);
      archives.stop();
      monitor.stop();
      feeds.stop();
      reviews.stop();
      geo.stop();
      clearInterval(interval);
      clearInterval(heartbeat);
      clearTimeout(retry);
      ws?.close();
    },
  };
}
