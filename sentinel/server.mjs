import { reportCentre } from "./reports.mjs";
import { weekly } from "./response.mjs";
import { ipTools } from "./iptools.mjs";
import { providerNames } from "./shared.mjs";
import { saveBackup } from "./vault.mjs";
import express from "express";
import compression from "compression";
import helmet from "helmet";
import { readFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { pathToFileURL } from "node:url";
import { database } from "./store.mjs";
import { client, ip, networks, matches, metadata } from "./security.mjs";
const hash = (s) => createHash("sha256").update(s).digest();
const ok = (a, b) =>
  typeof a === "string" &&
  !!a &&
  typeof b === "string" &&
  timingSafeEqual(hash(a), hash(b));
export async function makeApp(env = process.env, args = process.argv) {
  const addon = !!env.SUPERVISOR_TOKEN;
  const opts = addon
    ? JSON.parse(readFileSync("/data/options.json", "utf8"))
    : {};
  const demo = addon
    ? opts.demo === true
    : args.includes("--demo") || env.DEMO === "true";
  const root = addon ? "/data" : env.DATA_DIR || "./data";
  const secret = env.ADMIN_PASSWORD;
  if (!demo && !addon && (!secret || secret.length < 16))
    throw Error("Set ADMIN_PASSWORD to at least 16 characters.");
  const proxies = networks(opts.trusted_proxies ?? env.TRUSTED_PROXIES);
  const safe = networks(opts.protected_networks ?? env.PROTECTED_NETWORKS);
  const key = opts.proxy_key || env.PROXY_KEY;
  const enforcement = !demo && key?.length >= 32 && safe.length > 0;
  if (!demo) mkdirSync(root, { recursive: true, mode: 0o700 });
  const store = database(join(root, "sentinel.db"), {
    demo,
    enforcement,
    protectedRanges: [...safe, ...proxies],
    adminRanges: safe,
  });
  const health = new Proxy(
    {
      appVersion: JSON.parse(
        readFileSync(new URL("./package.json", import.meta.url)),
      ).version,
      protected: demo || safe.length > 0,
      received: demo,
      connected: demo,
      enforcement: !!enforcement,
      session: addon ? "Ingress" : secret ? "Administrator" : "Local preview",
    },
    {
      set(obj, k, value) {
        if (
          store.db.isOpen &&
          obj[k] !== value &&
          (k === "stream" ||
            k === "backups" ||
            (typeof value === "string" &&
              /unavailable|failed|limit|error/i.test(value)))
        )
          store.audit("system", k, String(value));
        obj[k] = value;
        return true;
      },
    },
  );
  store.audit("system", demo ? "Simulation started" : "Service started");
  const instance = randomBytes(12).toString("hex");
  const live = demo
    ? null
    : await (await import("./home.mjs")).connect(store, health, env, opts);
  const tools = live?.tools || ipTools(store);
  const reports = reportCentre(store, {
    budget: live?.budget,
    key: opts.abuseipdb || env.ABUSEIPDB_KEY,
    demo,
  });
  const sessions = new Map(),
    attempts = new Map();
  const password = opts.backup_key || env.BACKUP_KEY;
  let saving = false;
  health.backups = !demo && password?.length >= 24 ? "Enabled" : "Disabled";
  async function protect() {
    if (saving || health.backups === "Disabled") return false;
    saving = true;
    try {
      await saveBackup(store.db, root, password);
      health.lastBackup = Date.now();
      health.backups = "Daily · 7 retained";
      store.audit("system", "encrypted backup");
      return true;
    } catch {
      health.backups = "Backup failed";
      return false;
    } finally {
      saving = false;
    }
  }
  let nextCopy = 0;
  function schedule() {
    if (!demo && password?.length >= 24 && Date.now() >= nextCopy) {
      nextCopy = Date.now() + 86400000;
      protect();
    }
  }
  const timer = setInterval(() => {
    const expired = store.purge();
    live?.expired(expired);
    schedule();
    for (const m of [sessions, attempts])
      for (const [k, v] of m) if (v.until < Date.now()) m.delete(k);
  }, 60000);
  const sim = demo && setInterval(() => store.simulate(), 24000);
  const app = express();
  app.disable("x-powered-by");
  app.use(compression());
  app.use(
    helmet({
      frameguard: addon ? false : undefined,
      crossOriginEmbedderPolicy: false,
      contentSecurityPolicy: {
        directives: {
          "frame-ancestors": [addon ? "'self'" : "'none'"],
          "upgrade-insecure-requests": null,
        },
      },
    }),
  );
  app.use((req, res, next) => {
    res.set("Cache-Control", "no-store");
    const remote = ip(req.socket.remoteAddress);
    if (
      demo &&
      !addon &&
      !secret &&
      (!["127.0.0.1", "::1"].includes(remote) ||
        !["localhost", "127.0.0.1", "[::1]"].includes(req.hostname))
    )
      return res.sendStatus(403);
    req.peer = client(remote, req.get("x-forwarded-for"), proxies);
    next();
  });
  app.get("/check", (req, res) => {
    if (!enforcement || !ok(key, req.get("x-sentinel-key")))
      return res.sendStatus(401);
    const address = ip(req.get("x-sentinel-ip"));
    if (!address) return res.sendStatus(403);
    health.lastProxyCheck = Math.floor(Date.now() / 60000) * 60000;
    const deny =
      store.policy(address)?.status === "blocked" &&
      !matches(address, [...safe, ...proxies]);
    res.status(deny ? 403 : 204).end();
  });
  app.post("/ingest", express.json({ limit: "2kb" }), (req, res) => {
    if (
      !live ||
      !(env.INGEST_KEY?.length >= 32) ||
      !ok(env.INGEST_KEY, req.get("x-sentinel-key"))
    )
      return res.sendStatus(401);
    if (req.body?.success === true) {
      const address = ip(req.body.ip);
      if (
        !address ||
        Object.keys(req.body).length !== 2 ||
        !store.config.correlateSessions
      )
        return res.sendStatus(400);
      store.db
        .prepare("INSERT OR REPLACE INTO successful_sessions VALUES(?,?)")
        .run(address, Date.now());
      return res.status(202).end();
    }
    const e = metadata(req.body);
    if (!e) return res.sendStatus(400);
    live.receive(e);
    res.status(202).end();
  });
  app.use((req, res, next) => {
    if (addon) {
      if (
        ip(req.socket.remoteAddress) !== "172.30.32.2" ||
        !req.get("x-remote-user-groups")?.split(",").includes("system-admin")
      )
        return res.sendStatus(403);
      req.actor = req.get("x-remote-user-id") || "supervisor";
    }
    if (req.method === "POST" && req.get("x-sentinel") !== "1")
      return res.sendStatus(403);
    next();
  });
  app.use(express.json({ limit: "10kb" }));
  app.post("/api/login", (req, res) => {
    if (addon || !secret || !req.peer) return res.sendStatus(403);
    const current = attempts.get(req.peer);
    const entry =
      current?.until > Date.now()
        ? current
        : { count: 0, until: Date.now() + 300000 };
    if (entry.count >= 6) return res.sendStatus(429);
    if (!ok(secret, req.body?.password)) {
      entry.count++;
      attempts.set(req.peer, entry);
      store.audit("system", "denied login", req.peer);
      return res.sendStatus(401);
    }
    attempts.delete(req.peer);
    const id = randomBytes(32).toString("hex");
    sessions.set(hash(id).toString("hex"), { until: Date.now() + 8 * 3600000 });
    store.audit("admin", "login", req.peer);
    res
      .cookie("sentinel", id, {
        httpOnly: true,
        sameSite: "strict",
        secure: env.COOKIE_SECURE === "true",
        maxAge: 8 * 3600000,
      })
      .json({});
  });
  app.use("/api", (req, res, next) => {
    if (!addon && (!demo || secret)) {
      const id = /(?:^|; *)sentinel=([a-f0-9]{64})(?:;|$)/.exec(
        req.get("cookie"),
      )?.[1];
      if (!id || !(sessions.get(hash(id).toString("hex"))?.until > Date.now()))
        return res.sendStatus(401);
      req.sessionId = hash(id).toString("hex");
    }
    if (enforcement) store.guard.protect(req.peer);
    req.actor ??= demo ? "demo" : "admin";
    next();
  });
  app.get("/api/dossier", (req, res) => {
    const address = ip(req.query.ip);
    if (!address) return res.status(400).json({ error: "Invalid case." });
    res.json(reports.read(address, req.peer));
  });
  for (const operation of ["preview", "submit"]) {
    app.post("/api/abuse/" + operation, async (req, res) => {
      const result = await reports[operation](
        req.body,
        req.sessionId ?? req.actor,
        req.peer,
        req.actor,
      );
      res.status(result.error ? 400 : 200).json(result);
    });
  }
  app.get("/api/weekly", (req, res) =>
    res.json(weekly(store.db, req.query.previous === "1" ? 1 : 0)),
  );
  app.get("/api/tools", (_req, res) => res.json(tools.list()));
  app.post("/api/tools", async (req, res) => {
    const result = await tools.run(req.body);
    res.status(result.error ? 400 : 200).json(result);
  });
  app.post("/api/logout", (req, res) => {
    if (!req.sessionId) return res.sendStatus(403);
    sessions.delete(req.sessionId);
    store.audit(req.actor, "logout");
    res.clearCookie("sentinel").json({});
  });
  const revisions = store.db.prepare("SELECT total_changes() n");
  app.get("/api/state", (req, res) => {
    const rev = hash(
      JSON.stringify([
        instance,
        revisions.get().n,
        health,
        live?.reviews.progress(),
        live?.archives.phase(),
        Math.floor(Date.now() / 60000),
      ]),
    ).toString("hex");
    if (req.query.rev === rev) return res.json({ now: Date.now(), rev });
    const state = store.state(health, live?.native),
      bans = live?.reviews.state(),
      feedData = live?.feeds.dashboard(state, bans);
    res.json({
      ...state,
      ...feedData,
      ...live?.monitor.dashboard(state, bans, feedData),
      usage: live?.usage(),
      providerHistory: live?.providerHistory(),
      collector: live?.archives.state(),
      streamLog: live?.streamLog.state(),
      bans,
      rev,
    });
  });
  app.get("/api/file", (req, res) => {
    const a = ip(req.query.ip);
    if (!a) return res.sendStatus(400);
    res.json(store.hub.file(a) || {});
  });
  app.get("/api/listings", (req, res) => {
    const address = ip(req.query.ip);
    if (!address) return res.sendStatus(400);
    res.json(
      store.activity.history(
        address,
        Date.now() - store.config.retention * 86400000,
      ),
    );
  });
  app.get("/api/reputation", (req, res) => {
    const address = ip(req.query.ip);
    if (!address) return res.status(400).json({ error: "Invalid address" });
    res.json(store.reputation(address));
  });
  app.get("/api/range-history", (req, res) => {
    const address = ip(req.query.ip),
      at = Number(req.query.at);
    if (!address || !Number.isSafeInteger(at) || at < 1)
      return res.sendStatus(400);
    if (!live || !store.config.providers.includes("X4BNet"))
      return res.json(null);
    if (
      !live.reviews
        .state()
        .items.some((b) => b.review && b.ip === address && b.banned === at) &&
      !store.source(address).some((e) => e.time === at)
    )
      return res.json(null);
    return res.json(live.rangeHistory(address, at));
  });
  app.get("/api/ownership", (req, res) => {
    const address = ip(req.query.ip);
    if (!address) return res.sendStatus(400);
    res.json(
      store.db
        .prepare(
          "SELECT provider,at,asn,org FROM ownership WHERE ip=? ORDER BY at DESC LIMIT 500",
        )
        .all(address),
    );
  });
  app.get("/api/source", (req, res) => {
    const address = ip(req.query.ip),
      items = store.source(address);
    if (live && items.length && store.config.commercialVPN)
      items[0].serverHistory = live.feeds.historical(address, items[0].time);
    res.json(items);
  });
  app.get("/api/archive", async (req, res) => {
    store.audit(req.actor, "export", "archive");
    res.attachment("sentinel-" + (demo ? "demo-" : "") + "archive.ndjson");
    for (const row of store.archive()) {
      if (res.destroyed) break;
      if (!res.write(JSON.stringify(row) + "\n"))
        await new Promise((resolve) => {
          function done() {
            res.off("close", done);
            res.off("drain", done);
            resolve();
          }
          res.once("drain", done);
          res.once("close", done);
        });
    }
    res.end();
  });
  app.post("/api/collector", (req, res) => {
    if (!live) return res.status(400).json({ error: "Live mode required." });
    const { ip: address, date, download } = req.body || {};
    if (typeof address !== "string" || address.length > 64)
      return res.status(400).json({ error: "Invalid address" });
    const data =
      download === true && req.body.confirmed === true
        ? live.archives.start(address, date)
        : live.archives.info(address, date);
    if (
      data.phase === "Downloading" &&
      download === true &&
      req.body.confirmed === true
    )
      store.audit(
        req.actor,
        "Requested Tor archive",
        data.month || date.slice(0, 7),
      );
    res.status(data.error ? 400 : 200).json(data);
  });
  app.post("/api/action", async (req, res) => {
    if (req.body?.action === "verify-logs") {
      if (!live || req.body.confirmed !== true || !(await live.verifyLogs()))
        return res.status(400).json({
          error: "Connect the stream and allow one minute between tests.",
        });
      store.audit(req.actor, "Requested forwarding check");
      return res.json({ ok: true });
    }
    if (req.body?.action === "preview-bans" && live)
      return res.json(await live.reviews.preview(req.body));
    if (["import-bans", "cancel-import"].includes(req.body?.action)) {
      if (!live) return res.status(400).json({ error: "Live mode required." });
      if (req.body.action === "cancel-import") live.reviews.cancel();
      else {
        const error = live.reviews.start(req.body);
        if (error) return res.status(400).json({ error });
      }
      store.audit(req.actor, req.body.action);
      return res.json({ ok: true });
    }
    if (req.body?.action === "unban-review") {
      const address = ip(req.body.ip);
      if (
        req.body.confirmed !== true ||
        !address ||
        !live?.native.includes(address)
      )
        return res
          .status(400)
          .json({ error: "Review a current HA ban first." });
      store.audit(req.actor, "Reviewed for unban · no policy change", address);
      return res.json({ ok: true });
    }
    if (req.body?.action === "test-notification") {
      if (
        !live ||
        req.body.confirmed !== true ||
        !(await live.testNotification())
      )
        return res.status(400).json({
          error:
            "Check saved notification targets or wait one minute before retrying.",
        });
      store.audit(req.actor, "Notification test");
      return res.json({ ok: true });
    }
    if (req.body?.action === "refresh-feeds") {
      if (!live || (!store.config.feeds.length && !store.config.commercialVPN))
        return res
          .status(400)
          .json({ error: "Enable a feed in live monitoring first." });
      void live.refreshFeeds(true);
      return res.json({ ok: true });
    }
    if (req.body?.action === "preview-reviews" && live)
      return res.json(await live.monitor.preview());
    if (req.body?.action === "preview-tests") {
      if (!live) return res.status(400).json({ error: "Live mode required." });
      return res.json(await live.previewTests());
    }
    if (
      req.body?.action === "review-now" ||
      req.body?.action === "pause-reviews"
    ) {
      if (!live || req.body.confirmed !== true)
        return res.status(400).json({ error: "Confirm a live review action." });
      if (req.body.action === "pause-reviews") {
        if (typeof req.body.paused !== "boolean") return res.sendStatus(400);
        live.monitor.pause(req.body.paused);
      } else {
        const count = live.monitor.request();
        if (!count)
          return res.status(400).json({
            error:
              "No eligible scheduled checks. Check the schedule, providers and current bans.",
          });
        void live.monitor.tick().catch(() => {
          health["Scheduled reviews"] = "Review interrupted";
        });
      }
      store.audit(req.actor, req.body.action);
      return res.json({ ok: true });
    }
    if (req.body?.action === "test-provider") {
      if (!live)
        return res.status(400).json({ error: "Disabled in demo mode." });
      const { provider } = req.body;
      if (
        (!providerNames.includes(provider) && provider !== "MaxMind") ||
        Object.keys(req.body).length !== 2
      )
        return res
          .status(400)
          .json({ error: "Choose one supported provider." });
      if (provider !== "MaxMind" && !store.config.providers.includes(provider))
        return res
          .status(400)
          .json({ error: "Enable and save this provider first." });
      if (
        !["GeoLite2", "MaxMind"].includes(provider) &&
        store.config.osintMode !== "active"
      )
        return res
          .status(400)
          .json({ error: "External tests require Active OSINT." });
      const result = await live.testProvider(provider);
      return res.json(result);
    }
    if (req.body?.action === "check-geo") {
      if (!live)
        return res.status(400).json({ error: "Disabled in demo mode." });
      await live.checkGeo();
      store.audit(req.actor, "Checked local databases");
      return res.json({ ok: true });
    }
    if (req.body?.action === "investigate") {
      const id = req.body.id;
      if (!live || !Number.isSafeInteger(id) || !(await live.investigate(id)))
        return res
          .status(400)
          .json({ error: "Choose a retained event in live mode." });
      store.audit(req.actor, "Investigated source", "#" + id);
      return res.json({ ok: true });
    }
    if (req.body?.action === "refresh") {
      const address = ip(req.body.ip);
      if (!live || !address || !(await live.refresh(address)))
        return res
          .status(400)
          .json({ error: "No results. Check providers, public IP and quota." });
      store.audit(req.actor, "refresh intelligence", address);
      return res.json({ ok: true });
    }
    if (req.body?.action === "backup") {
      if (!(await protect()))
        return res
          .status(400)
          .json({ error: "Backup unavailable or already running." });
      store.audit(req.actor, "requested backup");
      return res.json({ ok: true });
    }
    const error = store.action(req.body || {}, req.actor, req.peer);
    if (error) return res.status(400).json({ error });
    if (req.body.action === "settings") void live?.refreshFeeds();
    res.json({ ok: true });
  });
  app.use(express.static("dist", { redirect: false }));
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    res
      .status(err.status || 500)
      .json({ error: "Could not complete request." });
  });
  store.purge();
  schedule();
  return {
    app,
    store,
    demo,
    addon,
    close() {
      clearInterval(timer);
      clearInterval(sim);
      live?.stop();
      store.db.close();
    },
  };
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const { app, demo, addon, close } = await makeApp();
  const host = addon ? "0.0.0.0" : process.env.HOST || "127.0.0.1";
  const port = Number(process.env.PORT || 8099);
  const server = app.listen(port, host, () =>
    console.log(
      "HA Sentinel " + (demo ? "demo" : "live") + " on " + host + ":" + port,
    ),
  );
  for (const s of ["SIGINT", "SIGTERM"])
    process.on(s, () =>
      server.close(() => {
        close();
        process.exit();
      }),
    );
}
