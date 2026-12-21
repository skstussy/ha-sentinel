import ipaddr from "ipaddr.js";
import { isIP } from "node:net";
import { z } from "zod";
import {
  feedCatalog,
  reviewProviders,
  reviewDefaults,
  quotaCaps,
  quotaDefaults,
  providerNames,
} from "./shared.mjs";
export const configSchema = z.strictObject({
  commercialVPN: z.boolean().default(false),
  reviewAdaptive: z.boolean().default(false),
  reviewAuto: z.boolean().default(false),
  reviewAlerts: z.boolean().default(false),
  reviewServices: z
    .array(z.enum(reviewProviders))
    .max(reviewProviders.length)
    .refine((v) => new Set(v).size === v.length)
    .default([]),
  reviewHigh: z.int().min(24).max(720).default(reviewDefaults.reviewHigh),
  reviewDisputed: z
    .int()
    .min(24)
    .max(720)
    .default(reviewDefaults.reviewDisputed),
  reviewRoutine: z.int().min(24).max(720).default(reviewDefaults.reviewRoutine),
  reviewDaily: z.int().min(1).max(100).default(reviewDefaults.reviewDaily),
  feeds: z
    .array(z.enum(Object.keys(feedCatalog)))
    .max(4)
    .refine((v) => new Set(v).size === v.length)
    .default([]),
  feedAuto: z.boolean().default(true),
  feedHours: z.int().min(24).max(168).default(24),
  quotas: z
    .strictObject(
      Object.fromEntries(
        Object.entries(quotaCaps).map(([name, caps]) => [
          name,
          z
            .strictObject(
              Object.fromEntries(
                Object.entries(caps).map(([period, max]) => [
                  period,
                  z.int().min(0).max(max),
                ]),
              ),
            )
            .default(quotaDefaults[name]),
        ]),
      ),
    )
    .default(quotaDefaults),
  allowReporting: z.boolean().default(false),
  correlateSessions: z.boolean().default(false),
  osintMode: z.enum(["passive", "active"]).default("passive"),
  proxyMinutes: z.int().min(1).max(15).default(15),
  cleanMinutes: z.int().min(10).max(60).default(60),
  providerHours: z
    .partialRecord(
      z.enum(
        providerNames.filter(
          (n) => !["GeoLite2", "Tor", "ProxyCheck", "X4BNet"].includes(n),
        ),
      ),
      z.int().min(1).max(24),
    )
    .default({}),
  cacheHours: z.int().min(1).max(24).default(24),
  staleHours: z.int().min(1).max(8760).default(72),
  ipinfoPlus: z.boolean().default(false),
  redactMobile: z.boolean().default(true),
  reputationAlerts: z.boolean().default(false),
  firstCountry: z.boolean().default(false),
  firstNetwork: z.boolean().default(false),
  watchAlerts: z.boolean().default(false),
  consolidate: z.boolean().default(false),
  briefingChart: z.boolean().default(true),
  companion: z.boolean().default(false),
  daily: z.boolean().default(false),
  weekly: z.boolean().default(false),
  serviceAlerts: z.boolean().default(false),
  expiryAlerts: z.boolean().default(false),
  escalation: z.boolean().default(false),
  quiet: z.boolean().default(false),
  quietStart: z.int().min(0).max(23).default(22),
  quietEnd: z.int().min(0).max(23).default(7),
  radius: z.number().min(0).max(500).default(50),
  dashboard: z
    .string()
    .max(256)
    .regex(/^(?:$|(?:https:\/\/[\w.:-]+)?\/[a-zA-Z0-9_/-]+)$/)
    .refine((s) => !s.startsWith("//"))
    .default(""),
  destination: z.boolean().default(false),
  lat: z.number().min(-85).max(85),
  lon: z.number().min(-180).max(180),
  archiveAuto: z.boolean().default(false),
  verifyReconnect: z.boolean().default(false),
  autoBlock: z.boolean().default(false),
  autoFailures: z.int().min(3).max(100).default(5),
  autoScore: z.int().min(80).max(100).default(90),
  autoMinutes: z.union([z.literal(15), z.literal(60)]).default(15),
  retention: z.int().min(1).max(3650),
  providers: z.array(z.enum(providerNames)).max(providerNames.length),
  notify: z.boolean(),
  mobile: z.string().regex(/^(mobile_app_[a-z0-9_]{1,100})?$/),
  publish: z.boolean(),
  trigger: z.boolean(),
  threshold: z.int().min(0).max(100),
  rules: z
    .array(
      z.strictObject({
        enabled: z.boolean(),
        threshold: z.int().min(1).max(10000),
        weight: z.int().min(0).max(100),
      }),
    )
    .length(9),
});
export function ip(raw) {
  if (typeof raw !== "string" || raw.includes("%") || !isIP(raw)) return "";
  return ipaddr.process(raw).toString();
}
export const external = (address) =>
  !!ip(address) && ipaddr.process(address).range() === "unicast";
export function networks(s = "") {
  return s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean)
    .map((x) =>
      ipaddr.parseCIDR(
        x.includes("/") ? x : x + (isIP(x) === 6 ? "/128" : "/32"),
      ),
    );
}
export function matches(addr, ranges) {
  if (!ip(addr)) return false;
  const a = ipaddr.process(addr);
  return ranges.some(([net, n]) => net.kind() === a.kind() && a.match(net, n));
}
const documentationRanges = networks(
  "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24,2001:db8::/32",
);
export function addressKind(address) {
  if (matches(address, documentationRanges)) return "documentation";
  return external(address) ? "public" : "non-public";
}
export function client(peer, header, proxies) {
  let current = ip(peer);
  if (typeof header === "string")
    for (const next of header.split(",").reverse()) {
      if (!matches(current, proxies)) break;
      current = ip(next.trim());
    }
  return current;
}
const agents = [
  "Home Assistant",
  "HomeAssistant",
  "Firefox",
  "Chrome",
  "Safari",
  "Edg",
  "curl",
  "python-requests",
  "okhttp",
  "aiohttp",
  "PostmanRuntime",
  "Wget",
  "Go-http-client",
];
const paths = {
  "/auth/login_flow": "Web login",
  "/api/websocket": "WebSocket",
  "/auth/token": "Token exchange",
  "/auth/authorize": "Authorization",
  "/api/states": "REST API",
  "/api/services": "REST API",
  "/api/": "REST API",
  "/api/config": "REST API",
  "/": "HTTP",
};
export function parseLog(data) {
  if (data?.name !== "homeassistant.components.http.ban") return null;
  let str = Array.isArray(data.message) ? data.message[0] : data.message;
  if (typeof str !== "string" || str.length > 16384) return null;
  const m =
    /^Login attempt or request with invalid authentication from [^\s()]{1,255} \(([\da-f.:]+)\)\./i.exec(
      str,
    );
  const address = ip(m?.[1]);
  if (!address) return null;
  const tail = str.slice(m[0].length);
  const route = /^ Requested URL: '([^'?#\s]*)/.exec(tail)?.[1];
  const endpoint = Object.keys(paths).find(
    (p) =>
      p === route || (p !== "/" && p !== "/api/" && route?.startsWith(p + "/")),
  );
  // HA appends a client string after the quoted URL. Only retain coarse, fixed families.
  const ua = tail.match(/^ Requested URL: '.{0,8192}?'\. \((.*)\)$/)?.[1] ?? "";
  const app = /Home ?Assistant(?:\/| |$)/i.test(ua);
  const agent = app
    ? "Home Assistant"
    : /\bEdg(?:A|iOS)?\//.test(ua)
      ? "Edg"
      : /\bCriOS\//.test(ua)
        ? "Chrome"
        : /\bFxiOS\//.test(ua)
          ? "Firefox"
          : agents.find((a) => ua.startsWith(a) || ua.includes(" " + a + "/"));
  const os = [
    [/Android/i, "Android"],
    [/iPhone|iPad|iOS/i, "iOS"],
    [/Windows NT/i, "Windows"],
    [/CrOS/i, "ChromeOS"],
    [/Macintosh|Mac OS X/i, "macOS"],
    [/Linux/i, "Linux"],
  ].find(([r]) => r.test(ua))?.[1];
  return {
    ip: address,
    endpoint: endpoint
      ? endpoint + (route === endpoint ? "" : "/…")
      : undefined,
    method: paths[endpoint] || "Unknown",
    agent,
    ...(os && { os }),
    ...(app && { companion: true }),
    source: "Home Assistant log",
  };
}
export function metadata(body) {
  const parsed = z
    .strictObject({
      ip: z.string(),
      user: z
        .string()
        .regex(/^[\w.@+-]{1,48}$/)
        .optional(),
      invalid: z.boolean().optional(),
      method: z.enum([...new Set(Object.values(paths)), "Unknown"]).optional(),
    })
    .safeParse(body);
  if (!parsed.success || !ip(body.ip)) return null;
  return {
    source: "Trusted log forwarder",
    method: "Unknown",
    ...parsed.data,
    ip: ip(body.ip),
  };
}
export function cleanNote(note) {
  if (
    typeof note !== "string" ||
    note.length > 600 ||
    /bearer\s|pass(word|wd)?\s*[:=]|token\s*[:=]|[A-Za-z0-9_.-]{64}/i.test(note)
  )
    return "";
  return note.replace(/[\p{C}<>]/gu, " ").trim();
}
