export const day = 86400000;
// Conservative per-instance ceilings, with no paid-tier assumptions.
export const quotaWindows = {
  minute: 60000,
  day,
  week: 7 * day,
  month: 31 * day,
};
export const quotaCaps = {
  IPinfo: { minute: 20, day: 1000, week: 7000, month: 31000 },
  AbuseIPDB: { minute: 10, day: 1000, week: 7000, month: 31000 },
  VirusTotal: { minute: 4, day: 500, week: 3500, month: 15500 },
  GreyNoise: { minute: 1, day: 7, week: 50, month: 200 },
  X4BNet: { minute: 2, day: 4, week: 28, month: 124 },
  ProxyCheck: { minute: 10, day: 1000, week: 7000, month: 31000 },
  "ipapi.is": { minute: 10, day: 1000, week: 7000, month: 31000 },
  CollecTor: { minute: 1, day: 3, week: 9, month: 18 },
  ExoneraTor: { minute: 1, day: 24, week: 168, month: 744 },
  Tor: { minute: 1, day: 24, week: 168, month: 744 },
  RDAP: { minute: 5, day: 500, week: 3500, month: 15500 },
  "Reverse DNS": { minute: 20, day: 1000, week: 7000, month: 31000 },
  MaxMind: { minute: 4, day: 24, week: 168, month: 744 },
};
export const quotaDefaults = {
  ...quotaCaps,
  ProxyCheck: { minute: 5, day: 100, week: 700, month: 3100 },
  "ipapi.is": { minute: 5, day: 100, week: 700, month: 3100 },
  IPinfo: { minute: 10, day: 100, week: 500, month: 1000 },
  GreyNoise: { minute: 1, day: 5, week: 30, month: 120 },
  MaxMind: { minute: 4, day: 8, week: 40, month: 160 },
};
// Tests never accept an event, target address or URL from the client.
export const providerTestIP = "8.8.8.8";
export const providerNames = [
  "GeoLite2",
  "IPinfo",
  "AbuseIPDB",
  "VirusTotal",
  "GreyNoise",
  "Tor",
  "X4BNet",
  "ProxyCheck",
  "ipapi.is",
  "ExoneraTor",
  "RDAP",
  "Reverse DNS",
];

// Public relay and date displayed on Tor Metrics' ExoneraTor form.
export const historicalTestIP = "86.59.21.38",
  historicalTestDay = "2010-01-01";
export function utcDay(time) {
  return Number.isSafeInteger(time) && time > 0 && time < 8640000000000000
    ? new Date(time).toISOString().slice(0, 10)
    : undefined;
}
export const located = (e) =>
  Number.isFinite(e?.lat) &&
  Number.isFinite(e.lon) &&
  Math.abs(e.lat) <= 90 &&
  Math.abs(e.lon) <= 180;

const countryNames = new Intl.DisplayNames("en", {
  type: "region",
  fallback: "none",
});
function countryCode(value) {
  const code = typeof value === "string" && value.trim().toUpperCase();
  return code &&
    /^[A-Z]{2}$/.test(code) &&
    !["ZZ", "EU", "UN", "XA", "XB"].includes(code) &&
    countryNames.of(code)
    ? code
    : undefined;
}

// Compare provider observations within one record. Never mix different login attempts.
export function countryConflict(record) {
  if (record?.countryConflict) return record.countryConflict;
  if (!record?.review && !record?.observations) return;
  const sources = [];
  for (const provider of providerNames) {
    const data = record.review
      ? record.review[provider]?.evidence
      : record.observations[provider];
    const code = countryCode(data?.cc);
    if (code) sources.push({ provider, code, country: countryNames.of(code) });
  }
  if (sources.some((s) => s.code !== sources[0].code)) return sources;
}

// Preserve only the fields needed for network labels in a replay snapshot.
// Missing privacy fields are unknown, even on a hosting network.
export function networkEvidence(record) {
  if (record?.networkEvidence) return record.networkEvidence;
  if (!record?.review && !record?.observations) return [];
  const rows = [];
  for (const provider of providerNames) {
    const data = record.review
      ? record.review[provider]?.evidence
      : record.observations[provider];
    if (!data) continue;
    const fields = {};
    if (
      (data.vpn === true || data.proxy === true || data.relay === true) &&
      typeof data.privacyService === "string"
    )
      fields.service = data.privacyService.slice(0, 80);
    if (
      provider === "GeoLite2" &&
      ["GeoIP2-Anonymous-IP", "GeoIP-Anonymous-Plus"].includes(
        data.privacySource,
      )
    )
      fields.source = data.privacySource;
    if (typeof data.networkType === "string" && data.networkType.trim())
      fields.networkType = data.networkType.trim();
    for (const key of [
      "vpn",
      "proxy",
      "tor",
      "residential",
      "residentialProxy",
      "relay",
    ])
      if (typeof data[key] === "boolean") fields[key] = data[key];
    if (fields.networkType === "Residential ISP") fields.residential = true;
    if (typeof data.cloud === "boolean") fields.hosting = data.cloud;
    else if (
      data.hosting === true ||
      (typeof data.hosting === "string" && data.hosting.trim()) ||
      fields.networkType === "Data Center/Web Hosting/Transit"
    )
      fields.hosting = true;
    if (provider === "X4BNet" && fields.vpn === false) {
      delete fields.vpn;
      fields.rangeMiss = true;
    }
    if (Object.keys(fields).length) rows.push({ provider, ...fields });
  }
  return rows;
}

export const signalLabels = {
  vpn: "VPN",
  proxy: "Proxy",
  hosting: "Hosting",
  tor: "Tor exit",
  residential: "Residential ISP",
  residentialProxy: "Residential proxy",
  relay: "Privacy relay",
};
export function networkTags(rows) {
  return Object.entries(signalLabels)
    .filter(([key]) => rows.some((r) => r[key] === true))
    .map(([, label]) => label);
}
// Count distinct explicit votes for one signal. A country or ASN mismatch is never a vote.
export function signalConfidence(rows, key) {
  const sources = new Map();
  for (const row of rows)
    if (
      typeof row[key] === "boolean" &&
      !(key === "vpn" && row.provider === "X4BNet" && !row.vpn)
    )
      sources.set(row.provider, row[key]);
  const yes = [...sources.values()].filter(Boolean).length;
  const total = sources.size;
  return {
    yes,
    total,
    label: !total
      ? "Unknown"
      : !yes
        ? "No signal"
        : yes < total
          ? "Conflicting"
          : yes > 1
            ? "Confirmed"
            : "Suspected",
  };
}
// A ban is a separate observation. Never infer an attempt or use the lookup date as its time.
export function replayHistory(events, items = []) {
  const countries = new Intl.DisplayNames("en", { type: "region" });
  const rows = events.filter((e) => Number.isFinite(e.time));
  let undated = 0;
  for (const { ip, banned, eligible, review } of items) {
    if (!eligible || !review) continue;
    if (!Number.isFinite(banned)) {
      undated++;
      continue;
    }
    const local = review.GeoLite2?.evidence;
    const remote = review.IPinfo?.evidence;
    const geo = located(local)
      ? local
      : located(remote)
        ? remote
        : local || remote;
    const intel = review.AbuseIPDB?.evidence;
    const cc =
      geo?.cc || Object.values(review).find((r) => r.evidence?.cc)?.evidence.cc;
    rows.push({
      id: "ban-" + ip,
      countryConflict: countryConflict({ review }),
      networkEvidence: networkEvidence({ review }),
      ban: true,
      ip,
      time: banned,
      cc,
      country: /^[A-Z]{2}$/.test(cc) ? countries.of(cc) : undefined,
      lat: geo?.lat,
      lon: geo?.lon,
      city: geo?.city,
      asn: local?.asn || remote?.asn,
      vpn: local?.vpn || remote?.vpn,
      proxy: local?.proxy || remote?.proxy,
      hosting: intel?.hosting || remote?.hosting,
      cloud: local?.cloud || remote?.cloud,
      tor: local?.tor || remote?.tor || intel?.tor || review.Tor?.evidence?.tor,
      noise: review.GreyNoise?.evidence?.noise,
      org: local?.org || remote?.org,
      abuse: intel?.abuse,
      reports: intel?.reports,
      observed: intel?.at,
    });
  }
  rows.sort(
    (a, b) =>
      a.time - b.time ||
      Number(!!a.ban) - Number(!!b.ban) ||
      (a.ban ? a.ip.localeCompare(b.ip) : a.id - b.id),
  );
  return { rows, undated };
}

// Compare only fields for which two or more providers offer comparable evidence.
export function confidence(observations = {}) {
  const rows = Object.values(observations);
  const agreement = [],
    disagreement = [];
  for (const [field, label] of Object.entries({
    cc: "Country",
    asn: "ASN",
    city: "City",
    tor: "Tor",
    vpn: "VPN",
    proxy: "Proxy",
    relay: "Privacy relay",
    cloud: "Hosting",
  })) {
    const values = Object.entries(observations)
      .filter(
        ([provider, row]) =>
          !(field === "vpn" && provider === "X4BNet" && row.vpn === false),
      )
      .map(([, row]) => (field === "cc" ? countryCode(row[field]) : row[field]))
      .filter((v) => v != null && v !== "")
      .map((v) => String(v).trim().toLowerCase());
    if (values.length < 2) continue;
    (new Set(values).size === 1 ? agreement : disagreement).push(label);
  }
  return {
    label: disagreement.length
      ? "Conflicting evidence"
      : agreement.length
        ? "Corroborated"
        : rows.length > 1
          ? "No overlap"
          : rows.length
            ? "Single source"
            : "No evidence",
    agreement,
    disagreement,
    sources: rows.length,
  };
}

export function investigationReport(event, rows) {
  const related = rows.filter((row) => row.ip === event.ip);
  const peak = related.reduce((n, row) => Math.max(n, row.score), event.score);
  const hits = [
    ...new Set(related.flatMap((row) => row.hits.map((hit) => hit.name))),
  ];
  const evidence = confidence(event.observations);
  const steps = [];
  if (peak >= 60 || hits.includes("Brute force"))
    steps.push(
      "Compare the failure window with successful sessions and new tokens. Revoke only sessions you cannot account for.",
    );
  if (hits.includes("Password spraying"))
    steps.push(
      "Check affected accounts and confirm multi-factor authentication is enabled.",
    );
  if (hits.includes("Malicious IP") || hits.includes("VPN or proxy"))
    steps.push(
      "Check for shared or proxy traffic before considering a temporary block.",
    );
  if (evidence.disagreement.length)
    steps.push(
      "Resolve conflicting provider results before acting on network origin.",
    );
  if (!steps.length || peak < 60)
    steps.push(
      "Check for an expired app token or a client retrying old credentials.",
    );
  return {
    attempts: related.length,
    peak,
    hits,
    evidence,
    steps,
    first: related.reduce((v, e) => Math.min(v, e.time), event.time),
    last: related.reduce((v, e) => Math.max(v, e.time), event.time),
  };
}
export const levels = ["Low", "Medium", "High", "Critical"];
export const severity = (n) =>
  levels[n >= 80 ? 3 : n >= 60 ? 2 : n >= 30 ? 1 : 0];
export const colors = ["#30e6ba", "#ffbe4a", "#ff7949", "#ff496a"];
export const rules = [
  ["Repeated failures", "Failures from one IP in 10 minutes", 3, 15],
  ["Brute force", "Failures from one IP in 5 minutes", 7, 45],
  ["Password spraying", "Distinct usernames in 10 minutes from one IP", 4, 42],
  [
    "Suspicious authentication",
    "Different auth methods from one IP in 10 minutes",
    3,
    18,
  ],
  ["New country", "First occurrence in retained history", 1, 20],
  [
    "Malicious IP",
    "Abuse confidence (%) or multiple malicious engine reports",
    75,
    60,
  ],
  ["VPN or proxy", "Provider indicates a VPN, proxy or Tor exit", 1, 20],
  [
    "Endpoint abuse",
    "Confirmed invalid paths from one IP in 10 minutes",
    4,
    25,
  ],
  ["Failure spike", "Failures across all sources in 5 minutes", 25, 20],
];
// Context only. Do not alter historical event scores or trigger policy actions.
export function threatSummary({ hits = [], attempts = 0, known = false } = {}) {
  const labels = [];
  const scanners = hits.filter((h) => ["MISP", "OpenFilters"].includes(h.feed));
  const scanner = scanners.some((h) => !h.stale);
  const operators = scanners
    .filter((h) => h.operator && !h.stale)
    .map((h) => h.operator);
  const commercial = hits.filter((h) => h.feed === "Commercial" && !h.stale);
  if (commercial.length)
    labels.push(
      "VPN network · " + commercial.map((h) => h.operator).join(" / "),
    );
  const sum = hits.find((h) => h.feed === "IPsum");
  const drop = hits.find((h) => h.feed === "DROP");
  const risk = !!drop && !drop.stale;
  const listed = !!sum && !sum.stale;
  const families =
    Number(scanner) + Number(risk || listed) + Number(!!commercial.length);
  if (scanner)
    labels.push(
      "Suspected automated scanning" +
        (operators.length ? " · " + operators.join(" / ") : ""),
    );
  if (risk) labels.push("High-risk network · DROP");
  if (listed)
    labels.push(
      "IPsum · " +
        sum.score +
        (sum.score === 1 ? " list" : " lists") +
        (sum.score >= 3 ? " · Elevated" : ""),
    );
  if (hits.some((h) => h.stale)) labels.push("Stale match");
  if (attempts >= 3) labels.push("Repeated authentication failures");
  if (known)
    labels.push("Possible device error · registered address and client match");
  // A named scanner range is more specific than a generic scanner list.
  // IPsum is an aggregate and can already contain DROP. Never add their scores.
  const confidence =
    risk || operators.length || commercial.length
      ? "High"
      : scanner || (listed && sum.score >= 3)
        ? "Moderate"
        : listed
          ? "Low"
          : "Unknown";
  return { labels, families, scanner, risk, confidence };
}
export const feedCatalog = {
  OpenFilters: [
    "OpenFilters",
    "Known internet scanner ranges",
    "https://github.com/OpenFilters/internet-scanners",
  ],
  MISP: [
    "MISP Warning Lists",
    "Censys and Shodan scanner ranges",
    "https://github.com/MISP/misp-warninglists",
  ],
  IPsum: [
    "IPsum",
    "Number of lists reporting an address",
    "https://github.com/stamparm/ipsum",
  ],
  DROP: [
    "Spamhaus DROP",
    "High-risk networks · The Spamhaus Project",
    "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
  ],
};
export const reviewProviders = [
  "RDAP",
  "Reverse DNS",
  "AbuseIPDB",
  "ProxyCheck",
  "ipapi.is",
  "Tor",
  "X4BNet",
];
export const reviewDefaults = {
  commercialVPN: false,
  reviewAdaptive: false,
  reviewAuto: false,
  reviewAlerts: false,
  reviewServices: [],
  reviewHigh: 24,
  reviewDisputed: 48,
  reviewRoutine: 168,
  reviewDaily: 12,
};
export const defaults = {
  ...reviewDefaults,
  feeds: [],
  feedAuto: true,
  feedHours: 24,
  destination: true,
  lat: 51,
  lon: 5,
  archiveAuto: false,
  verifyReconnect: false,
  autoBlock: false,
  autoFailures: 5,
  autoScore: 90,
  autoMinutes: 15,
  retention: 90,
  osintMode: "passive",
  proxyMinutes: 15,
  cleanMinutes: 60,
  providerHours: {},
  cacheHours: 24,
  staleHours: 72,
  ipinfoPlus: false,
  providers: [],
  notify: false,
  mobile: "",
  publish: false,
  trigger: false,
  threshold: 60,
  rules: rules.map(([, , threshold, weight]) => ({
    enabled: true,
    threshold,
    weight,
  })),
};
export function classify(e, recent, known, cfg) {
  const group = recent.filter((x) => x.ip === e.ip).concat(e);
  const distinct = (k) =>
    new Set(group.map((x) => x[k]).filter((x) => x && x !== "Unknown")).size;
  const fast = (x) => x.time >= e.time - 300000;
  const values = [
    group.length,
    group.filter(fast).length,
    distinct("user"),
    distinct("method"),
    Number(!!e.cc && !known),
    Math.max(e.abuse || 0, e.malicious >= 2 ? 100 : 0),
    Number(!!(e.tor || e.proxy || e.vpn)),
    group.filter((x) => x.invalid).length,
    recent.filter(fast).length + 1,
  ];
  const hits = cfg.rules.flatMap((r, i) =>
    r.enabled && values[i] >= r.threshold
      ? [
          {
            name: rules[i][0],
            value: values[i],
            limit: r.threshold,
            points: r.weight,
          },
        ]
      : [],
  );
  if (e.malicious >= 2) {
    const hit = hits.find((x) => x.name === rules[5][0]);
    if (hit) {
      hit.value = e.malicious;
      hit.limit = 2;
      hit.detail = "malicious engine reports";
    }
  }
  const score = Math.min(100, 10 + hits.reduce((a, b) => a + b.points, 0));
  return {
    ...e,
    hits,
    score,
    type:
      hits.slice().sort((a, b) => b.points - a.points)[0]?.name ||
      "Invalid login",
    count: group.length,
  };
}
// Keep network attribution separate from abuse. Lists can overlap and a miss
// only says that a particular snapshot did not contain the address.
export function vpnProfile(
  observations = {},
  threat = {},
  now = Date.now(),
  hours = 72,
) {
  const rows = [];
  for (const [name, o] of Object.entries(observations)) {
    if (typeof o?.vpn !== "boolean") continue;
    const range = name === "X4BNet",
      miss = range && !o.vpn;
    const stale = !(
      o.at > 0 &&
      o.at <= now + 60000 &&
      now - o.at <= Math.min(hours, range ? 24 : hours) * 3600000
    );
    const exit = name === "ipapi.is" && o.vpn && o.vpnKind === "exit_node";
    const recent =
      exit &&
      o.vpnSeen > 0 &&
      o.vpnSeen <= now + 60000 &&
      now - o.vpnSeen <= hours * 3600000;
    const infra = o.vpn && (range || o.vpnKind === "vpn_server");
    const detail = miss
      ? "No range match"
      : !o.vpn
        ? "Explicit negative"
        : range
          ? "Listed range"
          : exit
            ? recent
              ? "Recent exit"
              : "Exit · older or undated"
            : infra
              ? "Listed server"
              : "VPN signal";
    rows.push({
      name,
      at: o.at,
      service: o.vpn ? o.privacyService : undefined,
      seen: o.vpnSeen || o.privacySeen,
      from: o.detectedFrom,
      until: o.detectedUntil,
      services: o.operatorServices,
      confidence: o.detectionConfidence ?? o.vpnConfidence,
      devices: o.deviceEstimate,
      subnet: o.subnetEstimate,
      logins: o.loginReports,
      registrations: o.registrationReports,
      withdrawal: o.withdrawal,
      other: o.otherOperators,
      source: o.privacySource,
      named:
        o.operatorKnown === true || !!o.privacyService || !!o.otherOperators,
      stale,
      detail,
      vote: miss ? 0 : o.vpn ? 1 : -1,
      recent,
      infra,
    });
  }
  for (const h of threat.hits || [])
    if (h.feed === "Commercial")
      rows.push({
        name: h.operator,
        service: h.operator,
        at: h.at,
        stale: h.stale,
        commercial: true,
        detail: "Server list",
        vote: 1,
        infra: true,
      });
  const live = rows.filter((r) => !r.stale),
    yes = live.filter((r) => r.vote === 1),
    no = live.filter((r) => r.vote === -1);
  const disputed = !!(yes.length && no.length),
    exit = yes.some((r) => r.recent),
    infra = yes.some((r) => r.infra);
  const families = new Set(yes.map((r) => (r.infra ? "Lists" : r.name))).size;
  const label = disputed
    ? "VPN disputed"
    : exit
      ? "Known VPN exit"
      : infra
        ? "VPN provider infrastructure"
        : yes.length
          ? "Suspected VPN"
          : "Insufficient evidence";
  const reason = disputed
    ? "Current checks disagree. Compare dates and detection types before drawing a conclusion."
    : exit
      ? "ipapi.is reports recent exit activity. This cannot identify the user."
      : infra
        ? "A listed server or range can host other traffic. Exit use is unconfirmed."
        : yes.length
          ? "A provider flagged the address without recent exit confirmation."
          : rows.length
            ? "No current positive signal. A missing list entry cannot rule out a VPN."
            : "No comparable VPN checks have been recorded.";
  return {
    label,
    reason,
    disputed,
    assessment: weighSignals(rows, observations, now, hours, threat),
    families,
    rows,
    positive: yes.length,
    negative: no.length,
  };
}

// Weigh the strongest current observation per evidence family. A range
// and a server inventory can describe the same infrastructure.
function weighSignals(rows, observations, now, hours, threat) {
  const votes = new Map();
  for (const r of rows) {
    if (!r.vote || r.stale || !(r.at > 0 && r.at <= now + 60000)) continue;
    const age = (now - r.at) / 3600000;
    if (age > hours) continue;
    const family = r.infra ? "inventory" : r.name;
    const points =
      (r.recent ? 4 : r.infra ? 1 : 2) * (age > hours / 2 ? 0.5 : 1) * r.vote;
    if (Math.abs(points) > Math.abs(votes.get(family) || 0))
      votes.set(family, points);
  }
  const fresh = Object.values(observations).filter(
    (o) => o?.at > 0 && o.at <= now + 60000 && now - o.at <= hours * 3600000,
  );
  const yes = [...votes.values()].reduce((n, x) => n + Math.max(x, 0), 0),
    no = [...votes.values()].reduce((n, x) => n + Math.max(-x, 0), 0);
  const residential = fresh.some((o) => o.residentialProxy === true),
    hosting = fresh.some((o) => o.cloud === true);
  const named = rows.some(
    (r) =>
      !r.stale &&
      r.vote > 0 &&
      (r.service || r.named) &&
      r.at > 0 &&
      now - r.at <= hours * 3600000 &&
      r.at <= now + 60000,
  );
  const commercial = rows.some(
    (r) =>
      r.commercial &&
      !r.stale &&
      r.at > 0 &&
      r.at <= now + 60000 &&
      now - r.at <= hours * 3600000,
  );
  const supporting = rows.filter((r) => !r.infra && !r.stale && r.vote === 1);
  const scanner =
    fresh.some((o) => o.noise === true) &&
    threat?.hits?.some(
      (h) => !h.stale && ["MISP", "OpenFilters"].includes(h.feed),
    );
  const candidate =
    !scanner &&
    !commercial &&
    !named &&
    !residential &&
    !votes.has("inventory") &&
    !no &&
    hosting &&
    supporting.length >= 2 &&
    !fresh.some((o) => o.relay || o.tor || o.mobile || o.proxy);
  const explanation = candidate
    ? "Multiple current providers flag a hosted address without a named operator. A small unlisted service could look the same. Verify against your own VPN logs."
    : yes && no
      ? "Providers disagree. Repeated observations from one provider do not settle the disagreement."
      : named
        ? "A provider identifies a service. Shared infrastructure can carry unrelated traffic."
        : residential
          ? "A provider reports a residential proxy. This does not identify the subscriber."
          : scanner
            ? "Scanner reporting overlaps a scanner range. Confirm the activity using the observed HA event."
            : hosting
              ? "A cloud server may be a relay, scanner or ordinary hosted application. Hosting alone cannot identify a tunnel."
              : "A private endpoint may be absent from public inventories. Compare the event time with your own connection records.";
  const kind = residential
    ? "Residential proxy signal"
    : commercial
      ? "Commercial VPN network"
      : named
        ? "Named VPN service"
        : scanner
          ? "Possible scanner"
          : votes.has("inventory")
            ? "VPN infrastructure"
            : candidate
              ? "Possible private tunnel"
              : hosting
                ? "Hosting network"
                : yes
                  ? "VPN signal"
                  : "No current network classification";
  const balance =
    yes && no
      ? yes - no >= 2
        ? "Leans toward VPN"
        : no - yes >= 2
          ? "Leans against VPN"
          : "Unresolved conflict"
      : yes >= 4
        ? "Strong VPN evidence"
        : yes
          ? "Limited VPN evidence"
          : no
            ? "Negative checks only"
            : "Insufficient evidence";
  return { kind, balance, yes, no, candidate, explanation };
}
