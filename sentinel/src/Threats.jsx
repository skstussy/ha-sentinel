import { Help } from "./Help";
import React, { useContext } from "react";
import { feedCatalog, threatSummary, networkEvidence } from "../shared.mjs";
import { Database, RadioTower, RefreshCw } from "lucide-react";

const stamp = (t) => new Date(t).toLocaleString();
const credentials = [
  [
    "MaxMind",
    "https://www.maxmind.com/en/accounts/current/license-key",
    "Free GeoLite2 · account ID and license key for updates",
  ],
  [
    "AbuseIPDB",
    "https://www.abuseipdb.com/account/api",
    "Free · 1,000 daily checks",
  ],
  [
    "IPinfo",
    "https://ipinfo.io/dashboard/token",
    "Legacy free API where available · Plus needs an eligible token",
  ],
  [
    "VirusTotal",
    "https://www.virustotal.com/gui/my-apikey",
    "Public API · noncommercial · 4/min and 500/day",
  ],
  [
    "GreyNoise",
    "https://viz.greynoise.io/workspace/api-key",
    "Free API with a business email · 50 weekly searches shared with the web app",
  ],
  [
    "ProxyCheck",
    "https://proxycheck.io/dashboard/",
    "Free · 100/day without a key or 1,000/day with a server key",
  ],
  [
    "ipapi.is",
    "https://ipapi.is/developers.html",
    "Free · lookup key · 1,000/day",
  ],
];

export function FeedSettings({ config: c, change, demo }) {
  return (
    <>
      <h3>
        Local threat feeds <Help topic="feeds" label="What the lists mean" />
      </h3>
      <p>
        Download shared files in either investigation mode. Matching runs on
        this device. The hosts see your download request and never receive the
        addresses under review. Feeds do not block sources or alter event
        scores.
      </p>
      <div className="feedOptions">
        <div>
          <label>
            <input
              type="checkbox"
              disabled={demo}
              checked={!!c.commercialVPN}
              onChange={(e) => change("commercialVPN", e.target.checked)}
            />
            Commercial VPN server lists
          </label>
          <small>
            Ten operator lists · local comparisons and up to 90 days of history.
            Server membership cannot establish exit use.{" "}
            <a
              target="_blank"
              rel="noreferrer"
              href="https://github.com/Joe12387/open-source-vpn-ip-lists"
            >
              Source
            </a>
          </small>
        </div>
        {Object.entries(feedCatalog).map(([key, [name, description, url]]) => (
          <div key={key}>
            <label>
              <input
                type="checkbox"
                disabled={demo}
                checked={c.feeds.includes(key)}
                onChange={(e) =>
                  change(
                    "feeds",
                    e.target.checked
                      ? [...c.feeds, key]
                      : c.feeds.filter((k) => k !== key),
                  )
                }
              />
              {name}
            </label>
            <small>
              {description} ·{" "}
              <a target="_blank" rel="noreferrer" href={url}>
                Source
              </a>
            </small>
          </div>
        ))}
      </div>
      <label>
        <input
          type="checkbox"
          disabled={demo}
          checked={c.feedAuto}
          onChange={(e) => change("feedAuto", e.target.checked)}
        />
        Automatically refresh selected feeds
      </label>
      <label>
        Feed refresh interval (hours)
        <input
          type="number"
          required
          min="24"
          max="168"
          value={c.feedHours}
          disabled={demo}
          onChange={(e) => change("feedHours", +e.target.value)}
        />
      </label>
      <small>
        24–168 hours per file, including manual refreshes. DROP downloads are
        staggered by at least one hour. Save, then open System Health to check
        progress or refresh due files.
      </small>
      <details className="keyGuide">
        <summary>API keys and free plans</summary>
        <p>
          Set keys in the Home Assistant app configuration and restart Sentinel.
          Your account limits apply across clients. Reserve capacity for other
          apps.
        </p>
        {credentials.map(([name, url, text]) => (
          <p key={name}>
            <a href={url} target="_blank" rel="noreferrer">
              {name}
            </a>{" "}
            · {text}
          </p>
        ))}
        <p>
          <b>Backup passphrase</b> · Create your own secret of at least 24
          characters. Store a copy securely for recovery.
        </p>
        <p>
          <b>Reverse proxy enforcement key</b> · Leave proxy_key blank unless
          you run a compatible reverse proxy. Generate a separate random secret
          of at least 32 characters and configure protected networks. ProxyCheck
          uses its own server key.
        </p>
      </details>
    </>
  );
}

export function FeedDashboard({ state, action }) {
  const [filter, set] = React.useState("");

  const {
    files = [],
    checked,
    matches,
    comparisons,
    changed,
  } = state.feedHealth || {};
  const now = state.now;
  const ready =
    files.some((f) => f.next <= now) &&
    !files.some((f) => f.state === "Updating");
  return (
    <section className="stack2 feedBoard">
      <h3>
        <Database size={17} /> Local threat intelligence
      </h3>
      {!files.length ? (
        <small>
          Feeds are off. Select local threat feeds in Settings when running live
          monitoring.
        </small>
      ) : (
        <>
          <div className="facts2">
            {Object.entries({
              "Public sources checked": checked,
              "Matched sources": matches,
              "Changed sources": changed,
              "Local comparisons": comparisons,
            }).map(([label, value]) => (
              <span key={label}>
                <small>{label}</small>
                <b>{value.toLocaleString()}</b>
              </span>
            ))}
          </div>
          <small>
            Current dashboard sources, counted once each. All comparisons use
            local files with zero per-IP requests. File request totals include
            failures and persist across restarts.
          </small>
          <div className="feedOptions">
            <select
              aria-label="Feed availability"
              value={filter}
              onChange={(e) => set(e.target.value)}
            >
              <option value="">All files</option>
              <option value="ready">Ready</option>
              <option value="attention">Needs attention</option>
            </select>
            {files
              .filter(
                (f) =>
                  !filter || (filter === "ready") === (f.state === "Ready"),
              )
              .map((f) => (
                <div key={f.id}>
                  <b>
                    {f.id} · {f.state}
                  </b>
                  <small>
                    {f.checked > 0 && (
                      <meter
                        aria-label={f.id + " refresh interval elapsed"}
                        value={Math.max(0, now - f.checked)}
                        max={state.config.feedHours * 3600000}
                      />
                    )}
                    {f.stale
                      ? "Last valid copy only. Stale results cannot raise review priority. "
                      : !f.usable
                        ? "No usable file. Absence of a match is inconclusive. "
                        : ""}
                    {f.count.toLocaleString()} records · {f.requests} requests ·{" "}
                    {f.unchanged} unchanged
                  </small>
                  <small>
                    {f.checked
                      ? "Validated " + stamp(f.checked)
                      : "Awaiting first valid file"}
                  </small>
                  <small>
                    {f.attempt > 0 && (
                      <>
                        Last attempt {stamp(f.attempt)}
                        <br />
                      </>
                    )}
                    {f.next > now ? "Eligible " + stamp(f.next) : "Due now"}
                    {f.problem ? " · " + f.problem : ""}
                  </small>
                  {!!f.downloads?.length && (
                    <details>
                      <summary>Download history</summary>
                      {f.downloads.map((r) => (
                        <small key={r.at}>
                          {stamp(r.at)} · {r.outcome}
                        </small>
                      ))}
                    </details>
                  )}
                  {f.attribution && (
                    <small>
                      {f.attribution} · {stamp(f.published)}
                    </small>
                  )}
                </div>
              ))}
          </div>
          <button
            type="button"
            className="btn"
            disabled={!ready}
            onClick={() => action("refresh-feeds")}
          >
            <RefreshCw size={15} /> Refresh due feeds
          </button>
          <small>
            {state.config.feedAuto ? "Automatic" : "Manual"} ·{" "}
            {state.config.feedHours} hours per file · DROP downloads at least
            one hour apart. Stale files expire 48 hours after their refresh
            interval.
          </small>
        </>
      )}
    </section>
  );
}

export const ThreatContext = React.createContext(null);
export function ThreatEvidence({ record, detail, saved }) {
  const ctx = useContext(ThreatContext);
  const info = saved ? ctx?.threats?.[record?.ip] : record?.threat;
  if (!info) return null;
  const { labels, families, confidence } = threatSummary(info);
  if (!detail)
    return labels.length ? (
      <span className="networkSummary">Current · {labels.join(" · ")}</span>
    ) : null;
  if (!labels.length && !info.complete) return null;
  return (
    <div className="networkNotice threatEvidence">
      <strong>
        <RadioTower size={15} /> Current local assessment
      </strong>
      {labels.length > 0 && <b>{labels.join(" · ")}</b>}
      {info.complete > 0 && (
        <>
          <small>
            Network classification confidence · {confidence}. This measures
            support for the network label. Intent remains unknown.
          </small>
          <small>
            {info.coverage}/{info.complete} applicable files checked ·{" "}
            {families} fresh evidence {families === 1 ? "family" : "families"}.
            Scanner lists count together. IPsum and DROP count together because
            sources may overlap.
          </small>
          {!info.hits.length && (
            <small>
              {info.coverage
                ? "No match in available files."
                : "No usable files yet."}{" "}
              Incomplete results cannot rule out risk.
            </small>
          )}
          {info.hits.map((h) => (
            <small key={h.operator || h.feed}>
              {feedCatalog[h.feed]?.[0] || "VPN network"} {h.operator} ·{" "}
              {h.stale ? "Stale · " : ""}
              {stamp(h.at)}
            </small>
          ))}
          {info.changes.length > 0 && (
            <div>
              <b>Change since previous file</b>
              {info.changes.map((h) => (
                <small key={h.operator || h.feed}>
                  {h.operator || h.feed} ·{" "}
                  {h.feed === "IPsum"
                    ? h.prior + " → " + h.score + " lists"
                    : h.score
                      ? "Added"
                      : "Removed"}{" "}
                  · {stamp(h.priorAt)} → {stamp(h.at)}
                </small>
              ))}
            </div>
          )}
        </>
      )}
      <small>
        Based on loaded failures and current files. These clues cannot identify
        a person or establish what happened at the time of a past event.
      </small>
    </div>
  );
}

export const rings = [
  ["Scanner", "#21c7ed", "2 3"],
  ["VPN", "#ad8aff", "8 3"],
  ["Proxy", "#ffb641", "5 3 1 3"],
  ["High risk", "#f4556d", "12 2"],
];
export function mapSignals(point, ctx) {
  const found = new Set();
  for (const [ip, member] of point.members) {
    if (found.size === rings.length) break;
    // A rotating globe reprojects the same records many times a second.
    let marks = ctx?.markers.get(member.latest);
    if (!marks) {
      const { scanner, risk } = threatSummary(ctx?.threats?.[ip]);
      marks = [];
      if (scanner) marks.push(0);
      if (risk) marks.push(3);
      const rows = [
        ...networkEvidence(member.latest),
        ...(ctx?.index.get(ip) || []),
      ];
      if (
        rows.some((row) => row.vpn) ||
        ctx?.threats?.[ip]?.hits?.some(
          (h) => !h.stale && h.feed === "Commercial",
        )
      )
        marks.push(1);
      if (rows.some((row) => row.proxy || row.residentialProxy)) marks.push(2);
      ctx?.markers.set(member.latest, marks);
    }
    for (const mark of marks) found.add(mark);
  }
  return [...found].sort();
}
