import React, { useState } from "react";
import { FlaskConical, ScanSearch, Database, Download } from "lucide-react";
import { sample } from "../demo.mjs";
import {
  investigationReport,
  providerNames,
  quotaCaps,
  quotaDefaults,
} from "../shared.mjs";
import { Mask } from "./Customize";
import { World } from "./Map";
import { Flag, Badge } from "./ui";

const testHints = {
  GeoLite2: "Local City, ASN and optional MaxMind privacy files",
  MaxMind: "Checks access without downloading files",
  ProxyCheck:
    "VPN, proxy and Tor · 100/day without a key, up to 1,000/day with a free key",
  "ipapi.is": "VPN, proxy and Tor · free lookup key required · up to 1,000/day",
  X4BNet:
    "Local VPN ranges · IPv4 and IPv6 lists refresh on demand after 24 hours",
  ExoneraTor:
    "Manual IP Tools only · Tor relay history ±1 day · public relay example 86.59.21.38 on 2010-01-01 UTC",
  Tor: "Exit list · 1-hour cache",
  RDAP: "Registry, allocation and abuse contact · up to 2 requests · shared cache",
  "Reverse DNS":
    "PTR and forward verification · up to 9 resolver queries per IP · misses cached for one hour",
};

import { advice } from "./revision.mjs";
export function ProviderRow({
  name,
  enabled,
  onToggle,
  demo,
  dirty,
  paused,
  passive,
  health,
  action,
}) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const updater = name === "MaxMind";
  const inactive = updater
    ? health["Database updates"] !== "Daily checks enabled"
    : !enabled;
  const reason = demo
    ? "Unavailable in demo mode"
    : passive && !["MaxMind", "GeoLite2"].includes(name)
      ? "Requires Active OSINT"
      : dirty
        ? "Save changes before testing"
        : inactive
          ? updater
            ? "Requires configured daily updates"
            : "Enable and save to test"
          : paused
            ? "Paused in Request limits"
            : health[name] === "No key"
              ? "Add a key and restart Sentinel"
              : "";
  async function run() {
    setBusy(true);
    setResult(null);
    try {
      setResult(
        (await action("test-provider", { provider: name })) || {
          status: "Test failed",
        },
      );
    } finally {
      setBusy(false);
    }
  }
  const ok =
    [
      "Checked",
      "Cached",
      "Access verified",
      "City matched · ASN matched",
    ].includes(result?.status) ||
    (name === "GeoLite2" && result?.status?.endsWith(" read"));
  return (
    <div className="providerRow">
      <div>
        {updater ? (
          <strong>{name}</strong>
        ) : (
          <label>
            <input
              type="checkbox"
              disabled={demo}
              checked={enabled}
              onChange={(e) => onToggle(e.target.checked)}
            />
            {name}
          </label>
        )}
        <small>{testHints[name] ?? "Shared cache"}</small>
      </div>
      <button
        type="button"
        className="btn"
        disabled={!!reason || busy}
        title={reason || undefined}
        aria-label={"Test Provider · " + name}
        onClick={run}
      >
        <FlaskConical />
        {busy ? "Testing…" : "Test Provider"}
      </button>
      <div role="status" className="providerStatus">
        {reason
          ? !demo && (!inactive || updater) && reason
          : result && (
              <>
                <strong className={ok ? "passed" : ""}>{result.status}</strong>
                {result.elapsedMs != null && " · " + result.elapsedMs + " ms"}
                {!!result.retryAt &&
                  " · Retry after " + new Date(result.retryAt).toLocaleString()}
                {result.status === "Checked" &&
                  " · Test again to verify the cache"}
                {result.status === "Cached" && " · No new request"}
                {advice[result.status] && " · " + advice[result.status]}
              </>
            )}
      </div>
    </div>
  );
}

export function RateSettings({ hours, config, limits, usage, change, demo }) {
  const periods = {
    minute: "Minute",
    day: "24 hours",
    week: "7 days",
    month: "31 days",
  };
  return (
    <section className="rateSettings">
      <h3>Request limits</h3>
      <p>
        Each limit applies over a rolling window. The first limit reached pauses
        requests. Set any limit to zero to pause that service. Use lower limits
        if other apps share the account.
      </p>
      <p>
        GeoLite2 lookups are offline. MaxMind covers update checks and
        downloads. Saved changes apply to new requests and keep existing usage.
      </p>
      <label>
        Provider cache lifetime (hours){" "}
        <input
          type="number"
          min="1"
          max="24"
          value={hours}
          onChange={(e) => change("cacheHours", Number(e.target.value))}
        />
      </label>
      <p>
        Saved on this installation across restarts. Tor expires after one hour.
        ipapi.is and ExoneraTor use the configured lifetime. X4BNet lists last
        24 hours. Local GeoLite2 reads use the installed database.
      </p>
      <details>
        <summary>Shorter cache lifetimes by provider</summary>
        <p>
          Leave blank to inherit the global lifetime. The shorter value wins.
          More frequent checks can use more quota.
        </p>
        {providerNames
          .filter(
            (n) => !["Tor", "ProxyCheck", "GeoLite2", "X4BNet"].includes(n),
          )
          .map((name) => (
            <label key={name}>
              {name} · hours
              <input
                type="number"
                min="1"
                max="24"
                disabled={demo}
                placeholder={String(hours)}
                value={config.providerHours?.[name] ?? ""}
                onChange={(e) => {
                  const next = { ...config.providerHours };
                  if (e.target.value === "") delete next[name];
                  else next[name] = Number(e.target.value);
                  change("providerHours", next);
                }}
              />
            </label>
          ))}
      </details>
      {["proxyMinutes", "cleanMinutes"].map((field, i) => (
        <label key={field}>
          ProxyCheck · {i ? "clean" : "anonymous"} cache (minutes)
          <input
            type="number"
            required
            disabled={demo}
            step="1"
            min={i ? 10 : 1}
            max={i ? 60 : 15}
            value={config[field]}
            onChange={(e) => change(field, Number(e.target.value))}
          />
        </label>
      ))}
      {Object.entries(quotaCaps).map(([name, caps]) => {
        const info = usage?.[name],
          current = limits[name];
        return (
          <details key={name}>
            <summary>
              {name} ·{" "}
              {info?.disabled
                ? "Paused"
                : info?.until
                  ? "Rate limited"
                  : (info?.used.day || 0) +
                    " / " +
                    (info?.limits
                      ? Math.min(info.limits.day, current.day)
                      : current.day) +
                    " in 24 hours"}
            </summary>
            {info?.limits && (
              <p>
                Keyless mode limits requests to 100 per day, 700 per week and
                3,100 per 31 days. Higher settings require a ProxyCheck key.
              </p>
            )}
            {!!info?.until && (
              <p>
                Next eligible request after{" "}
                {new Date(info.until).toLocaleString()}
              </p>
            )}
            {Object.entries(periods).map(([period, title]) => (
              <label key={period}>
                <span>
                  {title}
                  <small>
                    {info?.used[period] ?? 0} used · maximum {caps[period]}
                  </small>
                </span>
                <input
                  type="number"
                  required
                  step="1"
                  min="0"
                  max={caps[period]}
                  disabled={demo}
                  aria-label={name + " per " + period}
                  value={current[period]}
                  onChange={(e) =>
                    change("quotas", {
                      ...limits,
                      [name]: {
                        ...current,
                        [period]:
                          e.target.value === "" ? "" : Number(e.target.value),
                      },
                    })
                  }
                />
              </label>
            ))}
            <button
              type="button"
              className="btn"
              disabled={demo}
              onClick={() =>
                change("quotas", { ...limits, [name]: quotaDefaults[name] })
              }
            >
              Reset {name} limits
            </button>
          </details>
        );
      })}
    </section>
  );
}

export function LocalData({ health, demo, action }) {
  const [busy, setBusy] = useState(false);
  return (
    <section className="localData">
      <h3>
        <Database /> Offline location and network
      </h3>
      <p>
        GeoLite2 City estimates network location. ASN identifies the network
        operator. Local searches keep source IPs on this device.
      </p>
      {!demo && (
        <>
          {[
            "GeoLite2 City",
            "GeoLite2 ASN",
            "Database updates",
            "Last database check",
            "City update",
            "ASN update",
          ].map(
            (k) =>
              health[k] && (
                <div key={k} className="line">
                  {k}
                  <b>{health[k]}</b>
                </div>
              ),
          )}
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await action("check-geo");
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? "Checking…" : "Check databases"}
          </button>
          <p>
            Supply City and ASN files in the share folder or enable daily
            downloads in the app configuration. Select GeoLite2 below and save
            to use the files.
          </p>
        </>
      )}
      <small>
        GeoLite2 data created by MaxMind, available from{" "}
        <a href="https://www.maxmind.com" target="_blank" rel="noreferrer">
          www.maxmind.com
        </a>
        .
      </small>
    </section>
  );
}
export function Brief({ event, rows, simulated = false, save }) {
  const report = investigationReport(event, rows);
  const { evidence, steps, hits } = report;
  return (
    <section className="brief">
      <div className="row">
        <h3>Investigation report</h3>
        {simulated && <b>Simulation</b>}
      </div>
      <p>
        <b>{report.attempts}</b> retained{" "}
        {report.attempts === 1 ? "attempt" : "attempts"} · Peak score{" "}
        <b>{report.peak}/100</b> ·{" "}
        {hits.length ? hits.join(", ") : "No additional rules triggered"}
      </p>
      <p>
        {new Date(report.first).toLocaleString()} –{" "}
        {new Date(report.last).toLocaleString()}
      </p>
      <div className="line">
        Provider confidence <b>{evidence.label}</b>
      </div>
      <small>Selected event · {evidence.sources} evidence sources</small>
      {!!evidence.agreement.length && (
        <p>Agreement · {evidence.agreement.join(", ")}</p>
      )}
      {!!evidence.disagreement.length && (
        <p className="warning">
          Disagreement · {evidence.disagreement.join(", ")}
        </p>
      )}
      <h4>Recommended checks</h4>
      <ul>
        {steps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ul>
      {save && (
        <button
          type="button"
          className="btn export"
          onClick={() =>
            save({
              ...report,
              source: event.ip,
              selectedEvent: event.id,
              generated: Date.now(),
              network: {
                country: event.country,
                city: event.city,
                asn: event.asn,
                organization: event.org,
              },
              simulated,
            })
          }
        >
          <Download /> Download report
        </button>
      )}
    </section>
  );
}
export function Diagnostics({ event, config, action, demo }) {
  const [busy, setBusy] = useState(false);
  if (demo) return null;
  const enabled = config.providers.filter((p) => p !== "ExoneraTor");
  const eligible = event.addressKind === "public";
  const reason =
    event.addressKind === "documentation"
      ? "Test address"
      : "Non-public address";
  return (
    <section className="diagnostics">
      {eligible && (
        <>
          <button
            className="primary"
            disabled={!enabled.length || busy}
            onClick={async () => {
              setBusy(true);
              try {
                await action("investigate", { id: event.id });
              } finally {
                setBusy(false);
              }
            }}
          >
            <ScanSearch />
            {busy ? "Investigating…" : "Investigate IP"}
          </button>
          <p>
            {enabled.length
              ? "Uses " +
                enabled.join(", ") +
                ". Recent results may be cached. " +
                (config.osintMode === "active" &&
                enabled.some(
                  (name) => !["GeoLite2", "Tor", "X4BNet"].includes(name),
                )
                  ? "External providers can receive this IP."
                  : "The IP stays local.")
              : "No providers enabled. Choose GeoLite2 in Settings for an offline lookup."}
          </p>
        </>
      )}
      <details>
        <summary>Lookup diagnostics</summary>
        <p>
          {event.checkedAt
            ? "Last check · " + new Date(event.checkedAt).toLocaleString()
            : "No recorded provider check for this event."}
        </p>
        {providerNames.map((name) => (
          <div key={name} className="line">
            {name}
            <b>
              {!eligible
                ? "Skipped · " + reason
                : (event.diagnostics?.[name] ??
                  (event.observations?.[name]
                    ? "Recorded"
                    : enabled.includes(name)
                      ? "Not checked"
                      : "Disabled"))}
            </b>
          </div>
        ))}
        {event.checkedAt &&
          Object.values(event.observations || {}).some(
            (o) => o.at < event.checkedAt,
          ) && (
            <p>
              Earlier evidence may be cached. See the source timestamps below.
            </p>
          )}
      </details>
    </section>
  );
}

export function Sandbox({ config }) {
  const [scenario, select] = useState(0),
    [batch, show] = useState([]);
  const event = batch.at(-1);
  function run() {
    const [place, size, kind] = [
      [6, 1, 4],
      [8, 8, 1],
      [4, 4, 3],
    ][scenario];
    const now = Date.now();
    const entries = sample(place, now, config, size, kind).map((e, i) => ({
      ...e,
      id: i + 1,
      observations: {
        "Local sample": { cc: e.cc, asn: e.asn },
        "Second sample": { cc: scenario === 2 ? "GB" : e.cc, asn: e.asn },
      },
    }));
    show(entries);
  }
  return (
    <section className="card padded lab">
      <h2>
        <FlaskConical /> Isolated test mode
      </h2>
      <p>
        Preview a simulated investigation in this browser. No saved events, HA
        snapshots, provider requests, alerts or policy changes.
      </p>
      <div className="row">
        <select
          aria-label="Test scenario"
          value={scenario}
          onChange={(e) => {
            select(Number(e.target.value));
            show([]);
          }}
        >
          <option value="0">Single failure · Cape Town</option>
          <option value="1">Repeated failures · Tokyo</option>
          <option value="2">Conflicting locations · Frankfurt</option>
        </select>
        <button className="primary" onClick={run}>
          Run simulation
        </button>
        {event && (
          <button className="btn" onClick={() => show([])}>
            Clear simulation
          </button>
        )}
      </div>
      {event && (
        <div className="profileGrid">
          <div>
            <div className="row">
              <Flag cc={event.cc} />
              <b>
                {event.city}, {event.country}
              </b>
              <Badge e={event} />
            </div>
            <p>
              <Mask>{event.ip}</Mask> · AS{event.asn} · {event.org}
            </p>
            <World
              small
              events={[event]}
              config={{ ...config, destination: false }}
              start={batch[0].time - 1}
              end={event.time}
              open={() => {}}
            />
            {batch.map((e) => (
              <div className="line" key={e.id}>
                <time>{new Date(e.time).toLocaleTimeString()}</time>
                {e.type}
                <b>{e.score}/100</b>
              </div>
            ))}
          </div>
          <Brief event={event} rows={batch} simulated />
        </div>
      )}
    </section>
  );
}
