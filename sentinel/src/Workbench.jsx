import React, { useEffect, useState, useMemo, useRef } from "react";
import {
  Activity,
  ArrowRight,
  ChevronRight,
  CheckCircle2,
  ShieldCheck,
  BookOpen,
  Play,
  Pause,
  ArrowUpRight,
} from "lucide-react";
import {
  historicalTestIP,
  historicalTestDay,
  providerTestIP,
} from "../shared.mjs";
import { networkContext, decisionClues } from "./insights.mjs";

const date = (t) => (t ? new Date(t).toLocaleString() : "Unknown");
function waitText(time, now) {
  const secs = Math.max(0, Math.ceil((time - now) / 1000));
  if (!secs) return "Due now";
  if (secs < 60) return secs + "s";
  const mins = Math.floor(secs / 60);
  if (mins < 60) return mins + "m " + (secs % 60) + "s";
  if (mins < 1440) return Math.floor(mins / 60) + "h " + (mins % 60) + "m";
  return Math.floor(mins / 1440) + "d " + Math.floor((mins % 1440) / 60) + "h";
}
export function Countdown({ until }) {
  const [now, tick] = useState(Date.now);
  useEffect(() => {
    if (!until) return;
    const id = setInterval(() => tick(Date.now()), 1000);
    return () => clearInterval(id);
  }, [until]);
  return (
    <time title={date(until)}>
      {until ? waitText(until, now) : "No pending checks"}
    </time>
  );
}
const sum = (list, key) => list.reduce((n, r) => n + (r[key] || 0), 0);
export function Estimate({ items }) {
  if (!items?.length) return null;
  const hits = sum(items, "hits"),
    requests = sum(items, "requests");
  return (
    <div className="workEstimate">
      <b>
        {hits} reusable {hits === 1 ? "result" : "results"} · up to {requests}{" "}
        external {requests === 1 ? "request" : "requests"}
      </b>
      <small>
        {items
          .map(
            (x) =>
              x.name +
              " " +
              (x.paused
                ? "paused"
                : x.missing
                  ? "missing key"
                  : x.until
                    ? "cooldown"
                    : x.requests
                      ? x.requests
                      : x.hits
                        ? "cached"
                        : "local"),
          )
          .join(" · ")}
      </small>
      <small>
        Estimate at preview time. Shared files may serve several addresses.
        Expiry and provider responses can change the total.
      </small>
    </div>
  );
}
export function Preview({ api, ips, chosen }) {
  const [value, set] = useState(null);
  const key = JSON.stringify([ips, chosen]);
  useEffect(() => {
    set(null);
    if (!ips.length || !chosen.length) return;
    let ignore = false;
    const timer = setTimeout(
      () =>
        api("tools", { preview: true, ips, providers: chosen })
          .then((r) => {
            if (!ignore) set(r.estimate);
          })
          .catch(() => {
            if (!ignore) set(false);
          }),
      200,
    );
    return () => {
      ignore = true;
      clearTimeout(timer);
    };
  }, [key]);
  if (!ips.length || !chosen.length) return null;
  return value === false ? (
    <small>
      Preview unavailable. Allow for a cache miss on every selected source.
    </small>
  ) : value ? (
    <Estimate items={value} />
  ) : (
    <small>Checking local cache…</small>
  );
}

export function ProviderTests({ action, disabled }) {
  const [rows, set] = useState(null),
    [busy, lock] = useState(false),
    [results, add] = useState({});
  const stop = useRef(false);
  useEffect(
    () => () => {
      stop.current = true;
    },
    [],
  );
  async function preview() {
    lock(true);
    add({});
    try {
      const r = await action("preview-tests");
      set(Array.isArray(r) ? r : []);
    } finally {
      lock(false);
    }
  }
  async function run() {
    stop.current = false;
    lock(true);
    try {
      for (const r of rows) {
        if (stop.current) break;
        const status = r.paused
          ? "Paused"
          : r.missing
            ? "Missing key"
            : r.until && !r.hits
              ? "Waiting for quota"
              : (await action("test-provider", { provider: r.name }))?.status ||
                "Test failed";
        add((old) => ({ ...old, [r.name]: status }));
      }
    } finally {
      set(null);
      lock(false);
    }
  }
  return (
    <section className="workTests stack2">
      <div className="opsHead">
        <b>Provider diagnostics</b>
        <button
          type="button"
          className="btn"
          disabled={busy || disabled}
          onClick={preview}
        >
          Test all enabled providers
        </button>
      </div>
      {disabled && (
        <small>
          Save your provider choices first. Live monitoring is required.
        </small>
      )}
      {rows && !rows.length && (
        <small>No eligible providers in this mode.</small>
      )}
      {!!rows?.length && (
        <>
          <Estimate items={rows} />
          <small>
            Uses the public test address {providerTestIP} and Tor’s public relay
            example {historicalTestIP} on {historicalTestDay} UTC for
            ExoneraTor. No case data is sent. MaxMind uses a download access
            check. Tests create no login events.
          </small>
          <div className="opsHead">
            <button
              type="button"
              className="primary"
              disabled={busy || disabled}
              onClick={run}
            >
              Run provider tests
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                stop.current = true;
                set(null);
              }}
            >
              {busy ? "Stop after current test" : "Cancel"}
            </button>
          </div>
        </>
      )}
      <div role="status" className="workPills">
        {Object.entries(results).map(([name, r]) => (
          <span key={name}>
            {name} · {r}
          </span>
        ))}
      </div>
    </section>
  );
}
export function ProviderStats({ state, name, usage, caps }) {
  const t = state.activity?.totals?.[name],
    u = usage;
  return (
    <div className="workGauge">
      <div className="workPills">
        {["minute", "day", "week", "month"].map((k) => (
          <span key={k}>
            {k} · {u.used[k]}/{caps[k]}
            <meter
              aria-label={name + " " + k + " usage"}
              min={0}
              value={u.used[k]}
              max={caps[k] || 1}
            />
          </span>
        ))}
      </div>
      {t && (
        <small>
          Since tracking began ·{" "}
          {t.hits + t.fresh
            ? Math.round((100 * t.hits) / (t.hits + t.fresh)) +
              "% cache hit rate · "
            : ""}
          {t.hits} lookups avoided · {t.fresh} fresh · {t.failed} failed
          {t.fresh > 0 &&
            " · " +
              Math.round(t.elapsed / t.fresh) +
              " ms average · Last success " +
              date(t.lastOk)}
        </small>
      )}
      {u.until > 0 && (
        <b>
          Cooldown · <Countdown until={u.until} />
        </b>
      )}
    </div>
  );
}
export function ActivityPanel({ state, action, masked, go }) {
  const s = state.schedule,
    c = state.config;
  const [busy, set] = useState(false),
    [preview, show] = useState(false);
  const rows = s?.upcoming || [],
    runs = state.activity?.runs || [];
  if (!s) return null;

  async function submit(key, args = {}) {
    set(true);
    try {
      if (await action(key, { confirmed: true, ...args })) show(false);
    } finally {
      set(false);
    }
  }
  const checks = runs.filter((r) => !r.active);
  const last = checks[0];
  return (
    <section className="workActivity stack2">
      <div className="opsHead">
        <h3>
          <Activity />
          Investigation activity
        </h3>
        <span className="workState">
          {s.paused ? "Paused" : s.enabled.length ? "Scheduled" : "Off"}
        </span>
      </div>
      <div className="workTiles">
        <span>
          <small>Next eligible</small>
          <b>
            <Countdown until={s.next} />
          </b>
        </span>
        <span>
          <small>Scheduled IPs</small>
          <b>{s.addresses ?? 0}</b>
        </span>
        {["High", "Disputed", "Routine"].map((t) => (
          <span key={t}>
            <small>{t}</small>
            <b>
              {(t === "Disputed" ? s.disagreements : undefined) ??
                s.counts?.[t] ??
                0}
            </b>
          </span>
        ))}
        <span>
          <small>Last batch reuse</small>
          <b>
            {last?.hits + last?.fresh > 0
              ? Math.round((last.hits * 1000) / (last.hits + last.fresh)) / 10 +
                "%"
              : "—"}
          </b>
        </span>
      </div>
      <div className="opsHead">
        {c.reviewAuto && (
          <button
            className="btn"
            disabled={busy}
            onClick={() => submit("pause-reviews", { paused: !s.paused })}
          >
            {s.paused ? <Play /> : <Pause />}
            {s.paused ? "Resume reviews" : "Pause reviews"}
          </button>
        )}
        {s.enabled.length > 0 && (
          <button
            className="btn"
            disabled={busy || !s.total}
            onClick={async () => {
              set(true);
              try {
                show(preview ? false : await action("preview-reviews"));
              } finally {
                set(false);
              }
            }}
          >
            Review now
          </button>
        )}
        <button className="btn" onClick={() => go(9)}>
          Review settings <ArrowUpRight />
        </button>
      </div>
      {preview && s.enabled.length > 0 && (
        <div className="workEstimate">
          <b>
            Request up to {s.total} checks across current reviewed public bans?
          </b>
          <Estimate items={preview} />
          <p>
            {s.enabled.join(", ")} will use valid cache entries first. External
            services can receive the public addresses. Tor and X4BNet compare
            shared files. Requests expire after 24 hours and respect daily
            limits and cooldowns.
          </p>
          <button
            className="primary"
            disabled={busy}
            onClick={() => submit("review-now")}
          >
            Confirm scheduled review
          </button>{" "}
          <button className="btn" onClick={() => show(false)}>
            Cancel
          </button>
        </div>
      )}
      {s.recent && (
        <small>
          Last outcome per scheduled check in 24h · {s.recent.fresh} fresh ·{" "}
          {s.recent.cached} reused · {s.recent.other} other. Disputes can
          overlap high priority.
        </small>
      )}
      {s.lastSuccess > 0 && (
        <small>
          Last successful scheduled check for these sources ·{" "}
          {date(s.lastSuccess)}
        </small>
      )}
      {!masked && !!rows.length && (
        <details>
          <summary>
            Upcoming checks · {rows.length} of {s.total}
          </summary>
          <div className="workScroll">
            {rows.map((r) => (
              <button
                className="workLine"
                key={r.ip + r.provider}
                onClick={() => go(13, { sourceIp: r.ip })}
              >
                <span>
                  {r.ip}
                  <small>
                    {r.provider} · {r.tier}
                  </small>
                </span>
                <span>
                  {r.reason}
                  <small>{date(Math.max(state.now, r.next))}</small>
                </span>
                <ChevronRight />
              </button>
            ))}
          </div>
        </details>
      )}
      <details>
        <summary>
          Manual investigation history · {runs.length} recent batches
        </summary>
        <div className="workScroll">
          {!runs.length && (
            <small>
              Manual batches will appear here after your next investigation.
            </small>
          )}
          {runs.map((r) => (
            <div key={r.batch} className="workLine">
              <span>
                {date(r.started)}
                <small>
                  {r.sources} sources · {r.done}/{r.total} complete
                </small>
              </span>
              <span>
                {r.active
                  ? "Running"
                  : r.interrupted
                    ? "Interrupted"
                    : r.stopped
                      ? "Stopped"
                      : r.done < r.total
                        ? "Incomplete"
                        : "Finished"}
                <small>
                  {r.hits} cached · {r.fresh} fresh ·{" "}
                  {r.done - r.hits - r.fresh} other
                </small>
              </span>
            </div>
          ))}
        </div>
      </details>
    </section>
  );
}

export function Onboarding({ state, go, guide }) {
  const [step, move] = useState(guide.current.step || 0),
    [advanced, mode] = useState(!!guide.current.advanced);
  useEffect(() => {
    guide.current = { step, advanced };
  }, [step, advanced]);
  const [hidden, hide] = useState(() => {
    try {
      return localStorage.getItem("sentinel.guideDone") === "yes";
    } catch {
      return false;
    }
  });
  const c = state.config,
    h = state.health;
  const steps = [
    [
      "Connect Home Assistant",
      h.connected,
      "Check that System Health shows a connected stream and matching app and companion versions.",
      14,
    ],
    [
      "Verify log forwarding",
      h.lastDelivery,
      "Check the last forwarded failure. Silence alone cannot verify the logger. Never risk locking yourself out to create a test.",
      14,
    ],
    [
      "Choose data sources",
      advanced
        ? c.osintMode === "active" && c.providers.length
        : c.feeds?.length || c.providers.includes("GeoLite2"),
      advanced
        ? "Enable only providers you trust. Review cache lifetime and shared account limits before choosing Active OSINT."
        : "For basic monitoring keep Passive mode, use local GeoLite2 files and optionally download shared threat lists.",
      9,
    ],
    [
      "Review existing bans",
      state.bans?.items?.some((b) => b.review),
      "Import retained public bans from Blocklist to start investigating. If no bans exist, skip this step.",
      5,
    ],
    [
      "Plan follow-up",
      advanced ? c.reviewAuto : state.registry?.length,
      advanced
        ? "Choose a daily review budget and eligible providers. Confirm the next check in System Health."
        : "Add a device you recognise in Investigation Centre. Labels help you compare evidence and never grant access.",
      advanced ? 9 : 13,
    ],
  ];
  const [title, ok, body, page] = steps[step];
  if (state.demo || !h) return null;
  if (hidden)
    return (
      <button className="btn workReopen" onClick={() => hide(false)}>
        Setup guide
      </button>
    );
  return (
    <section className="card opsCard workStart">
      <div className="opsHead">
        <strong>
          <BookOpen />
          Setup guide · {steps.filter((x) => x[1]).length}/{steps.length}{" "}
          detected
        </strong>
        <div className="workToggle">
          {["Basic", "Advanced"].map((x, i) => (
            <button
              key={x}
              aria-pressed={advanced === !!i}
              onClick={() => mode(!!i)}
            >
              {x}
            </button>
          ))}
        </div>
        <button
          className="btn"
          onClick={() => {
            hide(true);
            try {
              localStorage.setItem("sentinel.guideDone", "yes");
            } catch {}
          }}
        >
          Dismiss guide
        </button>
      </div>
      <div className="workSteps">
        {steps.map(([name, done], i) => (
          <button
            key={name}
            aria-label={"Guide · " + name}
            aria-current={step === i ? "step" : undefined}
            data-done={!!done}
            onClick={() => move(i)}
          >
            {done ? <CheckCircle2 /> : i + 1}
          </button>
        ))}
      </div>
      <b>
        {title} · {ok ? "Detected" : "Check setup"}
      </b>
      <p>{body}</p>
      <div className="opsHead">
        <button className="btn" disabled={!step} onClick={() => move(step - 1)}>
          Back
        </button>
        <button className="btn" onClick={() => go(page)}>
          Open this step <ArrowUpRight />
        </button>
        <button
          className="primary"
          disabled={step === steps.length - 1}
          onClick={() => move(step + 1)}
        >
          Next step
        </button>
      </div>
    </section>
  );
}

export function Assessment({ state, ip, rows, facts, ban, loading }) {
  const [deep, set] = useState(false);
  const p = state.profiles?.[ip] || {},
    n = networkContext({ ...facts, org: p.org || facts.org }, p);
  const clues = useMemo(
    () =>
      decisionClues(state, ip, rows, ban, {
        ...facts,
        asn: p.asn || facts.asn,
      }),
    [state, ip, rows, ban, p.asn],
  );
  const flags = (state.threats?.[ip]?.hits || []).filter((h) => !h.stale);
  const high = p.tier === "High",
    eventRisk = rows.filter((e) => e.score >= 60).length;
  const abuse =
    p.abuseAt &&
    state.now - p.abuseAt <= state.config.staleHours * 3600000 &&
    p.abuse >= 75;
  const reasons = [
    [
      "Activity",
      eventRisk
        ? eventRisk + " higher-risk failures in loaded history."
        : rows.length
          ? rows.length + " retained failures in view."
          : "No failures loaded.",
      "A recorded ban alone does not identify the client or prove a successful login.",
    ],
    [
      "Reputation",
      [
        abuse ? "AbuseIPDB confidence " + p.abuse + "%" : "",
        ...flags.map((r) => r.operator || r.feed),
      ]
        .filter(Boolean)
        .join(" · ") ||
        "No current high abuse score or matching feed in the available data.",
      high
        ? "A fresh DROP match, IPsum score of at least three or abuse confidence of at least 75 raises review priority."
        : "Missing results do not establish safety. Shared lists may overlap.",
    ],
    [
      "Network",
      [n.operator, ...n.tags, p.rows?.length ? p.label : ""]
        .filter(Boolean)
        .join(" · ") || "Network type unknown.",
      p.reason || "Network ownership and identity are separate questions.",
    ],
    [
      "Local history",
      clues.near +
        " forwarded logs within 15 minutes of the ban. " +
        (clues.linked
          ? "The saved client signature matches."
          : clues.mismatch
            ? "The saved client signature differs."
            : clues.registered
              ? "A device label matches the IP only."
              : "No matching device label."),
      [
        clues.peer ? "A known address had the same client and ASN." : "",
        clues.recurring
          ? "Repeated token or socket failures could indicate old credentials."
          : "",
        "Addresses can rotate and clients can share a signature.",
      ]
        .filter(Boolean)
        .join(" "),
    ],
  ];
  const title =
    high || eventRisk
      ? "Prioritise this review"
      : p.disputed
        ? "Resolve conflicting VPN reports"
        : clues.linked || clues.peer
          ? "Check a possible device match"
          : "Identity unconfirmed";
  return (
    <section className="workAssessment stack2">
      <div className="opsHead">
        <b>
          <ShieldCheck />
          Local assessment
        </b>
        <div className="workToggle">
          {["Plain English", "Advanced evidence"].map((x, i) => (
            <button
              key={x}
              aria-pressed={deep === !!i}
              onClick={() => set(!!i)}
            >
              {x}
            </button>
          ))}
        </div>
      </div>
      {loading ? (
        <div
          className="workSkeleton"
          role="status"
          aria-label="Reading history"
        >
          <i />
          <i />
        </div>
      ) : (
        <>
          <strong>{title}</strong>
          <p>
            {high ? reasons[1][1] + ". " : ""}
            {reasons[0][1]}{" "}
            {p.disputed
              ? "Current providers disagree about VPN use. "
              : n.tags.length
                ? "Network signals include " + n.tags.join(", ") + ". "
                : ""}
            {clues.linked
              ? "The saved client signature appears near the ban. "
              : ""}
            These checks cannot identify who attempted to sign in.
          </p>
          <div className="workAdvice">
            <ArrowRight />
            <span>
              <b>What should I do next?</b>
              <br />
              {clues.recurring
                ? "Check saved credentials on the affected client and verify the timing. "
                : p.disputed
                  ? "Compare the dates and detection methods below. VPN use alone does not imply abuse. "
                  : high || eventRisk
                    ? "Review recent login activity and confirm the source independently before changing access. "
                    : "Compare the time and client with your own device history before changing access."}
            </span>
          </div>
          <details open={deep}>
            <summary>Why am I seeing this?</summary>
            {reasons.map(([name, observed, meaning]) => (
              <div key={name} className="workReason">
                <b>{name}</b>
                <span>
                  {observed}
                  <small>{meaning}</small>
                </span>
              </div>
            ))}
            {deep && (
              <>
                <small>
                  {clues.logs} forwarded logs ·{" "}
                  {p.evidence?.join(", ") || "No saved provider dates"}
                </small>
                {clues.clients.map(([a, c]) => (
                  <small key={a}>
                    {c} × {a}
                  </small>
                ))}
              </>
            )}
          </details>
          <details>
            <summary>Before considering an unban</summary>
            {[
              "I verified the device and time independently",
              "I checked the network and client history for contradictions",
              "I corrected any stored credentials and checked for continued failures",
            ].map((x) => (
              <label key={x}>
                <input type="checkbox" /> {x}
              </label>
            ))}
            <small>
              Private checklist for this view only. No access rules change.
            </small>
          </details>
        </>
      )}
    </section>
  );
}

export function CompareCases({ current, other, choose, items }) {
  const second = items.find((r) => r.ip === other);
  if (!current) return null;
  return (
    <div className="workCompare">
      <select
        aria-label="Compare with another source"
        value={second?.ip || ""}
        onChange={(e) => choose(e.target.value)}
      >
        <option value="">Compare with another source…</option>
        {items
          .filter((r) => r.ip !== current.ip)
          .map((r) => (
            <option key={r.ip}>{r.ip}</option>
          ))}
      </select>
      {second && second.ip !== current.ip && (
        <div>
          {[current, second].map(({ ip, cc, asn, org, p, n, stage, high }) => (
            <section key={ip}>
              <b>{ip}</b>
              <small>
                {stage} · {high ? "High priority" : p.tier || "Unassessed"}
              </small>
              <span>
                {cc || "Unknown region"} · {asn ? "AS" + asn : "No ASN"}
              </span>
              <small>{org || "Unknown operator"}</small>
              <span>{p.label || "VPN unknown"}</span>
              <small>{n.tags.join(" · ") || "No network tags"}</small>
              <span>Abuse · {p.abuse == null ? "Unknown" : p.abuse + "%"}</span>
              <small>{date(p.abuseAt)}</small>
            </section>
          ))}
        </div>
      )}
    </div>
  );
}
