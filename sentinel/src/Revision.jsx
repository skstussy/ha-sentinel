import React, { useMemo, useState, useEffect } from "react";
import {
  Activity,
  ArrowUpRight,
  Database,
  Radio,
  ChevronRight,
  History,
} from "lucide-react";
import {
  day,
  utcDay,
  quotaCaps,
  levels,
  colors,
  severity,
} from "../shared.mjs";
import {
  providerStatus,
  advice,
  campaigns,
  historyMatrix,
  deviceContext,
} from "./revision.mjs";
import { Countdown, ProviderTests, ProviderStats } from "./Workbench";
import { Help } from "./Help";
import ipaddr from "ipaddr.js";
const when = (t) => (t ? new Date(t).toLocaleString() : "No record");
const size = (n) =>
  n < 1048576 ? Math.ceil(n / 1024) + " KB" : (n / 1048576).toFixed(1) + " MB";
const percentage = (a, b) => (b ? Math.round((100 * a) / b) + "%" : "—");
function services(state) {
  return Object.keys(quotaCaps).map((name) => {
    const usage = state.usage?.[name],
      h = state.providerHistory?.[name],
      on =
        name === "MaxMind"
          ? state.health["Database updates"] === "Daily checks enabled"
          : name === "CollecTor" || state.config.providers.includes(name);
    const status =
      on &&
      !usage?.disabled &&
      name === "CollecTor" &&
      !h?.lastGood &&
      !h?.consecutive &&
      !(usage?.until > state.now)
        ? state.config.archiveAuto
          ? "Automatic"
          : "On demand"
        : on &&
            !usage?.disabled &&
            !["CollecTor", "MaxMind"].includes(name) &&
            state.config.osintMode !== "active"
          ? "Passive"
          : providerStatus(usage, h, state.now, on);
    return { name, h, usage, status, on };
  });
}
function Availability({ history = [] }) {
  const bars = Array.from({ length: 7 }, (_, i) => {
    const hour = Math.floor(Date.now() / 3600000) - (6 - i) * 24;
    const events = history.filter((x) => x.hour > hour - 24 && x.hour <= hour);
    const hits = events.reduce((n, x) => n + x.ok, 0),
      failed = events.reduce((n, x) => n + x.failed, 0);
    return {
      hits,
      failed,
      n: hits + failed,
      label: i === 6 ? "Last 24h" : 6 - i + "d ago",
    };
  });
  return (
    <div className="revBars" aria-label="Seven days of lookup outcomes">
      {bars.map((b) => (
        <span
          key={b.label}
          title={
            b.label + " · " + b.hits + " succeeded, " + b.failed + " failed"
          }
          data-fail={!!b.failed}
        >
          <i
            style={{
              height: b.n ? Math.max(8, (b.hits / b.n) * 100) + "%" : "4%",
            }}
          />
          <small>{b.n ? percentage(b.hits, b.n) : "—"}</small>
        </span>
      ))}
    </div>
  );
}
export function Providers({ state, go, action }) {
  const [filter, set] = useState("All");
  const rows = services(state),
    shown = rows.filter(
      (x) =>
        filter === "All" ||
        (filter === "Enabled"
          ? x.status !== "Off"
          : filter === "Attention"
            ? ["Attention", "Backoff", "Cooldown"].includes(x.status)
            : x.status === "Off"),
    );
  return (
    <div className="stack2 revProviders">
      <section className="card opsCard stack2">
        <div className="opsHead">
          <h2>Provider health</h2>
          <button className="btn" onClick={() => go(9)}>
            Limits and configuration <ArrowUpRight size={16} />
          </button>
        </div>
        <p>
          Successful responses by rolling 24-hour period, oldest first. A dash
          means no recorded checks. Cached results do not test the network.
        </p>
        <small>
          GeoLite2 City and ASN use local files. See System Health for database
          dates and feed downloads. Backoff starts at 15 minutes after three
          consecutive service failures. Longer provider waits take precedence.
        </small>
        <ProviderTests action={action} disabled={state.demo} />
        <div className="workChips">
          {["All", "Enabled", "Attention", "Off"].map((n) => (
            <button key={n} aria-pressed={filter === n} onClick={() => set(n)}>
              {n}
            </button>
          ))}
          <Help topic="feeds" label="Explain cache and quotas" />
        </div>
      </section>
      {!shown.length && <p>No providers in this view.</p>}
      <div className="revGrid">
        {shown.map(({ name, h, usage: u, status, on }) => {
          const caps =
              u?.limits || state.config.quotas?.[name] || quotaCaps[name],
            t = state.activity?.totals?.[name];
          return (
            <section className="card opsCard stack2 revProvider" key={name}>
              <div className="opsHead">
                <h3>{name}</h3>
                <b className="revBadge" data-state={status}>
                  {status}
                </b>
              </div>
              <div className="revGauge">
                <div
                  style={{
                    "--ratio":
                      (caps.day
                        ? Math.min(100, (100 * (u?.used.day || 0)) / caps.day)
                        : 0) + "%",
                  }}
                >
                  <strong>{Math.max(0, caps.day - (u?.used.day || 0))}</strong>
                  <small>left · 24h</small>
                </div>
                <div>
                  <b>{t ? percentage(t.hits, t.hits + t.fresh) : "—"} cached</b>
                  <div className="ciTrack">
                    <i
                      style={{
                        width: t?.hits
                          ? percentage(t.hits, t.hits + t.fresh)
                          : "0%",
                      }}
                    />
                  </div>
                  <small>
                    {t?.hits || 0} cache hits · {t?.fresh || 0} fresh results
                  </small>
                  <small>{u?.requests || 0} requests this session</small>
                  <small>
                    {on
                      ? state.health[name] ||
                        (name === "CollecTor"
                          ? state.config.archiveAuto
                            ? "Automatic archives · month only"
                            : "Optional archive · month only"
                          : status === "Passive"
                            ? "Local cache only"
                            : "No checks yet")
                      : "Enable in Settings to use"}
                  </small>
                </div>
              </div>
              {h?.lastError && (
                <small>
                  Last error · {when(h.errorAt)} · {h.lastError}
                  <br />
                  {h.consecutive
                    ? advice[h.lastError]
                    : "Recovered since then."}
                </small>
              )}
              {h?.lastGood > 0 && (
                <small>Last success · {when(h.lastGood)}</small>
              )}
              {u?.until > state.now && (
                <small>
                  Next eligible · {when(u.until)} ·{" "}
                  <Countdown until={u.until} />
                </small>
              )}
              <Availability history={h?.hours} />
              {u && (
                <details>
                  <summary>Usage and response times</summary>
                  <ProviderStats
                    state={state}
                    name={name}
                    usage={u}
                    caps={caps}
                  />
                </details>
              )}
            </section>
          );
        })}
      </div>
    </div>
  );
}
export function Maintenance({ state, action }) {
  const h = state.health,
    s = state.storage,
    [busy, lock] = useState(false);
  async function run(name, msg) {
    if (!window.confirm(msg)) return;
    lock(true);
    try {
      await action(name, { confirmed: true });
    } finally {
      lock(false);
    }
  }
  return (
    <div className="revGrid">
      <section className="revInset">
        <h3>
          <Radio />
          Log forwarding
        </h3>
        {state.streamLog && (
          <details>
            <summary>{state.streamLog.uptime}% connected since startup</summary>
            <small>
              Since {when(state.streamLog.started)} · subscription time excludes
              downtime while Sentinel was stopped.
            </small>
            {state.streamLog.history.map((r, i) => (
              <div key={i}>
                {when(r.at)} · {r.status}
              </div>
            ))}
          </details>
        )}
        <b role="status">{h.logCheck || "No test this session"}</b>
        <small>Last marker · {when(h.logVerified)}</small>
        <p>
          Write one diagnostic warning to the HA system log and listen for it.
          No authentication attempt or change to the blocklist.
        </p>
        <button
          className="btn"
          disabled={
            !h.connected ||
            state.demo ||
            busy ||
            h.logCheck?.startsWith("Waiting")
          }
          onClick={() =>
            run(
              "verify-logs",
              "Write one harmless diagnostic warning in Home Assistant? It may trigger your own log automations.",
            )
          }
        >
          Verify forwarding
        </button>
      </section>
      {s && (
        <section className="revInset">
          <h3>
            <Database />
            Local database
          </h3>
          <b>
            {size(s.pages * s.pageBytes)} allocated ·{" "}
            {size(s.free * s.pageBytes)} reusable
          </b>
          <small>
            {s.retained} events · {s.cache} cached · {s.expired} expired
          </small>
          <p>
            Applies the saved {state.config.retention}-day retention policy and
            optimizes SQLite. Manual verdicts stay saved. Size excludes backups
            and temporary logs.
          </p>
          <button
            className="btn"
            disabled={busy || state.demo}
            onClick={() =>
              run(
                "storage-maintenance",
                "Delete expired records under the existing retention policy and optimize the database now? This cannot be undone without a backup.",
              )
            }
          >
            Run maintenance
          </button>
        </section>
      )}
    </div>
  );
}
export function VersionNotice({ state, go }) {
  const h = state.health;
  if (
    state.demo ||
    !state.config.companion ||
    !h.companionSeen ||
    state.now - h.companionSeen >= 120000 ||
    !h.companionVersion ||
    h.appVersion === h.companionVersion
  )
    return null;
  return (
    <div role="status" className="revNotice">
      <span>
        Versions differ · App {h.appVersion} · Companion {h.companionVersion}.
        Check Settings → Apps and HACS separately.
      </span>
      <button className="btn" onClick={() => go(14)}>
        Check versions
      </button>
    </div>
  );
}
export function ArchiveLookup({ ip, rows, ban, state, api }) {
  const dates = [
    ...new Set(
      [ban?.time, ...rows.map((e) => e.time)]
        .filter((t) => t && utcDay(t) <= utcDay(state.now - 2 * day))
        .map(utcDay),
    ),
  ];
  const [selected, pick] = useState(""),
    [result, set] = useState(null),
    [error, fail] = useState(""),
    [busy, lock] = useState(false),
    [seq, refresh] = useState(0);
  const date = dates.includes(selected) ? selected : dates[0],
    month = date?.slice(0, 7);
  const gate = state.usage?.CollecTor;
  const loading = ["Downloading", "Indexing"].includes(state.collector?.phase);
  useEffect(() => {
    if (
      !date ||
      state.demo ||
      !state.collector ||
      !ipaddr.isValid(ip) ||
      ipaddr.process(ip).range() !== "unicast"
    )
      return;
    let ignore = false;
    set(null);
    fail("");
    api("collector", { ip, date })
      .then((r) => {
        if (!ignore) set(r);
      })
      .catch((e) => {
        if (!ignore) fail(e.message);
      });
    return () => {
      ignore = true;
    };
  }, [date, ip, seq, state.collector?.phase, state.demo]);
  if (
    state.demo ||
    !date ||
    !state.collector ||
    !ipaddr.isValid(ip) ||
    ipaddr.process(ip).range() !== "unicast"
  )
    return null;
  async function download() {
    if (
      !window.confirm(
        "Request the public " +
          month +
          " Tor exit archive? Only the month is sent. The compressed file can be up to 32 MB.",
      )
    )
      return;
    lock(true);
    try {
      await api("collector", { ip, date, download: true, confirmed: true });
      refresh((x) => x + 1);
    } catch (e) {
      fail(e.message);
    } finally {
      lock(false);
    }
  }
  const r = result?.date === date ? result : null;
  return (
    <details className="revArchive">
      <summary>Historical Tor exit archive · local comparison</summary>
      <p>
        Tor CollecTor records observed exit addresses. A missing observation
        cannot exclude Tor use. Dates are UTC and refer to retained activity.
      </p>
      <select
        aria-label="Archive observation date"
        value={date}
        onChange={(e) => pick(e.target.value)}
      >
        {dates.map((d) => (
          <option key={d}>{d}</option>
        ))}
      </select>
      <div className="workAdvice">
        <History />
        <span>
          {r?.checked
            ? when(r.checked) + " · " + r.snapshots + " snapshots"
            : "No cached archive for this month"}
          <br />
          <b>
            {r?.match === true
              ? "Observed exit on this UTC day"
              : r?.match === false
                ? "No observed match · inconclusive"
                : loading && r?.current === r?.month && r?.month
                  ? "Pending · checking archive"
                  : r?.retry > state.now
                    ? "Unavailable · retry after " + when(r.retry)
                    : r?.checked
                      ? "Unavailable · day missing"
                      : state.config.archiveAuto
                        ? "Pending · subject to eligibility and quota"
                        : "No day coverage"}
          </b>
        </span>
      </div>
      {error && <small role="alert">{error}</small>}
      <small>
        Only the month goes to Tor. Up to six indexes for up to{" "}
        {Math.min(180, state.config.retention)} days. Quotas apply even on
        failure.
      </small>
      {loading || state.collector.current === month ? (
        <small role="status">
          {state.collector.current} · {state.collector.phase}
        </small>
      ) : null}
      <button
        className="btn"
        disabled={
          !r ||
          busy ||
          loading ||
          gate?.disabled ||
          gate?.until > state.now ||
          r.next > state.now
        }
        onClick={download}
      >
        Download {month} index
      </button>
      <small>
        {gate?.disabled
          ? "Paused in Settings"
          : Math.max(gate?.until || 0, r?.next || 0) > state.now
            ? "Eligible " + when(Math.max(gate?.until || 0, r?.next || 0))
            : "One on-demand download"}
      </small>
    </details>
  );
}
export function HistoryGrid({ series, banned, eventTime, hours, entries }) {
  const matrix = historyMatrix(
    series,
    banned || eventTime,
    Date.now(),
    hours,
    entries,
  );
  return (
    <div className="revInset">
      <h3>
        <History />
        Evidence comparison
      </h3>
      <div className="revMatrix">
        <b>Signal</b>
        <b>{banned ? "At ban" : "At event"}</b>
        <b>Previous</b>
        <b>Latest</b>
        {Object.entries({
          abuse: "Abuse",
          vpn: "VPN",
          tor: "Tor exit",
          lists: "Feeds",
        }).map(([id, label]) => (
          <React.Fragment key={id}>
            <b>{label}</b>
            {matrix.map((v, i) => (
              <span
                key={i + String(v[id])}
                data-changed={
                  i === 2 &&
                  !!v[id] &&
                  !!matrix[1][id] &&
                  matrix[1][id] !== v[id]
                }
              >
                {v[id] || "—"}
              </span>
            ))}
          </React.Fragment>
        ))}
      </div>
      <small>
        Only checks saved by the event time count in the first column. Previous
        uses each provider’s preceding check. A dash means no saved evidence.
        The VPN row compares provider observations. Current commercial lists and
        location cannot establish past use.
      </small>
    </div>
  );
}
export function CaseContext({ state, ip, rows, facts, ban, api }) {
  const c = deviceContext(state, ip, rows, facts),
    meta = state.files?.find((f) => f.ip === ip);
  const updates =
    state.updates?.filter((x) => x.ip === ip && x.at > (meta?.updated || 0)) ||
    [];
  return (
    <div className="revInset">
      {meta?.updated && (
        <b className="revBadge">
          {updates.length} recent signal changes since case update
        </b>
      )}
      {meta?.due > 0 && <small>Reminder · {when(meta.due)}</small>}
      <details>
        <summary>Could this be a known device?</summary>
        <p>
          Compared with other registered device addresses seen in forwarded logs
          over 90 days.
        </p>
        <div className="workPills">
          <span>{c.networks} on same ASN</span>
          <span>
            {c.operator ? "Provider name overlaps" : "No provider overlap"}
          </span>
          <span>
            {c.client ? "Client overlaps" : "No matching client recorded"}
          </span>
        </div>
        <p>
          Check the device’s own logs, timestamps and saved passwords. An ISP,
          VPN endpoint or client name can be shared. Confirm the source
          independently before requesting a manual unblock in Blocklist.
        </p>
      </details>
      <ArchiveLookup {...{ ip, rows, ban, state, api }} />
    </div>
  );
}
export function inBucket(r, b, now) {
  switch (b) {
    case "High":
      return r.high;
    case "Conflicts":
      return r.conflict;
    case "Review":
      return !["Resolved", "Legitimate"].includes(r.stage);
    case "Known":
      return r.known;
    case "Resolved":
      return ["Resolved", "Legitimate"].includes(r.stage);
    case "Pinned":
      return r.meta?.pinned;
    case "Due":
      return r.meta?.due > 0 && r.meta.due <= now;
    default:
      return true;
  }
}
export function Inbox({ data, filtered, bucket, setBucket, now, action }) {
  const [picked, choose] = useState([]),
    [busy, wait] = useState(false),
    [tag, write] = useState("");
  const visible = filtered.filter((r) => picked.includes(r.ip));
  async function apply(props) {
    if (!visible.length || busy) return;
    wait(true);
    try {
      if (
        await action("case-meta", {
          items: visible.map((r) => ({
            ip: r.ip,
            revision: r.meta?.revision || 0,
          })),
          ...props,
        })
      ) {
        choose([]);
        write("");
      }
    } finally {
      wait(false);
    }
  }
  return (
    <div className="revInbox">
      <div className="workChips">
        {[
          "All",
          "High",
          "Conflicts",
          "Review",
          "Known",
          "Resolved",
          "Pinned",
          "Due",
        ].map((b) => (
          <button
            key={b}
            aria-pressed={b === bucket}
            onClick={() => {
              setBucket(b);
              choose([]);
            }}
          >
            {b} · {data.filter((r) => inBucket(r, b, now)).length}
          </button>
        ))}
      </div>
      <small>
        Counts overlap. Conflicts include location and VPN disagreements. Search
        also finds tags.
      </small>
      <details>
        <summary>Organize cases · {visible.length} selected</summary>
        <div className="revPick">
          {filtered.slice(0, 100).map((r) => (
            <label key={r.ip}>
              <input
                type="checkbox"
                checked={picked.includes(r.ip)}
                onChange={(e) =>
                  choose(
                    e.target.checked
                      ? [...picked, r.ip]
                      : picked.filter((ip) => ip !== r.ip),
                  )
                }
              />
              {r.ip}
            </label>
          ))}
        </div>
        <button
          className="btn"
          onClick={() =>
            choose(
              visible.length ? [] : filtered.slice(0, 100).map((r) => r.ip),
            )
          }
        >
          {visible.length
            ? "Clear selection"
            : "Select first " + Math.min(100, filtered.length)}
        </button>
        <fieldset disabled={busy || !visible.length}>
          <div className="workChips">
            <button onClick={() => apply({ pin: true })}>Pin</button>
            <button onClick={() => apply({ pin: false })}>Unpin</button>
            {[1, 7, 30, 0].map((days) => (
              <button key={days} onClick={() => apply({ days })}>
                {days ? "Remind in " + days + "d" : "Clear reminder"}
              </button>
            ))}
            <input
              aria-label="Case tag"
              placeholder="Tag"
              value={tag}
              maxLength={28}
              onChange={(e) => write(e.target.value)}
            />
            <button disabled={!tag.trim()} onClick={() => apply({ tag })}>
              Add tag
            </button>
            <button
              disabled={!tag.trim()}
              onClick={() => apply({ tag, remove: true })}
            >
              Remove tag
            </button>
          </div>
        </fieldset>
        <small>
          Applies to selected matches only, up to 100. Reminders appear in Due
          while the case is retained. No changes to bans.
        </small>
      </details>
    </div>
  );
}
export function Pulse({ state, go, rows }) {
  const [expanded, toggle] = useState(false);
  const recent = state.all.filter((e) => e.time >= state.now - day),
    peak = recent.reduce((n, e) => Math.max(n, e.score || 0), 0);
  const providers = services(state).filter(
    (p) => p.status !== "Off" && p.status !== "Passive",
  );
  const issues = providers.filter((p) =>
    ["Attention", "Backoff"].includes(p.status),
  );
  const groups = useMemo(
    () => (expanded ? campaigns([...rows, ...state.all], state.threats) : []),
    [expanded, rows, state.all, state.threats],
  );
  const changes = state.updates || [],
    high = new Set([
      ...Object.entries(state.profiles || {})
        .filter(([, p]) => p.tier === "High")
        .map(([ip]) => ip),
      ...state.all.filter((e) => e.score >= 60).map((e) => e.ip),
    ]);
  const due =
    state.files?.filter((r) => r.due > 0 && r.due <= state.now).length || 0;
  const level = recent.length ? severity(peak) : "Quiet",
    tint = colors[levels.indexOf(level)] || "var(--line)";
  const distribution = levels.map(
    (l) => recent.filter((e) => severity(e.score) === l).length,
  );
  return (
    <section className="card opsCard stack2 revPulse">
      <div className="opsHead">
        <h2>Priority watch</h2>
        <button className="btn" onClick={() => go(18)}>
          Explore campaigns →
        </button>
      </div>
      <div className="revStrip">
        <button
          className="rxPeak"
          onClick={() => go(17)}
          title="Open response queue"
        >
          <svg viewBox="0 0 100 57" aria-hidden="true">
            <path d="M8 50A42 42 0 0 1 92 50" stroke="var(--line)" />
            <path
              d="M8 50A42 42 0 0 1 92 50"
              stroke={tint}
              pathLength="100"
              strokeDasharray={peak + " 100"}
            />
          </svg>
          <small>Peak score · 24h</small>
          <b>
            <Activity size={16} /> {level} · {peak}
          </b>
          <div className="revScale">
            <i style={{ width: peak + "%", background: tint }} />
          </div>
        </button>
        <button onClick={() => go(13, { bucket: "High" })}>
          <small>High priority</small>
          <b>{high.size} sources</b>
        </button>
        <button onClick={() => go(13, { bucket: "Due" })}>
          <small>Reminders</small>
          <b>{due} due</b>
        </button>
        <button onClick={() => go(16)}>
          <small>
            {providers.filter((p) => p.name !== "CollecTor").length} enabled
            services
          </small>
          <b>{issues.length} need attention</b>
        </button>
        <button aria-expanded={expanded} onClick={() => toggle(!expanded)}>
          <small>Investigation brief</small>
          <b>
            {changes.length} changes <ChevronRight size={15} />
          </b>
        </button>
      </div>
      {expanded && (
        <div className="revGrid">
          <div className="revInset">
            <h3>Failures by severity · 24h</h3>
            {levels.map((l, i) => (
              <button
                key={l}
                className="revLine"
                disabled={!distribution[i]}
                onClick={() =>
                  go(3, { level: l, a: state.now - day, b: state.now + 1 })
                }
              >
                <span>
                  {l} · {distribution[i]}
                </span>
                <div className="revScale">
                  <i
                    style={{
                      width:
                        (100 * distribution[i]) / (recent.length || 1) + "%",
                      background: colors[i],
                    }}
                  />
                </div>
              </button>
            ))}
          </div>
          <div className="revInset">
            <h3>Possible campaigns</h3>
            <small>
              Shared network and similar method, client or current list within
              an hour. These clues do not identify an attacker.
            </small>
            {!groups.length && <p>No matching groups.</p>}
            {groups.slice(0, 5).map((g, i) => (
              <button
                className="revLine"
                key={i}
                onClick={() => go(2, { replay: true, campaign: g })}
              >
                {g.ips.length} IPs · {[...g.networks].join(" / ")}
                <small>
                  {when(g.first)} · {[...g.clues].join(", ")}
                </small>
              </button>
            ))}
          </div>
          <div className="revInset">
            <h3>Recent signal changes</h3>
            {!changes.length && <small>No recent changes recorded.</small>}
            {changes.slice(0, 5).map((u, i) => (
              <button
                className="revLine"
                key={i}
                onClick={() => go(13, { sourceIp: u.ip })}
              >
                {u.name} · {u.label}
                <small>
                  {when(u.at)} · {u.from} → {u.to}
                </small>
              </button>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
