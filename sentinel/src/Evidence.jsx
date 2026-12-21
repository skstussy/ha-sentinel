import { Help } from "./Help";
import React, { useMemo, useState, useEffect } from "react";
import {
  Activity,
  Network,
  Play,
  Pause,
  ShieldCheck,
  ScanLine,
  Radio,
  History,
  ArrowRight,
  CalendarClock,
  ChevronRight,
} from "lucide-react";
import { prefix, banRecords } from "./insights.mjs";
import {
  reviewProviders,
  reviewDefaults,
  day,
  vpnProfile,
} from "../shared.mjs";

const date = (t) =>
  typeof t === "string" && /^\d{4}-\d\d-\d\d$/.test(t)
    ? t
    : t
      ? new Date(t).toLocaleString()
      : "Time unknown";
export function ReviewSettings({ config, change, demo }) {
  const c = { ...reviewDefaults, ...config };
  const enabled = c.reviewServices.filter((n) => c.providers.includes(n));
  const duration = (h) =>
    h % 24 === 0 ? h / 24 + (h === 24 ? " day" : " days") : h + " hours";
  const toggle = (key, title) => (
    <label>
      <input
        type="checkbox"
        disabled={demo}
        checked={c[key]}
        onChange={(e) => change(key, e.target.checked)}
      />
      {title}
    </label>
  );
  return (
    <section className="stack2 reviewSettings">
      <h3>
        <CalendarClock size={18} /> Scheduled ban reviews
      </h3>
      {toggle("reviewAuto", "Automatically recheck reviewed public bans")}
      <small>
        Requires Active mode and enabled providers. Select which services may be
        used below. AbuseIPDB, ProxyCheck and ipapi.is receive the address. Tor
        and X4BNet compare locally. RDAP sends the IP to its registry. Reverse
        DNS asks the resolver for names and verifies their addresses. Trusted
        and protected sources are skipped. Checks share the cache and all
        provider limits.
      </small>
      <div className="feedOptions">
        {reviewProviders.map((name) => (
          <label key={name}>
            <input
              type="checkbox"
              disabled={
                demo ||
                (!c.providers.includes(name) &&
                  !c.reviewServices.includes(name))
              }
              checked={c.reviewServices.includes(name)}
              onChange={(e) =>
                change(
                  "reviewServices",
                  e.target.checked
                    ? [...c.reviewServices, name]
                    : c.reviewServices.filter((n) => n !== name),
                )
              }
            />
            {name}
            {!c.providers.includes(name) ? " · off" : ""}
          </label>
        ))}
      </div>
      <div className="feedOptions">
        {Object.entries({
          reviewHigh: "High risk · hours",
          reviewDisputed: "VPN disputed · hours",
          reviewRoutine: "Routine · hours",
          reviewDaily: "Addresses per 24h",
        }).map(([key, title]) => (
          <label key={key}>
            {title}
            <input
              type="number"
              required
              disabled={demo}
              min={key === "reviewDaily" ? 1 : 24}
              max={key === "reviewDaily" ? 100 : 720}
              value={c[key] || ""}
              onChange={(e) => change(key, +e.target.value)}
            />
          </label>
        ))}
      </div>
      <div className="scheduleExplain">
        <div>
          <b>
            {!c.reviewAuto
              ? "Automatic reviews are off"
              : c.osintMode !== "active"
                ? "Waiting for Active OSINT"
                : !enabled.length
                  ? "Select at least one enabled service"
                  : enabled.length +
                    " selected services · up to " +
                    c.reviewDaily +
                    " addresses per day"}
          </b>
          <small>
            High priority every {duration(c.reviewHigh)}, disputed every{" "}
            {duration(c.reviewDisputed)}, routine every{" "}
            {duration(c.reviewRoutine)}. High priority takes precedence.
          </small>
        </div>
        <Help topic="schedule" label="How scheduling works" />
      </div>
      {toggle(
        "reviewAdaptive",
        "Adapt high and disputed reviews to evidence freshness",
      )}
      <small>
        When enabled, these reviews can run at the stale threshold if earlier
        than the selected interval, with a 24-hour minimum. Existing deadlines,
        budgets and cooldowns still apply.
      </small>
      {toggle("reviewAlerts", "Notify when reviewed ban evidence changes")}
      <small>
        Uses your notification channels and quiet hours. Messages omit
        addresses. Reviews never change access.
      </small>
    </section>
  );
}

export function Schedule({ state }) {
  const s = state.schedule;
  if (!s) return null;
  return (
    <section className="evSchedule">
      <CalendarClock />
      <div>
        <b>
          Scheduled ban reviews ·{" "}
          {s.paused
            ? "Paused"
            : s.enabled.length
              ? "Active"
              : state.config.reviewAuto
                ? "Waiting for Active mode and selected providers"
                : "Off"}
        </b>
        <small>
          {s.used} of {state.config.reviewDaily} addresses reviewed
          automatically in the past 24 hours
        </small>
        <small>
          {s.total > 0 && (
            <>
              {s.ready} of {s.total} provider checks due now ·{" "}
            </>
          )}
          {s.next
            ? "Next eligible " + date(Math.max(state.now, s.next))
            : "No checks pending"}
        </small>
        {s.enabled.length > 0 && (
          <small>
            {s.total === 0
              ? "No eligible checks. Review public bans and check provider limits."
              : s.ready
                ? "Checks are queued. Each provider’s limits still apply."
                : "Nothing is due yet. Recent checks count toward the schedule."}{" "}
            Review now shares the schedule budget. IP Tools uses provider quotas
            independently of this address budget.
          </small>
        )}
        <Help topic="schedule" label="Explain review timing" />
        {!!s.last.length && (
          <small>
            Latest outcomes ·{" "}
            {s.last.map((j) => j.provider + " " + j.status).join(" · ")}
          </small>
        )}
      </div>
    </section>
  );
}

export function Spark({ events, now }) {
  const bins = Array(24).fill(0);
  for (const e of events) {
    const i = 23 - Math.floor((now - e.time) / 3600000);
    if (i >= 0 && i < 24) bins[i]++;
  }
  const peak = Math.max(1, ...bins);
  return (
    <svg
      className="evSpark"
      viewBox="0 0 96 24"
      aria-label="Failures by hour over the last day"
      role="img"
    >
      {bins.map((n, i) => (
        <rect
          key={i}
          x={4 * i}
          y={24 - Math.max(2, (23 * n) / peak)}
          width="2.8"
          height={Math.max(2, (23 * n) / peak)}
          rx="1.2"
          opacity={n ? 1 : 0.2}
        >
          <title>
            {23 - i}h ago · {n} failures
          </title>
        </rect>
      ))}
    </svg>
  );
}

export function Changes({ state, go }) {
  const updated = state.updates || [],
    disputed = Object.entries(state.profiles || {}).filter(
      ([, p]) => p.disputed,
    );
  if (!updated.length && !disputed.length) return null;
  return (
    <div className="evChanges">
      {disputed.length > 0 && (
        <button
          className="evDispute"
          onClick={() => go(13, { sourceIp: disputed[0][0], vpn: true })}
        >
          <ScanLine size={17} />
          {disputed.length} VPN {disputed.length === 1 ? "dispute" : "disputes"}
          <ChevronRight size={15} />
        </button>
      )}
      {!!updated.length && (
        <details>
          <summary>
            What’s changed · {updated.length}
            {updated.length === 200 ? "+" : ""}{" "}
            <span>
              {updated[0].label} · {updated[0].name}
            </span>
          </summary>
          <div>
            {updated.map((u, i) => (
              <button key={i} onClick={() => go(13, { sourceIp: u.ip })}>
                <span>
                  {u.ip}
                  <small>{date(u.at)}</small>
                </span>
                <span>
                  {u.name} · {u.label}
                  <small>
                    {u.from} → {u.to}
                  </small>
                </span>
                <ArrowRight size={15} />
              </button>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

export function Guide({ state, ip, banned, rows }) {
  const profile = state.profiles?.[ip],
    feed = state.threats?.[ip];
  const nearby = (rows || state.all).filter(
    (e) =>
      e.ip === ip &&
      e.source === "Home Assistant log" &&
      banned &&
      Math.abs(e.time - banned) <= 900000,
  );
  const device = state.registry?.find(
    (d) => d.kind === "Device" && d.target === ip && d.agent,
  );
  const match =
    device &&
    nearby.some((e) => e.agent?.toLowerCase() === device.agent.toLowerCase());
  const high =
    profile?.tier === "High" ||
    feed?.hits?.some((h) => !h.stale && h.feed === "DROP");
  return (
    <div className="evGuide">
      <ShieldCheck size={19} />
      <div>
        <b>
          {high
            ? "Review elevated abuse evidence first"
            : match
              ? "Possible known client"
              : "Ownership unconfirmed"}
        </b>
        <small>
          {banned
            ? nearby.length + " forwarded failures within 15 min of the ban. "
            : "Ban time unavailable. "}
          {match
            ? "A registered address and client family match. Verify the device and fix saved credentials. "
            : device
              ? "Registered IP only. Check client and session history. "
              : "Compare the address and time with a session you recognise. "}
          {high
            ? "Keep the ban while you investigate. "
            : "Only consider lifting the ban after independent confirmation. "}
          Shared networks and VPN signals cannot establish identity.
        </small>
      </div>
    </div>
  );
}

function Radar({ profile: p }) {
  const rows = p.rows.slice(0, 12);
  return (
    <svg viewBox="0 0 200 200" className="evRadar" aria-hidden="true">
      {[36, 57, 79, 93].map((r) => (
        <circle
          key={r}
          cx="100"
          cy="100"
          r={r}
          fill="none"
          stroke="currentColor"
          strokeOpacity={r === 79 ? 0.54 : 0.26}
          strokeDasharray={r === 93 ? "1 5" : undefined}
        />
      ))}
      <path
        stroke="currentColor"
        opacity=".25"
        d="M100 9V191 M9 100H191 M36 36L164 164M36 164L164 36"
      />
      <g className="evSweep">
        <path
          d="M100 100V21A79 79 0 0 1 168 60Z"
          fill="currentColor"
          opacity=".12"
        />
        <path d="M100 100L168 60" stroke="currentColor" />
      </g>
      {rows.map((r, i) => {
        const a = i * 2.4 + 0.45,
          dist = 44 + (i % 3) * 16,
          x = 100 + Math.cos(a) * dist,
          y = 100 + Math.sin(a) * dist;
        return (
          <g
            key={r.name}
            fill={
              r.stale || !r.vote
                ? "var(--subtle)"
                : r.vote > 0
                  ? "var(--accent)"
                  : "#f6a545"
            }
          >
            <circle cx={x} cy={y} r="9" opacity=".22" />
            <circle cx={x} cy={y} r="4" />
          </g>
        );
      })}
      <circle
        cx="100"
        cy="100"
        r="27"
        fill="var(--card)"
        stroke="currentColor"
      />
      <text
        x="100"
        y="107"
        textAnchor="middle"
        fontSize="21"
        fontWeight="700"
        fill="var(--ink)"
      >
        {p.positive}
      </text>
    </svg>
  );
}

function Coverage({ state, threat }) {
  const files =
    state?.feedHealth?.files?.filter((f) => f.feed === "Commercial") || [];
  if (!files.length || !threat?.complete) return null;
  const current = files.filter((f) => f.usable && !f.stale);
  const matches = threat.hits.filter(
    (h) => h.feed === "Commercial" && !h.stale,
  );
  return (
    <div className="caseCoverage">
      <div>
        <b>
          Commercial VPN lists · {current.length}/{files.length} current
        </b>
        <small>
          {!current.length
            ? "Waiting for up-to-date files."
            : matches.length
              ? "Listed by " +
                matches.map((h) => h.operator).join(", ") +
                ". Server membership alone cannot prove exit use."
              : "No match in current files. These lists cover only some VPN servers."}
        </small>
      </div>
      <Help topic="feeds" label="About local lists" />
    </div>
  );
}

export function Signals({ profile: p, compact = false, state, threat }) {
  if (!p) return null;
  return (
    <div className="evSignals" data-alert={p.disputed}>
      <div className="evHero">
        <div>
          <small>
            <Radio size={15} /> VPN ASSESSMENT
          </small>
          <h3>{p.label}</h3>
          {p.assessment && (
            <>
              <b className="rxChip" data-level={p.disputed ? "Medium" : ""}>
                {p.assessment.balance}
              </b>
              <p>
                {p.assessment.kind} · support {p.assessment.yes} / against{" "}
                {p.assessment.no}
              </p>
              {!compact && <p>{p.assessment.explanation}</p>}
              {!compact && (
                <details>
                  <summary>How evidence is weighted</summary>Recent exit
                  activity gets four points, a provider verdict two and shared
                  infrastructure lists one in total. Older signals in the second
                  half of the freshness window count half. Stale signals and
                  list misses carry no weight. A private tunnel candidate needs
                  hosting and two current provider flags, with no named service,
                  opposing result, inventory match or competing relay signal.
                  Neither a score nor a listed network proves how this
                  connection was made.
                </details>
              )}
            </>
          )}
          <p>
            {p.disputed
              ? p.rows
                  .filter((r) => r.vote === 1 && !r.stale)
                  .map((r) => r.name)
                  .join(", ") +
                " flagged a VPN. " +
                p.rows
                  .filter((r) => r.vote === -1 && !r.stale)
                  .map((r) => r.name)
                  .join(", ") +
                " returned a negative. The connection remains unverified."
              : p.reason}
          </p>
          <small>
            {p.positive} positive · {p.negative} negative · {p.families}{" "}
            supporting evidence {p.families === 1 ? "type" : "types"}
            {!compact && (
              <span>
                {" "}
                · Server and range lists count as one type. Stale signals do not
                vote.
              </span>
            )}
          </small>
        </div>
        {!compact && <Radar profile={p} />}
      </div>
      {!compact && (
        <div className="caseCoverage">
          <div>
            <b>How to read the radar</b>
            <small>
              The centre counts current positive signals. Grey dots represent
              neutral or stale results.
            </small>
          </div>
          <Help topic="vpn" label="Explain VPN results" />
        </div>
      )}
      {!compact &&
        p.rows.map((r) => (
          <div className="evRow" key={r.name}>
            <i data-vote={r.stale ? 0 : r.vote} />
            <div>
              <b>{r.name}</b>
              {r.service && r.name !== r.service ? " · " + r.service : ""}
              <small>
                {date(r.at)}
                {r.at > 0 &&
                  " · " +
                    Math.max(0, Math.floor((state.now - r.at) / 3600000)) +
                    "h old"}
                {r.recent
                  ? " · Recent exit"
                  : r.infra
                    ? " · Infrastructure range"
                    : r.vote
                      ? " · Direct signal"
                      : " · Context only"}
                {r.stale ? " · Stale or undated" : ""}
              </small>
            </div>
            <div>
              {r.detail}
              {r.detail === "No range match" && (
                <small>Outside this list · no vote</small>
              )}
              {r.detail === "Explicit negative" && (
                <small>Provider explicitly reported no VPN</small>
              )}
              {r.seen && <small>Last seen {date(r.seen)}</small>}
              {(r.from || r.until) && (
                <small>
                  General detection · {date(r.from)} – {date(r.until)}. These
                  dates can include other services.
                </small>
              )}
              {r.confidence != null && (
                <small>
                  Detection confidence · {r.confidence}/100 · provider scale,
                  not VPN probability
                </small>
              )}
              {r.source && <small>{r.source}</small>}
              {(r.devices != null || r.subnet != null) && (
                <small>
                  Device estimates · address {r.devices ?? "unknown"} · subnet{" "}
                  {r.subnet ?? "unknown"}
                </small>
              )}
              {(r.logins != null || r.registrations != null) && (
                <small>
                  Provider activity · login {r.logins ?? "unknown"} ·
                  registration {r.registrations ?? "unknown"} · separate from HA
                </small>
              )}
              {r.withdrawal && (
                <small>
                  Anonymous listing withdrawn · {date(r.withdrawal)}
                </small>
              )}
              {r.other && <small>Other operators · {r.other}</small>}
              {r.services && <small>Operator services · {r.services}</small>}
            </div>
          </div>
        ))}
      {!compact && <Coverage state={state} threat={threat} />}
    </div>
  );
}

export function ToolSignals({ r, state }) {
  return (
    <Signals
      state={state}
      threat={r.threat}
      profile={vpnProfile(
        r.observations,
        r.threat,
        state.now,
        state.config.staleHours,
      )}
    />
  );
}

import { HistoryGrid } from "./Revision.jsx";
function Checks({
  series,
  banned,
  history,
  eventTime,
  api,
  ip,
  hours,
  revision,
}) {
  const [entries, load] = useState([]),
    [delta, changes] = useState(false);
  const [failed, error] = useState(false);
  useEffect(() => {
    let ignore = false;
    api("listings?ip=" + encodeURIComponent(ip))
      .then((r) => {
        if (!ignore && Array.isArray(r)) load(r);
      })
      .catch(() => {
        if (!ignore) error(true);
      });
    return () => {
      ignore = true;
    };
  }, [ip, revision, series[0]?.at]);

  const list = useMemo(() => {
    const last = new Map(),
      observed = {},
      listings = new Set();
    let previous;
    return [
      ...series,
      ...entries
        .slice()
        .reverse()
        .map((r) => {
          const known = listings.has(r.source);
          listings.add(r.source);
          return {
            at: r.at,
            name: r.source,
            label: r.score
              ? (known
                  ? "Listing observed · "
                  : "First retained local listing · ") + r.score
              : "No longer listed",
          };
        }),
      ...(eventTime
        ? [
            {
              at: eventTime,
              name: "Latest failure",
              label: "Recorded event time",
            },
          ]
        : []),
      ...(banned
        ? [{ at: banned, name: "HA ban", label: "Recorded ban time" }]
        : []),
      ...(history?.hits || []).map((h) => ({
        at: h.at,
        name: h.operator,
        label: "Listed in the preceding local snapshot",
      })),
    ]
      .sort((a, b) => a.at - b.at)
      .map((r) => {
        if (r.vpn == null) return r;
        observed[r.name] = r;
        const verdict = vpnProfile(observed, {}, r.at, hours).label;
        const transition =
          previous && previous !== verdict
            ? previous + " → " + verdict
            : verdict;
        const changed = !!previous && previous !== verdict;
        previous = verdict;
        return { ...r, transition, changed };
      })
      .filter((r) => {
        if (!delta) return true;
        const prior = last.get(r.name);
        last.set(r.name, r);
        return (
          !prior ||
          r.changed ||
          prior.label !== r.label ||
          prior.reports !== r.reports
        );
      });
  }, [series, banned, history, eventTime, entries, delta, hours]);
  const [pos, seek] = useState(null),
    [running, play] = useState(false);
  const index = Math.min(pos ?? list.length - 1, list.length - 1);
  useEffect(() => {
    if (!running) return;
    if (index >= list.length - 1) {
      play(false);
      return;
    }
    const id = setTimeout(() => seek(index + 1), 1450);
    return () => clearTimeout(id);
  }, [index, running, list.length]);
  if (list.length === 0) return null;
  const row = list[index];
  return (
    <>
      <HistoryGrid {...{ series, banned, eventTime, hours, entries }} />
      <div className="evChecks">
        <div>
          <History size={16} /> Evidence replay · {index + 1}/{list.length}
          <Help
            topic="replay"
            label="How replay works"
            first="Evidence checkpoint"
          />
          {list.length > 1 && (
            <button
              className="btn"
              onClick={() => {
                if (index === list.length - 1) seek(0);
                play(!running);
              }}
            >
              {running ? <Pause size={14} /> : <Play size={14} />}
              {running ? "Pause checks" : "Play checks"}
            </button>
          )}
        </div>
        {list.length > 1 && (
          <input
            aria-label="Evidence checkpoint"
            type="range"
            min="0"
            max={list.length - 1}
            value={index}
            onChange={(e) => {
              play(false);
              seek(+e.target.value);
            }}
          />
        )}
        {failed && <small>Listing history unavailable</small>}
        {list.length > 1 && (
          <div className="workMarkers" aria-hidden="true">
            {list.map((v, i) =>
              i === index || i % Math.ceil(list.length / 100) === 0 ? (
                <i
                  key={i}
                  data-now={i === index}
                  style={{ left: (i * 100) / (list.length - 1) + "%" }}
                />
              ) : null,
            )}
          </div>
        )}
        <button
          className="btn"
          aria-pressed={delta}
          onClick={() => {
            changes(!delta);
            play(false);
            seek(null);
          }}
        >
          Changes only
        </button>
        <div key={index} className="evFrame">
          <b>{row.name}</b>
          <span>{row.label || "Provider check"}</span>
          {row.transition && (
            <small>Provider evidence at this check · {row.transition}</small>
          )}
          <small>{date(row.at)}</small>
        </div>
        {(banned || eventTime) && (
          <small>
            {banned ? "At ban time" : "At the latest failure"} ·{" "}
            {history?.coverage
              ? history.coverage +
                " commercial lists available · " +
                (history.hits.map((x) => x.operator).join(", ") ||
                  "No server match")
              : "No preceding commercial snapshot available."}{" "}
            Later checks describe later evidence.
          </small>
        )}
      </div>
    </>
  );
}

function Links({ state, ip, select }) {
  const groups = useMemo(() => {
    const index = new Map();
    function add(address, key, value) {
      if (!value || value === "Unknown") return;
      const label = key + " · " + value;
      if (!index.has(label)) index.set(label, new Set());
      index.get(label).add(address);
    }
    const seen = new Set();
    for (const e of [...banRecords(state.bans), ...state.all, { ip }]) {
      if (!seen.has(e.ip)) {
        seen.add(e.ip);
        add(e.ip, "Prefix", prefix(e.ip));
        for (const r of state.profiles?.[e.ip]?.rows || [])
          if (!r.stale && r.vote === 1) add(e.ip, "VPN", r.service);
        for (const h of state.threats?.[e.ip]?.hits || [])
          if (!h.stale) add(e.ip, "List", h.operator || h.feed);
      }
      add(e.ip, "ASN", e.asn);
      add(e.ip, "Country", e.cc);
      add(e.ip, "Client", e.agent);
      add(e.ip, "Method", e.method);
    }
    return [...index]
      .filter(([, s]) => s.has(ip) && s.size > 1)
      .sort((a, b) => a[1].size - b[1].size);
  }, [state, ip]);
  const [show, set] = useState("");
  const active = groups.find(([k]) => k === show) || groups[0];
  if (!active) return null;
  const targets = [...active[1]].filter((x) => x !== ip);
  return (
    <section className="evLinks">
      <h3>
        <Network size={17} /> Network relationships{" "}
        <Help topic="network" label="Explain connections" />
      </h3>
      <small>
        Shared attributes can link unrelated people. Select a branch to explore.
      </small>
      <div className="evBranches">
        <b>{ip}</b>
        <div>
          {groups.map(([name, s]) => (
            <button
              key={name}
              onClick={() => set(name)}
              aria-pressed={name === active[0]}
            >
              {name} <strong>{s.size - 1}</strong>
            </button>
          ))}
        </div>
        <div>
          {targets.slice(0, 24).map((x) => (
            <button key={x} onClick={() => select(x)}>
              {x} <ChevronRight size={14} />
            </button>
          ))}
          {targets.length > 24 && <small>Showing 24 of {targets.length}</small>}
        </div>
      </div>
    </section>
  );
}

export function CaseEvidence({
  state,
  ip,
  rows,
  facts,
  ban,
  series,
  select,
  api,
}) {
  const p = state.profiles?.[ip];
  const abuse = p?.abuse ?? facts.abuse;
  const changes = state.updates?.filter((u) => u.ip === ip) || [];
  const active =
    state.threats?.[ip]?.hits?.filter(
      (h) => !h.stale && h.feed !== "Commercial",
    ) || [];
  const repeated = rows.filter((e) => e.time > state.now - day).length;
  const note =
    p?.tier === "High"
      ? "Review the latest high-risk listing or abuse score before changing access."
      : repeated >= 3
        ? "Compare the repeated failures with the client’s saved credentials and recent sessions."
        : p?.disputed
          ? "Check the provider timestamps and listed service before attributing this connection to a VPN."
          : null;
  return (
    <div className="evCase stack2">
      <div className="evIdentity">
        <Activity />
        <strong>
          {facts.org || facts.isp || "Source overview"}{" "}
          {facts.asn ? " · AS" + facts.asn : ""}
        </strong>
        <span title={date(p?.abuseAt)}>
          AbuseIPDB · {abuse == null ? "Unknown" : abuse + "%"}
          {p?.abuseAt &&
          state.now - p.abuseAt > state.config.staleHours * 3600000
            ? " · Stale"
            : ""}
        </span>
      </div>
      <Signals profile={p} state={state} threat={state.threats?.[ip]} />
      {abuse != null && (
        <small>
          AbuseIPDB measures reported abuse of an address. It cannot identify
          who made this login attempt.
        </small>
      )}
      {(note || changes.length > 0 || active.length > 0) && (
        <section className="evBrief">
          <b>Recent activity and changes</b>
          <p>
            {repeated} loaded failures in 24 hours · {active.length} current
            threat feed matches. {note}
          </p>
          {changes.slice(0, 4).map((u, i) => (
            <small key={i}>
              {u.name} · {u.label} · {u.from} → {u.to} · {date(u.at)}
            </small>
          ))}
        </section>
      )}
      {p?.next && (
        <small>
          Next eligible review · {date(Math.max(state.now, p.next))} · {p.tier}
          {p.tier === "High" &&
            p.disputed &&
            " · High risk takes priority over the VPN dispute."}
        </small>
      )}
      <Checks
        hours={state.config.staleHours}
        revision={state.feedHealth?.files?.map((f) => f.checked).join()}
        api={api}
        ip={ip}
        series={series}
        banned={ban?.time}
        history={ban?.time ? p?.historical : rows[0]?.serverHistory}
        eventTime={!ban?.time ? rows[0]?.time : undefined}
      />
      {ban && <Guide state={state} ip={ip} banned={ban.time} rows={rows} />}
      <Links {...{ state, ip, select }} />
    </div>
  );
}
