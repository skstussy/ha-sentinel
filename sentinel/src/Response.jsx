import { ResponseBrief } from "./Campaigns";
import React, { useMemo, useState, useEffect, useRef } from "react";
import {
  ArrowRight,
  ShieldCheck,
  Activity,
  Network,
  Download,
  X,
  ChevronLeft,
  ChevronRight,
} from "lucide-react";
import { severity, investigationReport, utcDay } from "../shared.mjs";
import { banRecords, prefix } from "./insights.mjs";
import "./response.css";

const stamp = (t) => new Date(t).toLocaleString();
export function ThreatToast({ state, go, hidden }) {
  const last = useRef(state.all[0]?.id || 0),
    [notice, set] = useState(null);
  useEffect(() => {
    const id = state.all[0]?.id || 0;
    if (id <= last.current) return;
    const threats = state.all.filter(
      (e) =>
        e.id > last.current &&
        !e.status &&
        e.score >= state.config.threshold &&
        !state.policy.some((r) => r.ip === e.ip && r.status === "trusted"),
    );
    last.current = id;
    if (!hidden && threats.length)
      set({
        count: threats.length,
        peak: Math.max(...threats.map((e) => e.score)),
      });
  }, [state.all, hidden]);
  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => set(null), 9000);
    return () => clearTimeout(timer);
  }, [notice]);
  if (hidden || !notice) return null;
  return (
    <div className="rxToast revInset" role="status">
      <button
        className="link"
        onClick={() => {
          set(null);
          go(17);
        }}
      >
        <Activity /> {notice.count} new alerts · peak {notice.peak}{" "}
        <ArrowRight />
      </button>
      <button
        className="btn"
        aria-label="Dismiss alert"
        onClick={() => set(null)}
      >
        <X />
      </button>
    </div>
  );
}

export function ResponseCentre({ state, go, open, action, ask, masked }) {
  const [tab, filter] = useState("Pending"),
    [id, select] = useState(null),
    [grouped, group] = useState(true),
    start = useRef(null);
  const events = useMemo(
    () =>
      state.all
        .filter((e) =>
          tab === "Decided"
            ? e.status
            : !e.status &&
              (tab !== "High priority" || e.score >= state.config.threshold),
        )
        .sort((a, b) =>
          tab === "Decided"
            ? b.time - a.time
            : b.score - a.score || b.time - a.time,
        ),
    [state.all, tab, state.config.threshold],
  );
  const items = useMemo(() => {
    if (!grouped) return events;
    const seen = new Set();
    return events.filter((e) => {
      if (seen.has(e.ip)) return false;
      seen.add(e.ip);
      return true;
    });
  }, [events, grouped]);
  const index = Math.max(
      0,
      items.findIndex((e) => e.id === id),
    ),
    e = items[index];
  const pos = Math.floor(index / 8);
  useEffect(() => {
    if (e && id !== e.id) select(e.id);
  }, [e?.id, id]);
  function move(n) {
    if (items[n]) {
      select(items[n].id);
    }
  }
  const tor = state.collector?.summary;
  return (
    <div className="rxWrap">
      <section className="card opsCard stack2">
        <div className="opsHead">
          <h2>Response queue</h2>
          <button className="btn" onClick={() => go(6)}>
            Response rules <ArrowRight size={15} />
          </button>
        </div>
        <div className="rxTabs">
          {["Pending", "High priority", "Decided"].map((t) => (
            <button
              key={t}
              className="btn"
              aria-pressed={tab === t}
              onClick={() => {
                filter(t);
                select(null);
              }}
            >
              {t}
            </button>
          ))}
          <button
            className="btn"
            aria-pressed={grouped}
            onClick={() => {
              group(!grouped);
              select(null);
            }}
          >
            Group by IP
          </button>
          <small>
            {grouped ? items.length + " sources · " : ""}
            {events.length} events ·{" "}
            {state.config.autoBlock
              ? "Automatic policy configured"
              : "Manual decisions"}
          </small>
        </div>
        {tor && (
          <div className="revInset">
            <b>Historical Tor coverage</b> · {tor.checked} of {tor.eligible}{" "}
            source-days · {tor.hits} observed exits · {state.collector.phase}
            <small>
              {" "}
              Missing days remain unknown. A match describes the address on that
              UTC date.
            </small>
            {!masked &&
              tor.matches.map((m) => (
                <button
                  key={m.ip + m.date}
                  className="btn"
                  onClick={() => go(13, { sourceIp: m.ip })}
                >
                  {m.ip} · {m.date}
                </button>
              ))}
          </div>
        )}
      </section>
      {!e ? (
        <section className="card opsCard">
          <ShieldCheck /> No events in this view.
        </section>
      ) : (
        <div className="rxLayout">
          <section className="card opsCard stack2">
            <div className="opsHead">
              <b>
                {tab === "Decided" ? "Latest first" : "Highest score first"}
              </b>
              <small>
                {pos * 8 + 1}–{Math.min(items.length, pos * 8 + 8)} of{" "}
                {items.length}
              </small>
            </div>
            {items.slice(pos * 8, pos * 8 + 8).map((row) => (
              <button
                className="rxEntry"
                key={row.id}
                aria-pressed={e.id === row.id}
                onClick={() => select(row.id)}
              >
                <b className="rxChip" data-level={severity(row.score)}>
                  {row.score}
                </b>
                <span>
                  {masked ? "Event " + row.id : row.ip}
                  <small>
                    {row.method} · {stamp(row.time)}
                  </small>
                </span>
                <ChevronRight size={16} />
              </button>
            ))}
            <div className="opsHead">
              <button
                className="btn"
                disabled={!pos}
                onClick={() => move((pos - 1) * 8)}
              >
                Previous
              </button>
              <button
                className="btn"
                disabled={!items[(pos + 1) * 8]}
                onClick={() => move((pos + 1) * 8)}
              >
                Next
              </button>
            </div>
          </section>
          <div
            className="rxSwipe"
            onTouchStart={(ev) => {
              start.current = ev.touches.length === 1 ? ev.touches[0] : null;
            }}
            onTouchEnd={(ev) => {
              const a = start.current,
                b = ev.changedTouches[0];
              if (
                a &&
                Math.abs(b.clientX - a.clientX) > 75 &&
                Math.abs(b.clientY - a.clientY) < 40
              )
                move(index + (b.clientX < a.clientX ? 1 : -1));
              start.current = null;
            }}
          >
            <Decision
              key={e.id}
              {...{ e, state, go, open, action, ask, masked }}
            />
            <div className="opsHead">
              <button
                className="btn"
                disabled={!index}
                onClick={() => move(index - 1)}
              >
                <ChevronLeft />
                Previous event
              </button>
              <button
                className="btn"
                disabled={index + 1 === items.length}
                onClick={() => move(index + 1)}
              >
                Next event
                <ChevronRight />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function Decision({ e, state, go, open, action, ask, masked }) {
  const [reason, set] = useState(""),
    [decision, choose] = useState("review"),
    [pending, wait] = useState(false);
  const report = investigationReport(e, state.all),
    file = state.files?.find((f) => f.ip === e.ip),
    policy = state.policy.find((p) => p.ip === e.ip);
  const history = state.audit.filter(
    (a) =>
      a.target === e.ip ||
      a.target === "#" + e.id ||
      a.target?.startsWith(e.ip + " · "),
  );
  const known =
    state.registry?.some((r) => r.kind === "Device" && r.target === e.ip) ||
    ["Resolved", "Legitimate"].includes(file?.stage);
  const urgent =
    e.score >= state.config.threshold && !known && !policy && !e.status;
  const repeat = state.all.filter(
    (r) => r.ip === e.ip && !r.status && r.time >= state.now - 600000,
  ).length;
  return (
    <section className="card opsCard stack2 rxDecision">
      <div className="opsHead">
        <h2>{masked ? "Event " + e.id : e.ip}</h2>
        <strong data-level={severity(e.score)} className="rxChip">
          {severity(e.score)} · {e.score}
        </strong>
      </div>
      <div className="rxTabs">
        <b
          className="rxChip"
          data-level={
            report.evidence.disagreement.length
              ? "Medium"
              : report.evidence.agreement.length
                ? "Low"
                : ""
          }
        >
          {report.evidence.label}
        </b>
        <small>
          {report.attempts} failures from this IP ·{" "}
          {policy?.status || file?.stage || "No policy"}
        </small>
      </div>
      {!masked && <ResponseBrief key={e.ip} {...{ state, e, go }} />}
      <div className="revInset">
        <h3>
          {e.status
            ? "Event " + e.status
            : known
              ? "Check the device or prior decision"
              : policy
                ? "Review existing policy"
                : urgent
                  ? "Check sessions and recent activity"
                  : "Compare with expected access"}
        </h3>
        <p>{report.steps[0]}</p>
        {urgent && (
          <small>
            {repeat >= 3
              ? "Repeated failures in ten minutes. If you rule out your devices, consider a 15-minute proxy block."
              : "Monitor for repeats before changing access."}
          </small>
        )}
      </div>
      <div className="rxTabs">
        <button className="primary" onClick={() => open(e)}>
          View event
        </button>
        {!masked && (
          <>
            <button className="btn" onClick={() => go(13, { sourceIp: e.ip })}>
              Investigate
            </button>
            {urgent &&
              repeat >= 3 &&
              (state.health.enforcement || state.demo) && (
                <button
                  className="btn"
                  onClick={() =>
                    ask({ action: "block", ip: e.ip, minutes: 15 })
                  }
                >
                  Review 15 min block
                </button>
              )}
          </>
        )}
      </div>
      {!masked && !e.status && (
        <form
          className="revInset"
          onSubmit={async (ev) => {
            ev.preventDefault();
            wait(true);
            try {
              await action("respond", {
                id: e.id,
                ip: e.ip,
                decision,
                reason,
                revision: file?.revision || 0,
              });
            } finally {
              wait(false);
            }
          }}
        >
          <label>
            Decision
            <select value={decision} onChange={(ev) => choose(ev.target.value)}>
              <option value="review">Reviewed · investigate further</option>
              <option value="false-positive">Dismiss · false positive</option>
              <option value="legitimate">Dismiss · legitimate device</option>
            </select>
          </label>
          <label>
            Decision reason
            <input
              required
              maxLength={240}
              placeholder="What did you verify?"
              value={reason}
              onChange={(ev) => set(ev.target.value)}
            />
          </label>
          <small>
            Updates the case and this event only. Access policies stay
            unchanged.
          </small>
          <button className="primary" disabled={pending || !reason.trim()}>
            Save decision
          </button>
        </form>
      )}
      {!masked && (
        <details>
          <summary>Recent actions · {history.length}</summary>
          {history.map((a) => (
            <p key={a.id}>
              {stamp(a.time)} · {a.action}
            </p>
          ))}
          <button className="link" onClick={() => go(13, { sourceIp: e.ip })}>
            Open full case history
          </button>
        </details>
      )}
    </section>
  );
}

export function Relationships({ ip, state, rows, ban, select, api }) {
  const [focused, focus] = useState(""),
    [data, set] = useState(null);
  useEffect(() => {
    let active = true;
    api("ownership?ip=" + encodeURIComponent(ip))
      .then((items) => {
        if (active) set({ ip, items });
      })
      .catch(() => {
        if (active) set({ ip, error: true });
      });
    return () => {
      active = false;
    };
  }, [ip, api, state.all]);
  const timeline = useMemo(() => {
    const seen = new Map();
    const add = (provider, r) => {
      if (r?.at && r.asn) seen.set(provider + r.at, { ...r, provider });
    };
    for (const r of data?.ip === ip ? data.items || [] : []) add(r.provider, r);
    for (const row of rows)
      for (const [p, r] of Object.entries(row.observations || {})) add(p, r);
    for (const [p, r] of Object.entries(ban?.review || {})) add(p, r.evidence);
    return [...seen.values()].sort((a, b) => b.at - a.at);
  }, [rows, ban, data, ip]);
  const current = timeline[0],
    previous = timeline.find(
      (r) =>
        r.provider === current?.provider &&
        r.at < current.at &&
        (String(r.asn) !== String(current.asn) ||
          (r.org && current.org && r.org !== current.org)),
    );
  const links = useMemo(() => {
    const group = new Map(),
      range = prefix(ip),
      source = rows[0] || ban || {};
    const network = current?.asn || source.asn || ban?.asn,
      operator = (current?.org || source.org || ban?.org || "").toLowerCase();
    for (const e of [...state.all, ...banRecords(state.bans)]) {
      if (e.ip === ip) continue;
      const near = range !== "Unknown" && prefix(e.ip) === range,
        asn = network && String(network) === String(e.asn),
        org = operator && operator === e.org?.toLowerCase();
      if (!near && !asn && !org) continue;
      const g = group.get(e.ip) || {
        ip: e.ip,
        count: 0,
        labels: new Set(),
        last: 0,
      };
      if (near) g.labels.add("Prefix");
      if (asn) g.labels.add("AS" + network);
      if (org) g.labels.add("Operator");
      if (source.agent && source.agent === e.agent) g.labels.add("Client");
      if (
        source.method &&
        source.method !== "Unknown" &&
        source.method === e.method
      )
        g.labels.add("Method");
      if (source.time && e.time && Math.abs(e.time - source.time) <= 3600000)
        g.labels.add("Within 1h");
      g.last = Math.max(g.last, e.time || 0);
      g.count++;
      group.set(e.ip, g);
    }
    return [...group.values()].sort(
      (a, b) =>
        b.labels.size - a.labels.size || b.count - a.count || b.last - a.last,
    );
  }, [state.all, state.bans, rows, ip, ban, current]);
  const active = links.find((r) => r.ip === focused) || links[0],
    nodes = links.slice(0, 8);
  return (
    <section className="revInset rxRelationships">
      <h3>
        <Network size={18} /> Network relationships · {links.length}
      </h3>
      {current ? (
        <div>
          <b>
            AS{current.asn} {current.org}
          </b>{" "}
          · {current.provider} · {utcDay(current.at)}
          <small>
            {previous
              ? "Previously AS" +
                previous.asn +
                " " +
                (previous.org || "") +
                " · " +
                utcDay(previous.at) +
                " · provider data changed."
              : "No earlier change recorded by this provider."}
          </small>
          <details>
            <summary>Recorded network observations</summary>
            {timeline.map((r) => (
              <div key={r.provider + r.at}>
                {stamp(r.at)} · {r.provider} · AS{r.asn} {r.org}
              </div>
            ))}
          </details>
        </div>
      ) : (
        <small>
          {data?.error
            ? "Network history unavailable."
            : "No dated network attribution recorded."}
        </small>
      )}
      <small>
        Checks reflect the lookup date. A common network can serve unrelated
        people.
      </small>
      {active && (
        <>
          <div className="rxOrbit">
            <svg
              viewBox="0 0 320 180"
              role="group"
              aria-label="Related sources by network. Select a number to inspect shared evidence."
            >
              {nodes.map((r, i) => {
                const rad = (Math.PI * 2 * i) / nodes.length,
                  x = 160 + 122 * Math.cos(rad),
                  y = 90 + 68 * Math.sin(rad);
                return (
                  <g
                    key={r.ip}
                    data-active={active === r}
                    role="button"
                    aria-label={"Inspect source " + (i + 1)}
                    tabIndex="0"
                    onClick={() => focus(r.ip)}
                    onKeyDown={(e) => {
                      if (["Enter", " "].includes(e.key)) {
                        e.preventDefault();
                        focus(r.ip);
                      }
                    }}
                  >
                    <line x1="160" y1="90" x2={x} y2={y} />
                    <circle cx={x} cy={y} r="16" />
                    <text x={x} y={y + 4}>
                      {i + 1}
                    </text>
                  </g>
                );
              })}
              <circle cx="160" cy="90" r="23" />
              <text x="160" y="94">
                Case
              </text>
            </svg>
            <div>
              <label>
                Linked source
                <select
                  value={active.ip}
                  onChange={(e) => focus(e.target.value)}
                >
                  {links.map((r, i) => (
                    <option key={r.ip} value={r.ip}>
                      {i + 1} · {r.ip}
                    </option>
                  ))}
                </select>
              </label>
              <p>{[...active.labels].join(" · ")}</p>
              <small>
                {active.count} records ·{" "}
                {active.last ? stamp(active.last) : "Unknown date"}
              </small>
              <button className="btn" onClick={() => select(active.ip)}>
                Open linked case <ArrowRight size={14} />
              </button>
            </div>
          </div>
        </>
      )}
    </section>
  );
}

export function Weekly({ api, download }) {
  const [prior, previous] = useState(false),
    [r, set] = useState(null);
  useEffect(() => {
    let active = true;
    set(null);
    api("weekly?previous=" + Number(prior))
      .then((v) => {
        if (active) set(v);
      })
      .catch(() => {
        if (active) set({ error: true });
      });
    return () => {
      active = false;
    };
  }, [prior, api]);
  const groups =
    r && !r.error
      ? [
          ["Methods", r.methods],
          ["Countries", r.countries],
          ["Networks", r.networks],
          ["Provider requests", r.providers.map((p) => [p.service, p.n])],
        ]
      : [];
  const period = r && !r.error ? stamp(r.start) + " – " + stamp(r.end) : "";
  return (
    <section className="card opsCard stack2 rxWeekly">
      <div className="opsHead">
        <h2>Weekly security intelligence</h2>
        <button
          className="btn"
          aria-pressed={prior}
          onClick={() => previous(!prior)}
        >
          {prior ? "Latest 7 days" : "Previous 7 days"}
        </button>
      </div>
      {!r ? (
        "Loading report…"
      ) : r.error ? (
        "Report unavailable"
      ) : (
        <>
          <small>{period} · Retained history</small>
          <div className="rxNumbers">
            {[
              [r.failures, "Failures"],
              [r.first, "First seen"],
              [r.recurring, "Recurring"],
              [r.hits, "Cache hits"],
            ].map(([n, label]) => (
              <div key={label}>
                <strong>{n}</strong>
                <small>{label}</small>
              </div>
            ))}
          </div>
          <div className="rxGroups">
            {groups.map(([name, list]) => (
              <div key={name} className="revInset">
                <b>{name}</b>
                {list.length ? (
                  list.map(([key, n]) => (
                    <div
                      className="rxBar"
                      key={key}
                      style={{ "--share": (100 * n) / list[0][1] + "%" }}
                    >
                      <span>{key}</span>
                      <b>{n}</b>
                    </div>
                  ))
                ) : (
                  <small>No records</small>
                )}
              </div>
            ))}
          </div>
          <p>
            {r.changed} of {r.compared} comparable source and provider pairs
            changed verdict since the preceding week. {r.requests} provider
            requests. Cache hits count local reuse from v2.0.9 onwards, grouped
            by hour.
          </p>
          <small>
            First seen means absent from earlier retained history. Methods,
            countries and networks show the five most frequent values.
          </small>
          <div>
            <button
              className="btn"
              onClick={() =>
                download(
                  [
                    "HA SENTINEL / WEEKLY INTELLIGENCE",
                    utcDay(r.start) +
                      " to " +
                      utcDay(r.end) +
                      " UTC / rolling seven days",
                    r.failures +
                      " failures / " +
                      r.first +
                      " new / " +
                      r.recurring +
                      " recurring",
                    r.changed +
                      " changed verdicts / " +
                      r.compared +
                      " comparable pairs",
                    r.requests + " requests / " + r.hits + " cache hits",
                    ...groups.flatMap(([name, list]) => [
                      name,
                      ...list.slice(0, 4).map(([k, n]) => k + "    " + n),
                    ]),
                  ],
                  "weekly",
                )
              }
            >
              <Download size={16} /> Redacted weekly PDF
            </button>
          </div>
        </>
      )}
    </section>
  );
}
