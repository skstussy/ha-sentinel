import { Help } from "./Help";
import { Signals, Schedule } from "./Evidence";
import { FeedDashboard } from "./Threats";
import React, { useState, useRef, useMemo, useEffect } from "react";
import {
  Radio,
  Activity,
  GripVertical,
  X,
  Globe2,
  ChartNoAxesCombined,
} from "lucide-react";
import { day } from "../shared.mjs";
import { Clues, indicators } from "./Centre";
import { SourceEvidence, ago } from "./ui";
const widgets = [
  "Map",
  "Sources",
  "Activity",
  "Networks",
  "Briefing",
  "Incidents",
  "Radar",
  "Countries",
  "Timeline",
  "Intelligence",
];
const presets = {
  Desktop: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  Tablet: [0, 1, 7, 9, 6, 4, 2, 3, 8, 5],
  Mobile: [1, 0, 9, 7, 4, 5, 3, 2, 8, 6],
  "Monitoring wall": [0, 6, 7, 2, 3, 4, 1, 5, 8, 9],
};
export function Layout({ children, p, update }) {
  const [edit, toggle] = useState(false),
    drag = useRef(null);
  const name = Object.hasOwn(presets, p.station) ? p.station : "Desktop";
  const defaults = {
    order: presets[name],
    hidden: [],
    wide:
      name === "Tablet"
        ? [0, 8]
        : name === "Mobile"
          ? presets.Mobile
          : name === "Monitoring wall"
            ? [0]
            : [],
  };
  const { order, hidden, wide } = p.layouts?.[name] || defaults;
  const save = (patch) =>
    update({
      layouts: { ...p.layouts, [name]: { order, hidden, wide, ...patch } },
    });
  const flip = (arr, id) =>
    arr.includes(id) ? arr.filter((x) => x !== id) : arr.concat(id);
  function move(from, to) {
    if (from == null || to < 0 || to >= order.length) return;
    const next = order.slice();
    next.splice(to, 0, ...next.splice(from, 1));
    save({ order: next });
  }
  return (
    <>
      <div className="opsHead tools2">
        <div className="opsLinks">
          <select
            aria-label="Command layout"
            value={name}
            onChange={(e) => update({ station: e.target.value })}
          >
            {Object.keys(presets).map((k) => (
              <option key={k}>{k}</option>
            ))}
          </select>
          <button
            className="btn"
            aria-expanded={edit}
            onClick={() => toggle(!edit)}
          >
            {edit ? "Done editing" : "Arrange widgets"}
          </button>
        </div>
        <small>Saved on this device · Use Wall display to mask addresses</small>
      </div>
      {edit && (
        <section className="card opsCard stack2">
          <div className="opsHead">
            <strong>Drag to arrange or use the arrows</strong>
            <button className="btn" onClick={() => save(defaults)}>
              Reset layout
            </button>
          </div>
          {order.map((id, i) => (
            <div
              key={id}
              className="row2"
              draggable
              onDragStart={() => (drag.current = i)}
              onDragEnd={() => (drag.current = null)}
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => {
                e.preventDefault();
                move(drag.current, i);
                drag.current = null;
              }}
            >
              <b>
                <GripVertical />
                {widgets[id]}
              </b>
              <div className="opsLinks">
                <button
                  className="btn"
                  aria-label={"Move up " + widgets[id]}
                  disabled={!i}
                  onClick={() => move(i, i - 1)}
                >
                  ↑
                </button>
                <button
                  className="btn"
                  aria-label={"Move down " + widgets[id]}
                  disabled={i === order.length - 1}
                  onClick={() => move(i, i + 1)}
                >
                  ↓
                </button>
                <button
                  className="btn"
                  aria-label={"Full width " + widgets[id]}
                  aria-pressed={wide.includes(id)}
                  onClick={() => save({ wide: flip(wide, id) })}
                >
                  {wide.includes(id) ? "Normal width" : "Full width"}
                </button>
                <button
                  className="btn"
                  disabled={
                    !hidden.includes(id) && hidden.length === order.length - 1
                  }
                  onClick={() => save({ hidden: flip(hidden, id) })}
                >
                  {hidden.includes(id) ? "Show " : "Hide "}
                  {widgets[id]}
                </button>
              </div>
            </div>
          ))}
        </section>
      )}
      <div className="commandScene studioGrid">
        {order
          .filter((i) => !hidden.includes(i))
          .map((i) => (
            <div
              className={"studioCell " + (wide.includes(i) ? "spanBoth" : "")}
              key={i}
            >
              {children[i]}
            </div>
          ))}
      </div>
    </>
  );
}
export function Radar({ recent, now, calm }) {
  const signals = recent.filter((e) => now - e.time < 3600000),
    points = signals.slice(0, 80);
  return (
    <section className="card opsCard">
      <h2>
        <Radio /> Threat radar
      </h2>
      <div className="radarWrap">
        <svg
          viewBox="-115 -115 230 230"
          aria-label="Activity by age and threat score"
          role="img"
        >
          {[25, 50, 75, 100].map((r) => (
            <circle
              key={r}
              r={r}
              stroke="currentColor"
              opacity=".32"
              fill="none"
            />
          ))}
          <path
            stroke="currentColor"
            opacity=".32"
            d="M-100 0 H100 M0 -100 V100"
          />
          {!calm && (
            <g className="sweep2">
              <path
                d="M0 0 L-70 -70 A99 99 0 0 1 0 -99 Z"
                fill="currentColor"
                opacity=".12"
              />
              <path d="M0 0 V-100" stroke="currentColor" />
            </g>
          )}
          {points.map((e) => {
            const a = (Math.max(0, now - e.time) / 3600000) * 2 * Math.PI,
              r = 96 - e.score * 0.88;
            return (
              <g
                key={e.id}
                transform={
                  "translate(" + Math.sin(a) * r + " " + -Math.cos(a) * r + ")"
                }
                fill={e.score >= 60 ? "#fa674e" : "currentColor"}
              >
                <circle r="3" />
                {now - e.time < 60000 && !calm && (
                  <circle className="ping2" r="4" />
                )}
              </g>
            );
          })}
        </svg>
        <div>
          <strong>{signals.length} signals</strong>
          <p>
            Last hour · Latest 80 shown. Newest at the top. Older activity runs
            clockwise. Higher scores appear nearer the centre.
          </p>
          {!points.length && <small>No recorded failures in this hour</small>}
        </div>
      </div>
    </section>
  );
}
export function Ranking({ items, country, change }) {
  const groups = new Map();
  for (const e of items) {
    const k = e.country || "Unknown";
    groups.set(k, (groups.get(k) || 0) + 1);
  }
  return (
    <section className="card opsCard stack2">
      <h2>
        <Globe2 /> Countries
      </h2>
      <small>Filter the map, source list and networks by country.</small>
      <button
        className="btn"
        aria-pressed={!country}
        onClick={() => change("")}
      >
        All countries · {items.length}
      </button>
      <div className="caseList">
        {[...groups]
          .sort((a, b) => b[1] - a[1])
          .map(([k, n]) => (
            <button
              className="row2"
              key={k}
              aria-pressed={country === k}
              onClick={() => change(k === country ? "" : k)}
            >
              <b>{k}</b>
              <meter value={n} max={items.length} />
              {n}
            </button>
          ))}
      </div>
    </section>
  );
}
export function Trends({ state }) {
  const [span, set] = useState(24);
  const [a, b] = useMemo(() => {
    const bins = [Array(24).fill(0), Array(24).fill(0)];
    for (const e of state.all) {
      let x = Math.floor(((state.now - e.time) / (span * 3600000)) * 24);
      if (x >= 0 && x < 48) bins[Math.floor(x / 24)][23 - (x % 24)]++;
    }
    return bins;
  }, [state.all, state.now, span]);
  const peak = Math.max(1, ...a, ...b),
    sum = (xs) => xs.reduce((a, b) => a + b, 0);
  return (
    <section className="card opsCard stack2">
      <div className="opsHead">
        <h2>
          <ChartNoAxesCombined /> Threat timeline
        </h2>
        <select
          aria-label="Trend period"
          value={span}
          onChange={(e) => set(+e.target.value)}
        >
          {[
            [1, "Hour"],
            [24, "Day"],
            [168, "Week"],
            [720, "30 days"],
          ].map(([n, s]) => (
            <option key={n} value={n}>
              {s}
            </option>
          ))}
        </select>
      </div>
      <div className="compareBars">
        {a.map((x, i) => (
          <div
            key={i}
            title={
              new Date(
                state.now - (span * 3600000 * (24 - i)) / 24,
              ).toLocaleString() +
              " · " +
              x +
              " vs " +
              b[i]
            }
          >
            <i style={{ height: (b[i] * 100) / peak + "%" }} />
            <i style={{ height: (x * 100) / peak + "%" }} />
          </div>
        ))}
      </div>
      <small>
        Failures · current {sum(a)} · previous {sum(b)} (muted) · loaded history
        only
      </small>
    </section>
  );
}
export function Feed({ state, inspect, masked }) {
  const feed = useMemo(
    () =>
      [...state.all.slice(0, 10), ...state.audit.slice(0, 10)]
        .sort((a, b) => b.time - a.time)
        .slice(0, 10),
    [state.all, state.audit],
  );
  return (
    <section className="card opsCard stack2">
      <h2>
        <Activity /> Intelligence feed
      </h2>
      <div className="caseList">
        {feed.map((e) => (
          <button
            className="row2"
            key={(e.action ? "a" : "e") + e.id}
            disabled={masked || !!e.action}
            onClick={() => inspect(e)}
          >
            <span>
              {e.action || e.type}
              {!masked && e.ip ? " · " + e.ip : ""}
            </span>
            <small>{ago(e.time, state.now)}</small>
          </button>
        ))}
      </div>
    </section>
  );
}
export function Inspector({ e, state, close, go, open }) {
  const ref = useRef(null);
  useEffect(() => {
    ref.current.showModal();
    const d = ref.current;
    return () => d.close();
  }, []);
  const rows = state.all.filter((x) => x.ip === e.ip);
  return (
    <dialog
      ref={ref}
      className="peek2"
      aria-label="Source inspection"
      onCancel={close}
    >
      <div className="stack2">
        <div className="opsHead">
          <strong>Source inspection</strong>
          <button className="btn" aria-label="Close inspection" onClick={close}>
            <X />
          </button>
        </div>
        <h2>{e.ip}</h2>
        <p>
          {e.ban ? "HA ban" : "Failed login"} ·{" "}
          {new Date(e.time).toLocaleString()}
        </p>
        <strong>
          {[e.city, e.country, e.asn && "AS" + e.asn, e.org || e.isp]
            .filter(Boolean)
            .join(" · ")}
        </strong>
        <div className="facts2">
          <span>{rows.length} loaded failures</span>
          {e.abuse != null && <span>Abuse confidence {e.abuse}%</span>}
          {indicators(e).map((k) => (
            <span key={k}>{k}</span>
          ))}
        </div>
        <SourceEvidence detail record={e} />
        <Signals compact profile={state.profiles?.[e.ip]} />
        <Clues state={state} ip={e.ip} rows={rows} ban={e.ban ? e : null} />
        <button className="btn" onClick={() => go(15, { sourceIp: e.ip })}>
          Open IP Tools
        </button>
        <button className="primary" onClick={() => go(4, { sourceIp: e.ip })}>
          Open IP workspace
        </button>
        <button className="btn" onClick={() => go(13, { sourceIp: e.ip })}>
          Open case file
        </button>
        <button
          className="btn"
          onClick={() => {
            close();
            e.ban ? go(5, { review: e.ip }) : open(e);
          }}
        >
          {e.ban ? "Review ban" : "Open event"}
        </button>
      </div>
    </dialog>
  );
}
function CacheSummary({ health, usage }) {
  if (!usage) return null;
  const sum = (kind) =>
    Object.keys(usage).reduce((n, p) => n + (health[p + " " + kind] || 0), 0);
  const hits = sum("cache"),
    fresh = sum("success"),
    total = hits + fresh;
  return (
    <div className="cacheStrip">
      <div>
        <strong>
          {total
            ? Math.round((100 * hits) / total) + "% cached"
            : "No results yet"}
        </strong>
        <meter
          min="0"
          max={total || 1}
          value={hits}
          aria-label="Successful provider checks served from cache"
        />
      </div>
      <div>
        <b>
          {hits} reused · {fresh} fresh
        </b>
        <small>
          Successful provider checks since startup. A shared list can answer
          many checks with one download. Quotas count outbound requests.
        </small>
      </div>
    </div>
  );
}
import { Maintenance } from "./Revision.jsx";
import { ActivityPanel, ProviderStats } from "./Workbench";
export function Health({ state, action, masked, go }) {
  const { health: h, config: c, now, usage } = state;
  const active =
    c.companion && h.companionSeen && now - h.companionSeen < 120000;
  const pair = !c.companion
    ? "Snapshots disabled"
    : !active
      ? "No recent version signal · verify companion and snapshots"
      : h.companionVersion === h.appVersion
        ? "Versions match"
        : "Version mismatch · check Apps and HACS";
  const values = {
    "Monitoring app": h.appVersion,
    "HACS companion": active ? h.companionVersion : "Unconfirmed",
    Compatibility: pair,
    "Monitoring stream": h.stream || "Simulation",
    "Last forwarded failure": h.lastDelivery
      ? new Date(h.lastDelivery).toLocaleString()
      : "None observed since startup",
    "Encrypted backup": h.lastBackup
      ? new Date(h.lastBackup).toLocaleString()
      : h.backups,
    "Database updates": h["Database updates"] || "Off",
    "Network privacy":
      h["Network privacy"] || "Optional database not installed",
  };
  for (const k of ["City", "ASN"]) {
    const s = h["GeoLite2 " + k] || "No local data",
      built = Date.parse(s.match(/\d{4}-\d\d-\d\d/)?.[0]);
    values["GeoLite2 " + k] =
      s +
      (Number.isFinite(built)
        ? " · " + Math.max(0, Math.floor((now - built) / day)) + " days old"
        : "");
  }
  return (
    <section className="card opsCard stack2">
      <h2>System health & versions</h2>
      <div className="facts2">
        {Object.entries(values).map(([k, v]) => (
          <span key={k}>
            <small>{k}</small>
            <b>{v}</b>
          </span>
        ))}
      </div>
      <Maintenance {...{ state, action }} />
      <ActivityPanel {...{ state, action, masked, go }} />
      <Schedule state={state} />
      <FeedDashboard state={state} action={action} />
      <h3>
        Request budgets{" "}
        <Help
          topic="feeds"
          first="Cached, fresh and outbound"
          label="Cache and quota guide"
        />
      </h3>
      <CacheSummary health={h} usage={usage} />
      <small>
        Rolling limits · requests and lookup outcomes since startup · cache
        share of successful checks · 31-day projection at the past week's
        average. Shared API keys can have less available.
      </small>
      {!usage && (
        <p>
          Simulation does not consume provider quotas. Live usage appears here
          when monitoring is enabled.
        </p>
      )}
      {Object.entries(usage || {}).map(([p, u]) => {
        const caps = u.limits || c.quotas[p],
          hits = h[p + " cache"] || 0,
          success = h[p + " success"] || 0,
          total = hits + success;
        return (
          <div key={p} className="row2 workQuota">
            <ProviderStats {...{ state, name: p, usage: u, caps }} />
            <span>
              <meter
                className="evQuota"
                aria-label={p + " daily quota used"}
                value={u.used.day}
                min="0"
                max={caps.day || 1}
                high={(caps.day || 1) * 0.8}
                optimum="0"
              />
              <b>{p}</b> ·{" "}
              {u.disabled ||
              (p !== "MaxMind" && p !== "CollecTor" && !c.providers.includes(p))
                ? "Disabled"
                : u.until
                  ? "Waiting until " + new Date(u.until).toLocaleString()
                  : h[p] || "No checks yet"}
              <small>
                {Object.keys(caps)
                  .map((k) => Math.max(0, caps[k] - u.used[k]) + " left/" + k)
                  .join(" · ")}
              </small>
            </span>
            <span>
              {p !== "MaxMind" &&
                p !== "CollecTor" &&
                (total
                  ? Math.round((hits / total) * 100) + "% cached"
                  : "No successful checks")}
              <small>
                {u.requests || 0} outbound
                {p !== "MaxMind" && p !== "CollecTor" && (
                  <>
                    {" "}
                    · {hits} cached · {success} fresh · {h[p + " waits"] || 0}{" "}
                    waits · {h[p + " failed"] || 0} failed ·{" "}
                    {h[p + " skipped"] || 0} skipped · {h[p + " shared"] || 0}{" "}
                    shared
                  </>
                )}
              </small>
              <small>
                Projected {Math.ceil((u.used.week * 31) / 7)} / {caps.month}
              </small>
            </span>
          </div>
        );
      })}
    </section>
  );
}
