import React, { useId, useState } from "react";
import {
  Activity,
  ArrowUpRight,
  ArrowDownRight,
  ArrowRight,
  Globe,
  ShieldBan,
  Clock3,
  ShieldAlert,
  Fingerprint,
  Radio,
  ScanLine,
  ChevronDown,
} from "lucide-react";
import {
  countryConflict,
  networkEvidence,
  networkTags,
  signalLabels,
  signalConfidence,
  utcDay,
  day,
  colors,
  severity,
  levels,
} from "../shared.mjs";
import { ThreatContext, ThreatEvidence } from "./Threats";
const flags = import.meta.glob("../node_modules/flag-icons/flags/4x3/*.svg", {
  eager: true,
  query: "?url",
  import: "default",
});

const SavedSignals = React.createContext(null);
export function EvidenceProvider({ signals, threats, children }) {
  const index = React.useMemo(() => {
    const byIP = new Map();
    for (const item of signals || []) {
      if (!byIP.has(item.ip)) byIP.set(item.ip, []);
      byIP.get(item.ip).push(item);
    }
    return byIP;
  }, [signals]);
  const context = React.useMemo(
    () => ({ index, threats, markers: new WeakMap() }),
    [index, threats],
  );
  return (
    <SavedSignals.Provider value={index}>
      <ThreatContext.Provider value={context}>
        <main>{children}</main>
      </ThreatContext.Provider>
    </SavedSignals.Provider>
  );
}

function SignalBreakdown({ rows }) {
  const signals = ["vpn", "proxy", "tor", "relay", "residentialProxy"].map(
    (key) => ({ key, ...signalConfidence(rows, key) }),
  );
  const summary = signals
    .filter((x) => x.yes)
    .map((x) => signalLabels[x.key] + " · " + x.label);
  return (
    <details className="signalScore">
      <summary>
        {summary.join("  /  ") ||
          (signals.some((x) => x.total)
            ? "Anonymity · No positive signals"
            : "Anonymity · Unknown")}
      </summary>
      <div className="signalGrid">
        {signals.map(({ key, yes, total, label }) => (
          <div key={key} data-status={label}>
            <b>{signalLabels[key]}</b>
            <span>{label}</span>
            <small>
              {total ? yes + " of " + total + " positive" : "No evidence"}
            </small>
          </div>
        ))}
      </div>
      <small>
        One positive source suggests a signal. Two or more in agreement confirm
        the network flag. Mixed votes conflict. A flag cannot identify a user or
        prove how a connection was made.
      </small>
    </details>
  );
}
function NetworkDetails({ rows }) {
  const unknown = ["vpn", "proxy"]
    .filter((k) => !rows.some((r) => r[k] != null))
    .map((k) => signalLabels[k]);
  return (
    <div className="networkDetails">
      <SignalBreakdown rows={rows} />
      {rows.map((row) => (
        <div key={row.provider} className="networkRow">
          <strong>{row.source || row.provider}</strong>
          <span>
            {row.rangeMiss && (
              <small>No range match · coverage incomplete</small>
            )}
            {row.networkType}
            {row.service && <strong>{row.service}</strong>}
            {row.checked && (
              <small>{new Date(row.checked).toLocaleString()}</small>
            )}
            {Object.entries(signalLabels).map(([key, label]) => {
              if (
                row[key] == null ||
                (key === "hosting" &&
                  row.hosting &&
                  /hosting/i.test(row.networkType))
              )
                return null;
              return (
                <span
                  key={key}
                  className="networkSignal"
                  data-reported={row[key]}
                >
                  {label} · {row[key] ? "Reported" : "No signal"}
                </span>
              );
            })}
          </span>
        </div>
      ))}
      {unknown.length > 0 && (
        <small>{unknown.join(" and ")} · Unknown in saved evidence</small>
      )}
    </div>
  );
}

export function SourceEvidence({ record, detail, context, saved = true }) {
  const index = React.useContext(SavedSignals);
  const base = (
    <>
      <ThreatEvidence record={record} saved={saved} detail={detail} />
      <Evidence record={record} detail={detail} context={context} />
    </>
  );
  const manual = saved && index?.get(record?.ip);
  if (!manual) return base;
  const observations = {},
    date = utcDay(record.time || record.banned);
  let historic;
  for (const row of manual) {
    if (row.provider === "ExoneraTor") {
      if (row.historyDate === date) historic = row;
    } else observations[row.provider] = row;
  }
  const rows = networkEvidence({ observations }).map((r) => ({
    ...r,
    checked: observations[r.provider].at,
  }));
  const tags = networkTags(rows);
  return (
    <>
      {base}
      {detail && rows.length > 0 ? (
        <div className="networkNotice">
          <strong>Latest IP Tools checks</strong>
          <small>
            Separate from the original event or ban. Check observation times
            before comparing results.
          </small>
          <NetworkDetails rows={rows} />
        </div>
      ) : (
        tags.length > 0 && (
          <span className="networkSummary">IP Tools · {tags.join(" · ")}</span>
        )
      )}
      {historic && (
        <span className="networkSummary">
          ExoneraTor · {date} UTC ±1 day ·{" "}
          {!historic.historicalRelay
            ? "No relay found"
            : historic.historicalExit === true
              ? "Relay · Exit allowed"
              : historic.historicalExit === false
                ? "Relay · Exit disallowed"
                : "Relay · Exit unknown"}
        </span>
      )}
    </>
  );
}
function Evidence({ record, detail, context }) {
  const sources = countryConflict(record);
  const rows = networkEvidence(record);
  const reported = networkTags(rows);
  const tags =
    reported.length > 0 ? (
      <span className="networkSummary">{reported.join(" · ")}</span>
    ) : null;
  if (!sources) {
    if (!detail) return tags;
    if (!rows.length) return null;
    return (
      <div className="networkNotice">
        <strong>{context || "Network evidence"}</strong>
        <NetworkDetails rows={rows} />
      </div>
    );
  }
  const explanation = sources
    .map((s) => s.provider + " · " + s.country + " (" + s.code + ")")
    .join(" / ");
  const badge = (
    <span className="geoBadge" title={explanation}>
      <Globe aria-hidden="true" />
      Country conflict
    </span>
  );
  if (!detail)
    return (
      <>
        {badge}
        {tags}
      </>
    );
  return (
    <div className="geoNotice">
      {badge} {context && <strong>{context}</strong>}
      <div>{explanation}</div>
      <NetworkDetails rows={rows} />
      <small>
        Country differences and hosting alone cannot confirm VPN use or identify
        a device.
      </small>
    </div>
  );
}

export function Flag({ cc }) {
  return cc ? (
    <img
      alt={cc}
      className="flag"
      src={
        flags[
          "../node_modules/flag-icons/flags/4x3/" + cc.toLowerCase() + ".svg"
        ]
      }
    />
  ) : (
    <Globe size={18} />
  );
}
export const num = (n) => n.toLocaleString("en-US");
export function ago(t, now) {
  let s = Math.max(0, ((now - t) / 1000) | 0);
  return s < 60
    ? s + "s ago"
    : s < 3600
      ? Math.floor(s / 60) + "m ago"
      : s < 86400
        ? Math.floor(s / 3600) + "h ago"
        : Math.floor(s / 86400) + "d ago";
}
export function Badge({ e }) {
  let l = severity(e.score);
  return (
    <span className="badge" style={{ "--c": colors[levels.indexOf(l)] }}>
      {l}
    </span>
  );
}
export function Empty({ children }) {
  return (
    <div className="empty">
      <ScanLine />
      {children || "No events in this period"}
    </div>
  );
}
export function Select({ children, ...props }) {
  return (
    <span className="select">
      <select {...props}>{children}</select>
      <ChevronDown />
    </span>
  );
}
function bins(events, start, end, n) {
  let values = Array(n).fill(0);
  for (let e of events) {
    if (e.time >= start && e.time <= end)
      values[
        Math.min(n - 1, Math.floor((n * (e.time - start)) / (end - start)))
      ]++;
  }
  return values;
}
function Curve({
  data,
  w = 96,
  h = 34,
  max = Math.max(1, ...data),
  color = "var(--accent)",
  stroke = 2,
}) {
  const id = useId(),
    dx = w / (data.length - 1);
  let prev = h,
    d = data
      .map((v, i) => {
        const y = h - ((h - 3) * v) / max,
          x = i * dx,
          part = i
            ? "C" +
              (x - dx * 0.58) +
              " " +
              prev +
              " " +
              (x - dx * 0.42) +
              " " +
              y +
              " " +
              x +
              " " +
              y
            : "M0 " + y;
        prev = y;
        return part;
      })
      .join("");
  return (
    <svg
      viewBox={"0 0 " + w + " " + h}
      preserveAspectRatio="none"
      className="curve"
    >
      <defs>
        <linearGradient id={id} x2="0" y2="1">
          <stop stopColor={color} stopOpacity=".32" />
          <stop offset="1" stopColor={color} stopOpacity=".01" />
        </linearGradient>
      </defs>
      <path fill={"url(#" + id + ")"} d={d + " V" + h + " H0Z"} />
      <path
        d={d}
        fill="none"
        stroke={color}
        strokeWidth={stroke}
        vectorEffect="non-scaling-stroke"
        strokeLinecap="round"
      />
    </svg>
  );
}
const unique = (a) => [...new Map(a.map((e) => [e.ip, e])).values()];
export function Metrics({ all, events, start, end, blocked, go, score, open }) {
  const prev = all.filter(
    (e) => e.time < start && e.time >= start - (end - start),
  );
  const daily = all.filter((e) => e.time >= end - day);
  const source = unique(events);
  const tier = severity(score),
    c = colors[levels.indexOf(tier)];
  return (
    <div className="metrics">
      {[
        [ShieldAlert, "Invalid logins", events, prev.length, "#20dcff", 3],
        [Fingerprint, "Unique IPs", source, unique(prev).length, "#a78bff", 4],
        [
          Clock3,
          "Last 24 hours",
          daily,
          all.filter((e) => e.time >= end - 2 * day && e.time < end - day)
            .length,
          "#ffae4b",
          1,
        ],
        [
          ShieldBan,
          "Blocked IPs",
          blocked,
          blocked.filter((x) => x.time < start).length,
          "#35e3b1",
          5,
        ],
      ].map(([Icon, label, list, old, color, page], i) => {
        let diff = list.length - old;
        return (
          <button
            className="card metric"
            key={label}
            onClick={() =>
              go(page, i === 0 || i === 1 ? { a: start, b: end } : undefined)
            }
            style={{ "--c": color }}
            title={
              i === 3
                ? "Current blocks added in this period"
                : "Compared with the preceding period (" + old + ")"
            }
          >
            <div>
              <Icon />
              {label}
            </div>
            <strong>{num(list.length)}</strong>
            <div className="spark">
              <Curve
                data={bins(list, i === 2 ? end - day : start, end, 21)}
                color={color}
                stroke={1.7}
              />
            </div>
            <small>
              <b className={diff > 0 && i !== 3 ? "bad" : "good"}>
                {diff !== 0 &&
                  (diff > 0 ? <ArrowUpRight /> : <ArrowDownRight />)}
                {i === 3
                  ? diff
                  : old
                    ? Math.abs((diff * 100) / old).toFixed(1) + "%"
                    : diff
                      ? "New"
                      : "—"}
              </b>
              {i === 3
                ? "this period"
                : i === 2
                  ? "vs prior 24h"
                  : "vs previous"}
            </small>
          </button>
        );
      })}
      <button
        className="card metric threat"
        style={{ "--c": c }}
        onClick={() => open()}
        title="Highest unreviewed score in the past hour"
      >
        <div>
          <Activity />
          Threat level
        </div>
        <strong>{score ? tier : "Clear"}</strong>
        <small>
          Score <b>{score}</b> / 100
        </small>
        <svg viewBox="0 0 100 78">
          <path
            id="gauge"
            d="M10 69 A44 44 0 1 1 90 69"
            pathLength="100"
            stroke="#263649"
            fill="none"
            strokeWidth="9"
            strokeLinecap="round"
          />
          <path
            d="M10 69 A44 44 0 1 1 90 69"
            pathLength="100"
            stroke={c}
            style={{ stroke: c }}
            strokeDasharray={score + " 100"}
            strokeWidth="9"
            fill="none"
            strokeLinecap="round"
          />
          <path
            d="M48 51 L50 16 L52 51Z"
            transform={"rotate(" + (score * 2.3 - 115) + " 50 51)"}
            fill="var(--ink)"
          />
          <circle cx="50" cy="51" r="5" fill="var(--ink)" />
        </svg>
      </button>
    </div>
  );
}
export function Feed({ events, now, open, more }) {
  return (
    <section className="card feed">
      <header>
        <h2>
          <Radio />
          Live Event Feed
        </h2>
        <button className="link" onClick={more}>
          View all <ArrowRight />
        </button>
      </header>
      {unique(events.slice().reverse())
        .sort((a, b) => b.time - a.time)
        .slice(0, 6)
        .map((e) => (
          <button key={e.id} onClick={() => open(e)} className="event">
            <Flag cc={e.cc} />
            <div>
              <code className="address">{e.ip}</code>
              <small>
                {e.country || "Unknown"} <em>·</em> {e.type}
              </small>
            </div>
            <Badge e={e} />
            <time>{ago(e.time, now)}</time>
          </button>
        ))}
      {!events.length && <Empty>Waiting for events</Empty>}
    </section>
  );
}
export function Timeline({ events, start, end, inspect }) {
  const [n, bucket] = useState(48),
    [idx, hover] = useState(null);
  const data = bins(events, start, end, n),
    max = Math.ceil(Math.max(4, ...data) / 4) * 4;
  const label = (i) =>
    new Date(start + ((end - start) * i) / n).toLocaleString(
      "en-GB",
      end - start <= day
        ? { hour: "2-digit", minute: "2-digit" }
        : {
            month: "short",
            day: "numeric",
            ...(n <= 24 ? { hour: "2-digit" } : {}),
          },
    );
  return (
    <section className="card graph">
      <header>
        <h2>
          <Activity />
          Attack Frequency
        </h2>
        <Select
          aria-label="Chart interval"
          value={n}
          onChange={(e) => bucket(+e.target.value)}
        >
          {[24, 48, 96].map((i) => (
            <option value={i} key={i}>
              {(end - start) / i >= 3600000
                ? +((end - start) / i / 36e5).toFixed(1) + " hours"
                : +((end - start) / i / 60000).toFixed(1) + " min"}
            </option>
          ))}
        </Select>
      </header>
      <div className="plot" onMouseLeave={() => hover(null)}>
        {[0, 1, 2, 3, 4].map((i) => (
          <div className="gridline" key={i} style={{ top: i * 25 + "%" }}>
            <span>{(max * (4 - i)) / 4}</span>
          </div>
        ))}
        <Curve data={data} max={max} w={700} h={150} />
        {data.map((v, i) => (
          <button
            aria-label={label(i) + " · " + v + " attempts"}
            key={i}
            style={{ left: (100 * i) / n + "%", width: 100 / n + "%" }}
            onMouseEnter={() => hover(i)}
            onFocus={() => hover(i)}
            onBlur={() => hover(null)}
            onClick={() =>
              inspect(
                start + ((end - start) * i) / n,
                start + ((end - start) * (i + 1)) / n,
              )
            }
          />
        ))}
        {idx != null && (
          <b
            className="mapTip"
            style={{ left: Math.max(15, Math.min(85, (idx / n) * 100)) + "%" }}
          >
            {label(idx)} · {data[idx]} attempts
          </b>
        )}
        <div className="axis">
          {[0, 1, 2, 3, 4].map((i) => (
            <span key={i}>{label((n * i) / 4)}</span>
          ))}
        </div>
      </div>
    </section>
  );
}
export function Ranking({ events, field, more }) {
  const country = field === "country";
  const groups = Object.entries(
    events.reduce((out, e) => {
      let key = e[field] || "Unknown";
      (out[key] ??= []).push(e);
      return out;
    }, Object.create(null)),
  ).sort((a, b) => b[1].length - a[1].length);
  return (
    <section className="card ranking">
      <header>
        <h2>
          {country ? <Globe /> : <Fingerprint />}
          {country ? "Top Countries" : "Authentication Methods"}
        </h2>
        <button className="link" onClick={() => more("")}>
          View all <ArrowRight />
        </button>
      </header>
      {groups.slice(0, 5).map(([name, list], i) => (
        <button className="rank" key={name} onClick={() => more(name)}>
          {country && <Flag cc={list[0].cc} />}
          <span>{name}</span>
          <div>
            <div
              style={{ width: (list.length / groups[0][1].length) * 100 + "%" }}
            />
          </div>
          <strong>{num(list.length)}</strong>
          <time>{((100 * list.length) / events.length).toFixed(1)}%</time>
        </button>
      ))}
      {!groups.length && <Empty />}
    </section>
  );
}
