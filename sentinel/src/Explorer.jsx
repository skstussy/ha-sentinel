import React, { useMemo, useState } from "react";
import {
  networkTags,
  networkEvidence,
  countryConflict,
  severity,
  located,
} from "../shared.mjs";
import { miniMap } from "./Map";
export function dayKey(ms) {
  let d = new Date(ms);
  return new Date(ms - d.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 10);
}
export function dimension(e, k) {
  if (k === "signals") {
    const tags = e.currentSignals ?? networkTags(networkEvidence(e));
    return tags.length ? tags : ["No positive signal"];
  }
  if (k === "geography")
    return countryConflict(e) ? "Country conflict" : "No known conflict";
  if (k === "country") return e.country || "Unknown";
  if (k === "network") return e.asn ? "AS" + e.asn : "Unknown";
  if (k === "provider") return e.org || e.isp || "Unknown";
  if (k === "risk" && e.currentRisk) return e.currentRisk;
  if (k === "risk") return e.ban ? "HA ban · unscored" : severity(e.score);
}
export function selectedRows(rows, source, filters) {
  return rows.filter(
    (e) =>
      (source === "all" || !!e.ban === (source === "bans")) &&
      Object.entries(filters).every(
        ([k, value]) =>
          !value ||
          (k === "signals"
            ? dimension(e, k).includes(value)
            : dimension(e, k) === value),
      ),
  );
}
function SummaryMap({ title, items }) {
  const keyed = new Map();
  for (const e of items.filter(located)) {
    const k = e.lat + "|" + e.lon;
    keyed.set(k, { e, n: (keyed.get(k)?.n || 0) + 1 });
  }
  return (
    <div>
      <strong>{title}</strong>
      <svg viewBox="0 0 1000 475" role="img" aria-label={title}>
        {miniMap.land}
        {[...keyed].map(([k, { e, n }]) => {
          const [cx, cy] = miniMap.project([e.lon, e.lat]);
          return (
            <circle
              key={k}
              cx={cx}
              cy={cy}
              r={Math.min(28, 9 + Math.sqrt(n) * 2)}
              fill="var(--accent)"
              opacity=".8"
            >
              <title>
                {e.country || "Unknown"} · {n}
              </title>
            </circle>
          );
        })}
      </svg>
      <small>
        {items.filter((e) => !e.ban).length} failures ·{" "}
        {items.filter((e) => e.ban).length} HA bans · {keyed.size} mapped
        locations
      </small>
    </div>
  );
}
function Compare({ items, a, b, records }) {
  const end = new Date(a + "T00:00"),
    start = new Date(end),
    last = new Date(b + "T00:00");
  start.setDate(
    start.getDate() - Math.max(1, Math.round((last - end) / 86400000) + 1),
  );
  const previous = items.filter((e) => e.time >= +start && e.time < +end);
  const before = new Date(end);
  before.setDate(before.getDate() - 1);
  return (
    <div className="duo2">
      <SummaryMap
        title={dayKey(+start) + " – " + dayKey(+before)}
        items={previous}
      />
      <SummaryMap title={a + " – " + b} items={records} />
    </div>
  );
}
function Calendar({ items, onPick }) {
  const counts = new Map();
  for (const e of items) {
    const d = dayKey(e.time);
    counts.set(d, (counts.get(d) || 0) + 1);
  }
  const [month, choose] = useState("");
  const options = [
    ...new Set([...counts.keys()].map((d) => d.slice(0, 7))),
  ].reverse();
  if (!options.length) return null;
  const key = options.includes(month) ? month : options[0],
    start = new Date(key + "-01T12:00");
  const n = new Date(start.getFullYear(), start.getMonth() + 1, 0).getDate();
  const peak = [...counts.values()].reduce((a, b) => Math.max(a, b), 1);
  return (
    <div className="stack2">
      <div className="opsHead">
        <strong>Activity calendar</strong>
        <select
          aria-label="Calendar month"
          value={key}
          onChange={(e) => choose(e.target.value)}
        >
          {options.map((v) => (
            <option key={v}>{v}</option>
          ))}
        </select>
      </div>
      <div className="calendar2">
        {["M", "T", "W", "T", "F", "S", "S"].map((x, i) => (
          <small key={i}>{x}</small>
        ))}
        {Array.from({ length: n }, (_, i) => {
          const d = key + "-" + String(i + 1).padStart(2, "0"),
            v = counts.get(d) || 0;
          return (
            <button
              key={d}
              disabled={!v}
              title={d + " · " + v + " records"}
              style={{
                gridColumnStart:
                  i === 0 ? 1 + ((start.getDay() + 6) % 7) : undefined,
                background: v
                  ? "color-mix(in srgb,var(--accent) " +
                    (12 + Math.round(50 * Math.sqrt(v / peak))) +
                    "%,var(--card))"
                  : undefined,
              }}
              onClick={() => onPick(d)}
            >
              {i + 1}
              <small>{v || "–"}</small>
            </button>
          );
        })}
      </div>
    </div>
  );
}
export function Explorer({
  current,
  rows,
  items,
  records,
  filters,
  setFilters,
  source,
  a,
  b,
  index,
  speed,
  restore,
  jump,
  dates,
  masked,
  demo,
}) {
  const [show, set] = useState(false),
    [msg, tell] = useState("");
  const storage = "sentinel-sessions-" + (demo ? "demo" : "live");
  const [sessions, save] = useState(() => {
    try {
      const list = JSON.parse(localStorage.getItem(storage));
      return Array.isArray(list) ? list.slice(0, 20) : [];
    } catch {
      return [];
    }
  });
  const choices = useMemo(
    () =>
      ["country", "geography", "signals", "network", "provider", "risk"].map(
        (k) => [k, [...new Set(rows.flatMap((e) => dimension(e, k)))].sort()],
      ),
    [rows],
  );
  function commit(next) {
    save(next);
    try {
      localStorage.setItem(storage, JSON.stringify(next));
      tell("Saved on this device");
    } catch {
      tell("Storage unavailable. Changes last until reload.");
    }
  }
  return (
    <div className="stack2 explore2">
      <button className="btn" aria-expanded={show} onClick={() => set(!show)}>
        {show ? "Close exploration" : "Explore & compare"}
      </button>
      {show && (
        <>
          <div className="tools2">
            {choices.map(([key, values]) => (
              <label key={key}>
                {
                  {
                    geography: "Country evidence",
                    signals: "Network signals",
                    network: "ASN",
                    provider: "Network provider",
                    country: "Country",
                    risk: "Risk",
                  }[key]
                }
                <select
                  aria-label={"Replay " + key}
                  value={filters[key] || ""}
                  onChange={(e) => {
                    jump(0);
                    setFilters({ ...filters, [key]: e.target.value });
                  }}
                >
                  <option value="">All</option>
                  {values.map((v) => (
                    <option key={v}>{v}</option>
                  ))}
                </select>
              </label>
            ))}
          </div>
          <small>
            Previous period and selected dates · loaded records only. Provider
            means the source network operator.
          </small>
          {a && b && a <= b && <Compare {...{ items, a, b, records }} />}
          <Calendar
            items={items}
            onPick={(d) => {
              jump(0);
              dates([d, d]);
            }}
          />
          {!masked && (
            <>
              <form
                className="tools2"
                onSubmit={(e) => {
                  e.preventDefault();
                  const note = e.target.elements.annotation.value.trim();
                  if (!note || !records[index]) return;
                  commit(
                    [
                      {
                        note,
                        current,
                        filters,
                        source,
                        a,
                        b,
                        speed,
                        time: records[index].time,
                        n: records
                          .slice(0, index)
                          .filter((x) => x.time === records[index].time).length,
                      },
                      ...sessions,
                    ].slice(0, 20),
                  );
                  e.target.reset();
                }}
              >
                <label>
                  Session annotation
                  <input
                    name="annotation"
                    placeholder="Keep sensitive details out"
                    required
                    maxLength={140}
                  />
                </label>
                <button className="btn" disabled={!records.length}>
                  Save replay session
                </button>
              </form>
              <small>
                Last 20 annotated positions and filters on this device. Expired
                evidence cannot be restored. {msg}
              </small>
              {sessions.map((s, i) => (
                <div className="row2" key={i}>
                  <button
                    className="btn"
                    onClick={() =>
                      tell(
                        restore(s)
                          ? "Position restored"
                          : "Record no longer available",
                      )
                    }
                  >
                    {s.note}
                  </button>
                  <small>{new Date(s.time).toLocaleString()}</small>
                  <button
                    className="btn"
                    onClick={() => commit(sessions.filter((x) => x !== s))}
                  >
                    Remove session
                  </button>
                </div>
              ))}
            </>
          )}
        </>
      )}
    </div>
  );
}
