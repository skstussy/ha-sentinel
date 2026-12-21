import { Pulse } from "./Revision.jsx";
import { Changes, Spark } from "./Evidence";
import React, { useMemo, useState, useEffect, useRef } from "react";
import {
  MonitorPlay,
  ChevronLeft,
  ChevronRight,
  ChevronDown,
  ChevronUp,
  Pause,
  Play,
  X,
  Activity,
  ShieldAlert,
  Radio,
  Sunrise,
  ArrowRight,
  ScanSearch,
  Globe2,
  History,
} from "lucide-react";
import { Layout, Inspector, Ranking, Feed, Radar, Trends } from "./Studio";
import { World } from "./Map";
import { NetworkGroups } from "./Workspace";
import { daily, banRecords, timeBins, bookmarkKeys } from "./insights.mjs";
import { SourceEvidence, Badge, num, ago, Flag } from "./ui";
import { day, replayHistory } from "../shared.mjs";

const compactRows = 7;

export function Briefing({ state, go, open, wall = false, masked = false }) {
  const [offset, select] = useState(0);
  const info = useMemo(() => daily(state, offset), [state, offset]);
  const { unique, rows, prior, start, end, bans, fresh, high } = info;
  const date = new Date(start).toLocaleDateString(undefined, {
    dateStyle: "medium",
  });
  return (
    <section className="card opsCard briefing">
      <div className="opsHead">
        <h2>
          <Sunrise />
          Daily briefing
        </h2>
        {!wall && (
          <select
            aria-label="Briefing date"
            value={offset}
            onChange={(e) => select(+e.target.value)}
          >
            {[
              "Today",
              "Yesterday",
              ...Array.from({ length: 5 }, (_, i) => {
                const d = new Date(state.now);
                d.setDate(d.getDate() - i - 2);
                return d.toLocaleDateString(undefined, { dateStyle: "medium" });
              }),
            ].map((title, i) => (
              <option key={i} value={i}>
                {title}
              </option>
            ))}
          </select>
        )}
      </div>
      <p>
        {date} · Local time · {offset ? "Full day" : "So far"}
      </p>
      <div className="briefNumbers">
        <strong>{num(rows.length)}</strong> failures from {num(unique)} IPs
      </div>
      <p>
        {num(prior)} failures on the preceding day. {num(fresh)} IPs first seen
        in loaded history. {num(bans.length)} dated HA bans.
      </p>
      <div className="briefAdvice">
        {!state.health.connected && !state.demo && (
          <b>Check the disconnected HA stream before interpreting gaps.</b>
        )}
        <div>
          {high.length
            ? num(high.length) +
              " unresolved failures at or above your alert threshold. Review the highest score first."
            : "No unresolved failures at your alert threshold in the loaded period."}
        </div>
        {bans.length > 0 && (
          <div>
            Compare ban times with device activity before removing a block.
          </div>
        )}
        {fresh > 0 && (
          <div>Check unfamiliar networks and repeated client failures.</div>
        )}
        {!fresh && !high.length && !bans.length && (
          <div>Check the last stream update and confirm your alert routes.</div>
        )}
      </div>
      {state.truncated && (
        <p>Older activity may be outside the loaded records.</p>
      )}
      {!wall && (
        <div className="opsLinks">
          {high.length > 0 && !masked && (
            <button className="btn" onClick={() => open(high[0])}>
              Review highest score
            </button>
          )}
          <button className="btn" onClick={() => go(3, { a: start, b: end })}>
            Day’s attempts
            <ArrowRight />
          </button>
          {bans.length > 0 && (
            <button className="btn" onClick={() => go(5)}>
              Review bans
            </button>
          )}
        </div>
      )}
    </section>
  );
}

function Metric({ name, value, note, warn, children }) {
  const [display, setDisplay] = useState(value);
  useEffect(() => {
    if (display === value) return;
    if (
      document.documentElement.dataset.calm === "true" ||
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ) {
      setDisplay(value);
      return;
    }
    let frame;
    const start = performance.now();
    function count(t) {
      const f = Math.min(1, Math.max(0, (t - start) / 360));
      setDisplay(Math.round(display + (value - display) * (1 - (1 - f) ** 3)));
      if (f < 1) frame = requestAnimationFrame(count);
    }
    frame = requestAnimationFrame(count);
    return () => cancelAnimationFrame(frame);
  }, [value]);
  return (
    <div className={"opsStat" + (warn ? " alertStat" : "")}>
      <span>{name}</span>
      <strong key={value}>{num(display)}</strong>
      <small>{note}</small>
      {children}
    </div>
  );
}
const views = ["Map", "Trends", "Briefing"];
export function Command({
  state,
  mapProps,
  go,
  open,
  now,
  err,
  wall,
  setWall,
}) {
  const [scene, pick] = useState(0),
    [running, cycle] = useState(true),
    [delay, rate] = useState(20);
  const [mode, switchMap] = useState(mapProps.p.eco ? "Theme" : "Globe");
  const box = useRef();
  const { all, health, totals, demo } = state;
  const masked = wall || mapProps.p.mask || mapProps.p.privacy;
  const recent = useMemo(
    () => all.filter((e) => e.time > state.now - day),
    [all, state.now],
  );
  const sources = useMemo(() => new Set(recent.map((e) => e.ip)), [recent]);
  const countries = useMemo(
    () => new Set(recent.filter((e) => e.cc).map((e) => e.cc)),
    [recent],
  );
  const bans = useMemo(() => banRecords(state.bans), [state.bans]);
  const [source, choose] = useState("auto");
  const [allReviews, setAllReviews] = useState(false);
  const reviewed = useMemo(
    () => replayHistory([], state.bans?.items).rows.reverse(),
    [state.bans],
  );
  const showBans =
    reviewed.length > 0 &&
    (source === "bans" || (source === "auto" && !recent.length));
  const [peek, inspect] = useState(null),
    [country, changeCountry] = useState("");
  useEffect(() => {
    if (masked) inspect(null);
  }, [masked]);
  useEffect(() => changeCountry(""), [source, showBans]);
  const layer = showBans ? reviewed : recent;
  const visible = useMemo(
    () =>
      !country || wall
        ? layer
        : layer.filter((e) => (e.country || "Unknown") === country),
    [layer, country, wall],
  );
  const latest = useMemo(() => {
    const unique = new Map();
    for (const e of visible) {
      if (!unique.has(e.ip)) unique.set(e.ip, e);
      if (!showBans && unique.size === compactRows) break;
    }
    return [...unique.values()];
  }, [visible, showBans]);
  const expandable = showBans && !wall && latest.length > compactRows;
  const expanded = expandable && allReviews;
  const rows = expanded ? latest : latest.slice(0, compactRows);
  function investigate(e) {
    if (masked) return;
    inspect(e);
  }
  const stream = err
    ? "Disconnected"
    : demo
      ? "Simulation"
      : health.connected
        ? "Stream live"
        : "Stream offline";
  const focus = totals.threat_score || 0;
  const warning = focus > 0 && focus >= state.config.threshold;
  function stop() {
    if (box.current && document.fullscreenElement === box.current)
      document.exitFullscreen?.().catch(() => {});
    setWall(false);
    pick(0);
  }
  useEffect(() => {
    if (!wall) return;
    const key = (e) => {
      if (e.key === "Escape") stop();
    };
    const change = () => {
      if (!document.fullscreenElement) stop();
    };
    window.addEventListener("keydown", key);
    document.addEventListener("fullscreenchange", change);
    return () => {
      window.removeEventListener("keydown", key);
      document.removeEventListener("fullscreenchange", change);
    };
  }, [wall]);
  useEffect(() => {
    if (!wall || !running) return;
    const id = setInterval(
      () => pick((v) => (v + 1) % views.length),
      delay * 1000,
    );
    return () => clearInterval(id);
  }, [wall, running, delay]);
  const scroll = (d) => {
    cycle(false);
    pick((v) => (v + d + views.length) % views.length);
  };
  const map = (
    <World
      key={mode + "-" + wall + showBans}
      {...mapProps}
      events={visible}
      open={investigate}
      reviewsOnly={showBans}
      start={showBans ? (visible.at(-1)?.time ?? state.now) : state.now - day}
      end={state.now}
      p={{ ...mapProps.p, map: mode, mask: masked, privacy: masked }}
      config={{
        ...mapProps.config,
        destination: !masked && mapProps.config.destination,
      }}
      command
      wall={wall}
      expand={wall ? undefined : () => go(2, showBans ? { replay: true } : {})}
    />
  );
  const metrics = (
    <div className="opsStats">
      <Metric
        name="Threat score"
        value={focus}
        note="Peak unresolved · 1h"
        warn={warning}
      />
      <Metric name="Failed logins" value={recent.length} note="Last 24 hours">
        <Spark events={recent} now={now} />
      </Metric>
      <Metric
        name="Source IPs"
        value={sources.size}
        note={countries.size + " known countries"}
      />
      <Metric
        name="Open incidents"
        value={totals.active_incidents || 0}
        note="All retained activity"
      />
      <Metric
        name="Blocked IPs"
        value={
          totals.blocked_ips ??
          state.policy.filter((r) => r.status !== "trusted").length
        }
        note={bans.length + " reviewed HA bans"}
      />
    </div>
  );
  const queue = (
    <section className="card opsCard watchList">
      <div className="opsHead">
        <h2>
          <Activity />
          {showBans ? "Recent ban reviews" : "Latest sources"}
        </h2>
        {expandable ? (
          <button
            className="btn"
            aria-expanded={expanded}
            aria-controls="command-review-rows"
            onClick={() => setAllReviews(!expanded)}
          >
            {expanded ? <ChevronUp /> : <ChevronDown />}
            {expanded ? "Show fewer" : "Show all " + num(latest.length)}
          </button>
        ) : (
          <small>{showBans ? "By ban time" : "24 hours"}</small>
        )}
      </div>
      {expandable && (
        <small>
          By ban time · {num(rows.length)} of {num(latest.length)} IPs
        </small>
      )}
      <div
        id="command-review-rows"
        className={expanded ? "expandedReviews" : undefined}
      >
        {rows.map((e) => (
          <button disabled={masked} key={e.id} onClick={() => investigate(e)}>
            <Flag cc={e.cc} />
            <span>
              <b>{e.country || "Unknown location"}</b>{" "}
              {!masked && <SourceEvidence record={e} />}
              {!masked && !wall && state.profiles?.[e.ip]?.positive > 0 && (
                <small className="evTag">{state.profiles[e.ip].label}</small>
              )}
              <small>
                {masked ? (e.ban ? "HA ban" : e.method) : e.ip} ·{" "}
                {ago(e.time, now)}
              </small>
            </span>
            {e.ban ? <small>HA ban</small> : <Badge e={e} />}
          </button>
        ))}
      </div>
      {!visible.length && (
        <div className="quietScene">
          <Radio />
          {country && !wall
            ? "No matching sources."
            : "No recorded failures in the last 24 hours."}
          {!!bans.length && !wall && (
            <button className="btn" onClick={() => go(2, { replay: true })}>
              Replay reviewed bans
            </button>
          )}
        </div>
      )}
    </section>
  );
  const tiles = [
    <div className="commandMap">
      {!wall && (
        <div className="mapChoice">
          <button
            aria-pressed={mode === "Globe"}
            onClick={() => switchMap("Globe")}
          >
            <Globe2 />
            Globe
          </button>
          <button
            aria-pressed={mode === "Theme"}
            onClick={() => switchMap("Theme")}
          >
            Flat map
          </button>
          {!!reviewed.length && (
            <select
              aria-label="Command map source"
              value={source}
              onChange={(e) => choose(e.target.value)}
            >
              <option value="auto">Auto</option>
              <option value="recent">Last 24 hours</option>
              <option value="bans">Reviewed bans</option>
            </select>
          )}
        </div>
      )}
      {map}
    </div>,
    queue,
    <section className="card opsCard trendCard">
      <h2>
        <Activity />
        Activity by hour
      </h2>
      <HourChart
        events={recent}
        end={state.now}
        onPick={!wall ? (a, b) => go(3, { a, b }) : null}
      />
    </section>,
    <NetworkGroups
      compact={wall}
      records={visible}
      masked={masked}
      choose={(ip) => go(4, { sourceIp: ip })}
    />,
    <Briefing {...{ state, open, go, wall, masked }} />,
    <section className="card opsCard">
      <h2>
        <ShieldAlert />
        Incident queue
      </h2>
      {state.cases
        .filter((c) => ["Open", "Investigating"].includes(c.stage))
        .slice(0, 4)
        .map((c) => (
          <div key={c.id} className="evidenceLine">
            <strong>{masked ? "Incident" : c.ip}</strong>
            <span>
              {c.attempts} attempts · {c.stage}
            </span>
            <b>{c.score}/100</b>
          </div>
        ))}
      {!totals.active_incidents && <p>No open incidents.</p>}
      <button className="btn" onClick={() => go(10)}>
        Manage incidents
        <ArrowRight />
      </button>
    </section>,
    <Radar
      recent={recent}
      now={now}
      calm={mapProps.p.calm || mapProps.p.eco}
    />,
    <Ranking items={layer} country={country} change={changeCountry} />,
    <Trends state={state} />,
    <Feed state={state} inspect={investigate} masked={masked} />,
  ];
  return (
    <section
      ref={box}
      className={"command" + (wall ? " wallDisplay" : "")}
      aria-label="Security command center"
    >
      <div className="commandBar">
        <div className="opsHead">
          <Radio />
          <strong>{wall ? "HA Sentinel · " + views[scene] : stream}</strong>
          {wall && <small>{stream}</small>}
          <time>{new Date(now).toLocaleTimeString()}</time>
        </div>
        {wall ? (
          <div className="opsLinks">
            <button
              className="btn"
              title="Previous display"
              onClick={() => scroll(-1)}
            >
              <ChevronLeft />
            </button>
            <button
              className="btn"
              title={running ? "Pause rotation" : "Resume rotation"}
              onClick={() => cycle(!running)}
            >
              {running ? <Pause /> : <Play />}
            </button>
            <button
              className="btn"
              title="Next display"
              onClick={() => scroll(1)}
            >
              <ChevronRight />
            </button>
            <select
              aria-label="Display interval"
              value={delay}
              onChange={(e) => rate(+e.target.value)}
            >
              {[10, 20, 30, 60].map((v) => (
                <option key={v} value={v}>
                  {v}s
                </option>
              ))}
            </select>
            <button className="btn" onClick={stop}>
              <X />
              Exit display
            </button>
          </div>
        ) : (
          <div className="opsLinks">
            <button className="btn" onClick={() => go(2, { replay: true })}>
              <History />
              Replay
            </button>
            <button className="btn" onClick={() => go(4)}>
              <ScanSearch />
              Investigate
            </button>
            <button
              className="primary"
              onClick={() => {
                pick(0);
                cycle(true);
                setWall(true);
                if (!document.fullscreenElement)
                  box.current?.requestFullscreen?.().catch(() => {});
              }}
            >
              <MonitorPlay />
              Wall display
            </button>
          </div>
        )}
      </div>
      {wall && ((!health.connected && !demo) || err || state.truncated) && (
        <small>
          {err || (!health.connected && !demo)
            ? "Stream unavailable · Last known data. "
            : ""}
          {state.truncated ? "Showing a limited history." : ""}
        </small>
      )}
      {warning && (
        <div className="watchAlert">
          <ShieldAlert />
          Alert threshold reached · Check unresolved events from the last hour
        </div>
      )}
      <div className={warning ? "pulseRisk" : ""}>{metrics}</div>

      {!masked && !wall && <Pulse state={state} go={go} rows={bans} />}
      {!masked && !wall && <Changes state={state} go={go} />}
      {!wall && country && (
        <button className="btn" onClick={() => changeCountry("")}>
          Clear country · {country}
        </button>
      )}
      {wall ? (
        <div className="ciWall" key={scene}>
          <div className="ciSummary">
            <Radio size={16} />
            <strong>Last 24 hours</strong> {recent.length} failures ·{" "}
            {sources.size} sources ·{" "}
            {recent.filter((e) => !e.status && e.score >= 60).length} high
            priority open ·{" "}
            {
              Object.values(state.profiles || {}).filter((p) => p.disputed)
                .length
            }{" "}
            current VPN disputes
          </div>
          <div className="commandScene">
            {scene === 0 ? (
              tiles[0]
            ) : scene === 1 ? (
              <>
                {tiles[2]}
                {tiles[3]}
              </>
            ) : (
              <>
                {tiles[4]}
                {queue}
              </>
            )}
          </div>
        </div>
      ) : (
        <Layout p={mapProps.p} update={mapProps.updateDevice}>
          {tiles}
        </Layout>
      )}
      {peek && !masked && (
        <Inspector
          e={peek}
          state={state}
          close={() => inspect(null)}
          go={go}
          open={open}
        />
      )}
    </section>
  );
}
function HourChart({ events, end, onPick }) {
  const bins = Array(24).fill(0),
    hour = day / 24;
  for (const e of events)
    bins[Math.max(0, Math.min(23, Math.floor((e.time - end + day) / hour)))]++;
  const peak = Math.max(...bins);
  return (
    <>
      <p>Peak {num(peak)} failures in one hour</p>
      <div className="hourBins">
        {bins.map((n, i) => {
          const a = end - day + hour * i;
          return (
            <button
              disabled={!onPick}
              key={i}
              title={new Date(a).toLocaleTimeString() + " · " + n + " failures"}
              style={{
                height: Math.max(3, (n / Math.max(1, peak)) * 100) + "%",
              }}
              onClick={() => onPick(a, a + hour)}
            />
          );
        })}
      </div>
      <div className="opsHead">
        <small>24 hours ago</small>
        <small>Now</small>
      </div>
    </>
  );
}

export function ReplayChart({ records, index, jump, cases, demo, masked }) {
  const id = "sentinel-marks-" + (demo ? "demo" : "live");
  const [marks, save] = useState(() => {
    try {
      const v = JSON.parse(localStorage.getItem(id) || "[]");
      return Array.isArray(v)
        ? v.filter((x) => typeof x === "string").slice(0, 80)
        : [];
    } catch {
      return [];
    }
  });
  const [warning, warn] = useState(false);
  const keys = useMemo(() => bookmarkKeys(records), [records]);
  const selected = keys[index];
  const saved = marks.includes(selected);
  function bookmark() {
    const updated = saved
      ? marks.filter((v) => v !== selected)
      : [selected, ...marks].slice(0, 80);
    save(updated);
    try {
      localStorage.setItem(id, JSON.stringify(updated));
    } catch {
      warn(true);
    }
  }
  const bins = useMemo(
    () => timeBins(records, 36, new Set(cases.map((c) => c.id))),
    [records, cases],
  );
  const peak = Math.max(...bins.map((b) => b.attempts + b.bans));
  const links = useMemo(() => {
    const set = new Set(marks);
    return keys.map((key, i) => (set.has(key) ? i : -1)).filter((i) => i >= 0);
  }, [keys, marks]);
  const date = (i) => new Date(records[i].time).toLocaleString();
  return (
    <div className="replayChart">
      <div className="timeBuckets" aria-label="Activity by time">
        {bins.map((b, i) => {
          const n = b.attempts + b.bans;
          const text = n
            ? date(b.first) +
              " · " +
              b.attempts +
              " attempts · " +
              b.bans +
              " bans · " +
              b.incidents +
              " incidents"
            : "No records";
          return (
            <button
              key={i}
              title={text}
              disabled={!n}
              aria-pressed={index >= b.first && index <= b.last}
              onClick={() => jump(b.firstIncident ?? b.first)}
            >
              {!!b.incidents && <strong />}
              <span
                style={{
                  height: n
                    ? Math.max(10, 100 * Math.sqrt(n / peak)) + "%"
                    : "2px",
                  background: !n
                    ? "var(--line)"
                    : b.bans === n
                      ? "#a67bf0"
                      : b.high
                        ? "#fa765e"
                        : "var(--accent)",
                }}
              />
            </button>
          );
        })}
      </div>
      <div className="opsHead">
        <small>
          {new Date(records[0].time).toLocaleDateString()} –{" "}
          {new Date(records.at(-1).time).toLocaleDateString()} · ◆ Incident in
          selection
        </small>
        {!masked && (
          <div className="opsLinks">
            <button className="link" aria-pressed={saved} onClick={bookmark}>
              {saved ? "★ Remove bookmark" : "☆ Bookmark"}
            </button>
            <select
              aria-label="Replay bookmarks"
              value=""
              onChange={(e) => {
                if (e.target.value !== "") jump(+e.target.value);
              }}
            >
              <option value="">Bookmarks ({links.length})</option>
              {links.map((i) => (
                <option key={i} value={i}>
                  {date(i)} · {records[i].ban ? "Ban" : "Attempt"}
                </option>
              ))}
            </select>
            {warning && <small>Bookmarks are temporary on this device.</small>}
          </div>
        )}
      </div>
    </div>
  );
}
