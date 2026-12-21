import React, { useState, useEffect, useMemo } from "react";
import {
  SkipBack,
  SkipForward,
  Pause,
  Play,
  RotateCcw,
  MapPin,
  ShieldBan,
  KeyRound,
} from "lucide-react";
import { SourceEvidence } from "./ui";
import { replayHistory, located, networkTags } from "../shared.mjs";
import { ReplayChart } from "./Command.jsx";
import { World } from "./Map";
import { Explorer, selectedRows } from "./Explorer";
import { Period } from "./Customize";

function localDay(ms) {
  const t = new Date(ms);
  return new Date(ms - t.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 10);
}
const stamp = (ms) =>
  new Date(ms).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "medium",
  });
import { campaigns } from "./revision.mjs";
export function Replay({
  state,
  initialCampaign,
  all,
  bans,
  mapProps,
  demo,
  cases,
  profiles,
}) {
  // A live poll must not move the selected historical frame or add records mid-play.
  const [{ rows: saved, undated }] = useState(() =>
    replayHistory(all, bans?.items),
  );
  const [snapshot] = useState(profiles || {}),
    [current, view] = useState(false),
    [highlight, light] = useState(!!initialCampaign);
  const enriched = useMemo(
    () =>
      saved.map((e) => {
        const p = snapshot[e.ip];
        return {
          ...e,
          currentSignals: p ? networkTags([p.signals || {}]) : [],
          currentRisk: p?.tier || "Unknown",
        };
      }),
    [snapshot, saved],
  );
  const [groups] = useState(() => campaigns(saved, state.threats));
  const [group, pick] = useState(initialCampaign || null),
    [heat, glow] = useState(false),
    [tour, travel] = useState(false);
  const focusIPs = useMemo(
    () => (group?.links ? new Set(group.ips) : null),
    [group],
  );
  const masked = mapProps.p.mask || mapProps.p.privacy;
  const rows = useMemo(() => {
    const base = current ? enriched : saved;
    if (!group || masked) return base;
    const ips = new Set(group.ips);
    return base.filter(
      (e) => ips.has(e.ip) && e.time >= group.first && e.time <= group.last,
    );
  }, [current, group, masked, saved, enriched]);

  const countries = useMemo(() => {
    const counts = new Map();
    for (const e of rows)
      if (e.country) counts.set(e.country, (counts.get(e.country) || 0) + 1);
    return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [rows]);
  const first = localDay(rows[0]?.time ?? Date.now()),
    last = localDay(rows.at(-1)?.time ?? Date.now());
  const [[a, b], dates] = useState([first, last]);
  const [source, filter] = useState("all");
  const [playing, play] = useState(false);
  const [index, seek] = useState(0);
  const [speed, rate] = useState(mapProps.p.speed || 1);
  const [filters, setFilters] = useState({}),
    [cinema, screen] = useState(false);
  const box = React.useRef(null);
  const items = useMemo(
    () => selectedRows(rows, source, filters),
    [rows, source, filters],
  );
  useEffect(() => {
    if (!cinema) return;
    const off = () => {
        if (!document.fullscreenElement) screen(false);
      },
      key = (e) => {
        if (e.key === "Escape") {
          screen(false);
          if (document.fullscreenElement === box.current)
            document.exitFullscreen().catch(() => {});
        }
      };
    document.addEventListener("fullscreenchange", off);
    window.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("fullscreenchange", off);
      window.removeEventListener("keydown", key);
    };
  }, [cinema]);
  function restore(s) {
    pick(null);
    const subset = selectedRows(
      s.current ? enriched : saved,
      s.source,
      s.filters,
    ).filter((e) => localDay(e.time) >= s.a && localDay(e.time) <= s.b);
    const target = subset.findIndex((e) => e.time === s.time) + s.n;
    if (target < 0 || subset[target]?.time !== s.time) return false;
    view(!!s.current);
    dates([s.a, s.b]);
    filter(s.source);
    setFilters(s.filters);
    rate(s.speed);
    jump(target);
    return true;
  }
  const records = useMemo(() => {
    const start = new Date(a + "T00:00").getTime(),
      end = new Date(b + "T23:59:59.999").getTime();
    return items.filter((e) => e.time >= start && e.time <= end);
  }, [a, b, items]);
  const selected = records[index],
    total = records.length;
  const mapped = useMemo(() => records.filter(located).length, [records]);
  const visible = useMemo(
    () => records.slice(0, index + 1).reverse(),
    [records, index],
  );
  function jump(to) {
    play(false);
    seek(to);
  }
  useEffect(() => {
    if (!playing) return;
    if (index >= total - 1) {
      play(false);
      return;
    }
    // In overview mode, batch dense histories but include every intervening point.
    const batch = speed === 0 ? Math.ceil((total - 1) / 240) : 1;
    const delay =
      speed === 0 ? 60000 / Math.ceil((total - 1) / batch) : 1500 / speed;
    const t = setTimeout(() => seek(Math.min(index + batch, total - 1)), delay);
    return () => clearTimeout(t);
  }, [playing, index, speed, total]);
  function toggle() {
    if (index === total - 1) seek(0);
    play(!playing);
  }
  const position =
    selected && [selected.city, selected.country].filter(Boolean).join(", ");
  return (
    <section
      ref={box}
      className={"replay" + (cinema ? " cinema2" : "")}
      aria-label="Historical replay"
    >
      {group?.links && !masked && (
        <div className="ciSummary">
          <b>Campaign · {group.links.join(" · ")}</b> {group.ips.length} sources
          · {group.strength} · dated activity
        </div>
      )}
      <div className="card replayControls">
        <div className="replayFilters">
          <select
            aria-label="Replay source"
            value={source}
            onChange={(e) => {
              jump(0);
              filter(e.target.value);
            }}
          >
            <option value="all">Attempts and HA bans</option>
            <option value="attempts">Login attempts only</option>
            <option value="bans">HA bans only</option>
          </select>
          <Period
            a={a}
            b={b}
            set={(value) => {
              jump(0);
              dates(value);
            }}
          />
          <button
            className="btn"
            onClick={() => {
              jump(0);
              pick(null);
              dates([
                localDay(saved[0]?.time ?? Date.now()),
                localDay(saved.at(-1)?.time ?? Date.now()),
              ]);
              filter("all");
              view(false);
              light(false);
              setFilters({});
            }}
          >
            All history
          </button>
          <button
            className="btn"
            onClick={() => {
              if (cinema) {
                if (document.fullscreenElement === box.current)
                  document.exitFullscreen().catch(() => {});
                screen(false);
              } else {
                screen(true);
                box.current.requestFullscreen?.().catch(() => {});
              }
            }}
          >
            {cinema ? "Exit cinema" : "Cinema view"}
          </button>
        </div>
        {!cinema && (
          <>
            <div className="workChips">
              {!masked && (
                <>
                  <div className="workToggle">
                    {["Saved evidence", "Current review"].map((label, i) => (
                      <button
                        key={label}
                        aria-pressed={current === !!i}
                        onClick={() => {
                          view(!!i);
                          setFilters({ ...filters, signals: "", risk: "" });
                          jump(0);
                        }}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <button
                    aria-pressed={highlight}
                    onClick={() => light(!highlight)}
                  >
                    Highlight shared ASN
                  </button>
                </>
              )}
            </div>
            {!masked && (
              <>
                <small>
                  {current
                    ? "Signals and priority at replay opening. Locations and event dates remain historical."
                    : "Filters use saved event and ban evidence. Ban checks can postdate the ban."}
                </small>
                <div className="workChips">
                  {countries.map(([country, count]) => (
                    <button
                      key={country}
                      aria-pressed={filters.country === country}
                      onClick={() => {
                        setFilters({
                          ...filters,
                          country: filters.country === country ? "" : country,
                        });
                        jump(0);
                      }}
                    >
                      {country} · {count}
                    </button>
                  ))}
                  {highlight && selected?.asn && (
                    <span>
                      AS{selected.asn} ·{" "}
                      {
                        new Set(
                          visible
                            .filter((e) => e.asn === selected.asn)
                            .map((e) => e.ip),
                        ).size
                      }{" "}
                      sources in frame
                    </span>
                  )}
                </div>
              </>
            )}
            <div className="workChips revPlayback">
              <button aria-pressed={heat} onClick={() => glow(!heat)}>
                Activity heat
              </button>
              <button
                disabled={!total}
                aria-pressed={tour}
                onClick={() => {
                  travel(!tour);
                  if (!tour) {
                    seek(0);
                    play(true);
                    glow(true);
                    light(true);
                  } else play(false);
                }}
              >
                {tour ? "Leave globe tour" : "Globe tour"}
              </button>
              {heat && (
                <small>
                  Size shows volume. Brighter halos mark the last hour of
                  replay.
                </small>
              )}
              {!masked && !!(groups.length || group) && (
                <select
                  aria-label="Possible campaign"
                  value={group ? String(groups.indexOf(group)) : ""}
                  onChange={(e) => {
                    const v = e.target.value,
                      g = v === "" ? null : groups[Number(v)];
                    pick(g);
                    setFilters({});
                    filter("all");
                    jump(0);
                    dates([
                      localDay(g?.first || saved[0]?.time || Date.now()),
                      localDay(g?.last || saved.at(-1)?.time || Date.now()),
                    ]);
                  }}
                >
                  <option value="">All activity</option>
                  {group && !groups.includes(group) && (
                    <option value="-1" disabled>
                      Selected group · {group.ips.length} IPs
                    </option>
                  )}
                  {groups.map((g, i) => (
                    <option key={i} value={i}>
                      Possible group · {g.ips.length} IPs · {stamp(g.first)}
                    </option>
                  ))}
                </select>
              )}
              {!masked && selected && (
                <button
                  onClick={() => {
                    jump(index);
                    mapProps.go(13, { sourceIp: selected.ip });
                  }}
                >
                  Review this source
                </button>
              )}
            </div>
            {!group && (
              <Explorer
                current={current}
                {...{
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
                }}
              />
            )}
          </>
        )}
        {Object.values(filters).some(Boolean) && (
          <small>
            Active filters ·{" "}
            {Object.values(filters).filter(Boolean).join(" / ")}
          </small>
        )}
        {selected ? (
          <>
            <ReplayChart {...{ records, index, jump, cases, demo, masked }} />
            <div className="replayTransport">
              <button
                className="btn"
                title="Restart replay"
                onClick={() => jump(0)}
              >
                <RotateCcw />
              </button>
              <button
                className="btn"
                title="Previous record"
                disabled={!index}
                onClick={() => jump(index - 1)}
              >
                <SkipBack />
              </button>
              <button className="primary" disabled={total < 2} onClick={toggle}>
                {playing ? <Pause /> : <Play />}
                {playing
                  ? "Pause"
                  : total > 1 && index === total - 1
                    ? "Replay"
                    : "Play"}
              </button>
              <button
                className="btn"
                title="Next record"
                disabled={index === total - 1}
                onClick={() => jump(index + 1)}
              >
                <SkipForward />
              </button>
              <input
                type="range"
                aria-label="Replay position"
                aria-valuetext={stamp(selected.time)}
                min="1"
                max={total}
                value={index + 1}
                onChange={(e) => jump(+e.target.value - 1)}
              />
              <span>
                {index + 1} / {total}
              </span>
              <select
                aria-label="Replay speed"
                value={speed}
                onChange={(e) => rate(+e.target.value)}
              >
                {[0.5, 1, 2, 4, 8].map((x) => (
                  <option key={x} value={x}>
                    {x}×
                  </option>
                ))}
                <option value="0">~1 min</option>
              </select>
            </div>
            <div className="replayFocus">
              {selected.ban ? <ShieldBan /> : <KeyRound />}
              <strong>{selected.ban ? "HA ban" : "Login attempt"}</strong>
              <time dateTime={new Date(selected.time).toISOString()}>
                {stamp(selected.time)}
              </time>
              <span>
                <MapPin />
                {position || "Unknown location"}
                {!located(selected) && " · No map pin"}
              </span>
              {!masked && <code>{selected.ip}</code>}
              <button
                className="btn"
                disabled={masked && !!selected.ban}
                title={
                  masked && selected.ban
                    ? "Turn off masking to inspect this ban"
                    : undefined
                }
                onClick={() => {
                  play(false);
                  selected.ban
                    ? mapProps.go(5, { review: selected.ip })
                    : mapProps.open(selected);
                }}
              >
                {selected.ban ? "View ban" : "View event"}
              </button>
            </div>
            {!masked && <SourceEvidence detail record={selected} />}
            {!masked && selected.ban && (
              <div className="replayFacts">
                {[
                  selected.asn && "AS" + selected.asn,
                  selected.org,
                  selected.abuse != null &&
                    "Abuse confidence " + selected.abuse + "%",
                  selected.reports != null && selected.reports + " reports",
                  selected.observed &&
                    "Reputation checked " + stamp(selected.observed),
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </div>
            )}
          </>
        ) : (
          <p role="status">
            No dated records in this selection. Review existing bans in
            Blocklist or choose another date range.
          </p>
        )}
      </div>
      {selected && (
        <World
          {...mapProps}
          full
          replay
          heatTime={heat ? selected.time : 0}
          focusIPs={!masked && focusIPs}
          focusASN={highlight && !masked ? selected?.asn : null}
          timeline={[source, a, b, JSON.stringify(filters), index].join("/")}
          p={{
            ...mapProps.p,
            ...(tour && { map: "Globe" }),
            privacy: masked,
            mask: masked,
            speed: speed || 8,
          }}
          playbackActive={playing}
          pauseReplay={() => play(false)}
          inspect={(e) => {
            play(false);
            if (e.ban) mapProps.go(5, { review: e.ip });
            else mapProps.open(e);
          }}
          events={visible}
          start={records[0].time}
          end={selected.time}
          open={(e) => jump(records.indexOf(e))}
        />
      )}
      <p>
        {demo ? "Simulation · " : ""}
        {mapped} of {total} records have coordinates.{" "}
        {undated > 0 && undated + " reviewed bans without dates excluded. "}
        Replay skips idle time and uses saved evidence. A ban marks when HA
        blocked an IP. It does not establish who made a request or when
        individual attempts occurred.
      </p>
    </section>
  );
}
