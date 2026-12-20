import React, { useState, useRef, useMemo, useEffect } from "react";
import {
  geoEquirectangular,
  geoPath,
  geoOrthographic,
  geoDistance,
  geoCircle,
  geoGraticule10,
} from "d3-geo";
import { feature } from "topojson-client";
import world from "world-atlas/countries-110m.json";
import {
  Plus,
  Minus,
  LocateFixed,
  Maximize,
  Layers,
  Play,
  Pause,
  House,
  Globe2,
} from "lucide-react";
import { Badge, ClusterPanel, ipCount, pinColor, place } from "./Clusters.jsx";
import { mapClusters, clusterView } from "./clusters.mjs";
import { levels, severity, colors, located } from "../shared.mjs";
const project = geoEquirectangular()
  .scale(1000 / (Math.PI * 2))
  .translate([500, 239]);
const path = geoPath(project);
const features = feature(world, world.objects.countries).features.filter(
  (f) => f.id != "010",
);
const countries = features.map((f) => [f.properties.name, path(f)]);
const aliases = {
  "United States": "United States of America",
  Türkiye: "Turkey",
  "South Korea": "South Korea",
};
const base = (
  <g>
    {countries.map(([name, d]) => (
      <path
        key={name}
        d={d}
        fill="var(--land,#193752)"
        stroke="var(--border,#325775)"
        vectorEffect="non-scaling-stroke"
        strokeWidth=".65"
      />
    ))}
  </g>
);
const dots = (
  <g>
    {countries.map(([name, d]) => (
      <path key={name} d={d} />
    ))}
  </g>
);
export function World({
  events,
  config,
  open,
  expand,
  small = false,
  full = false,
  replay = false,
  pauseReplay,
  inspect,
  timeline,
  playbackActive,
  periodKey,
  start,
  end,
  p = {},
  policy = [],
  go,
  updateDevice,
}) {
  const [angle, rotate] = useState([0, -15]),
    [risk, level] = useState(""),
    [access, block] = useState("");
  const globe = p.map === "Globe";
  const filtered = useMemo(
    () =>
      events.filter(
        (e) =>
          (!risk || severity(e.score) === risk) &&
          (!access ||
            policy.some((r) => r.ip === e.ip && r.status !== "trusted") ===
              (access === "Blocked")),
      ),
    [risk, access, events, policy],
  );
  const projection = useMemo(
    () =>
      globe
        ? geoOrthographic().translate([500, 210]).scale(207).rotate(angle)
        : project,
    [globe, angle],
  );
  const draw = useMemo(() => geoPath(projection), [projection]);
  const visible = (x, y) =>
    !globe || geoDistance([x, y], [-angle[0], -angle[1]]) < Math.PI / 2;
  const radius = config.radius || 0;
  const lat = radius
    ? (Math.round((config.lat * 111) / radius) * radius) / 111
    : config.lat;
  const step = radius / Math.max(10, 111 * Math.cos((lat * Math.PI) / 180));
  const lon = step ? Math.round(config.lon / step) * step : config.lon;
  const showHome = config.destination && visible(lon, lat);
  function drill(name) {
    const country = filtered.find(
      (e) => (aliases[e.country] || e.country) === name,
    )?.country;
    if (replay && country) open(filtered.find((e) => e.country === country));
    else if (country && go)
      go(3, { country, a: start, b: end + 1, level: risk });
  }

  const [heat, setHeat] = useState(false),
    [pos, setPos] = useState(100),
    [playing, play] = useState(false),
    [hover, tip] = useState(null);
  const home = projection([lon, lat]);
  const reset = () =>
    small && events[0]?.lat != null
      ? { c: project([events[0].lon, events[0].lat]), k: 4 }
      : { c: [500, 210], k: 1 };
  const [v, view] = useState(reset),
    drag = useRef(null),
    svg = useRef();
  useEffect(() => {
    if (!playing) return;
    const t = setInterval(
      () => setPos((x) => Math.min(100, x + 1)),
      160 / (p.speed || 1),
    );
    return () => clearInterval(t);
  }, [playing, p.speed]);
  useEffect(() => {
    if (pos === 100) play(false);
  }, [pos]);
  const when = replay ? end : start + ((end - start) * pos) / 100;
  const masked = small || p.mask || p.privacy;
  const [selection, select] = useState(null);
  const [highlight, highlightIp] = useState(null);
  const dotsId = React.useId();
  const [size, measure] = useState({ width: 1050, height: 440 });
  const motion = useRef(),
    origin = useRef();
  const wide = size.width >= 790;
  const unit = Math.max(
    0.8,
    1 / Math.min(size.width / 1050, size.height / 440),
  );
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (width && height) measure({ width, height });
    });
    observer.observe(svg.current);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(motion.current);
    };
  }, []);
  function moveTo(target) {
    cancelAnimationFrame(motion.current);
    if (
      p.calm ||
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ) {
      view(target);
      return;
    }
    const startTime = performance.now();
    function animate(now) {
      const t = Math.min(1, Math.max(0, (now - startTime) / 400));
      if (t === 1) {
        view(target);
        return;
      }
      const f = t * t * (3 - 2 * t);
      const k = v.k * (target.k / v.k) ** f;
      // Interpolate screen translation so a selected marker stays within the map.
      const c = v.c.map(
        (n, i) =>
          n +
          (target.c[i] - n) *
            (target.k === v.k ? f : (1 - v.k / k) / (1 - v.k / target.k)),
      );
      view({ c, k, spacing: v.k });
      motion.current = requestAnimationFrame(animate);
    }
    motion.current = requestAnimationFrame(animate);
  }
  function closeCluster() {
    if (!selection) return;
    select(null);
    tip(null);
    moveTo(selection.previous);
    if (origin.current?.isConnected)
      origin.current.focus({ preventScroll: true });
    else svg.current.focus({ preventScroll: true });
  }
  function explore(point, element) {
    if (point.members.size === 1) {
      open(point.e);
      return;
    }
    play(false);
    pauseReplay?.();
    tip(null);
    origin.current = element;
    select({
      point,
      previous: selection?.previous || { k: v.k, c: v.c },
      context,
    });
    moveTo(clusterView(point, v.k, size.width, size.height, wide ? 350 : 0));
  }
  // Keep the clicked membership stable while zoom splits the group and live data polls.
  const context = [
    risk,
    access,
    p.map,
    replay ? timeline : pos,
    periodKey,
    wide,
  ].join("|");
  useEffect(() => {
    if (
      selection &&
      (playing || playbackActive || selection.context !== context)
    )
      closeCluster();
  }, [context, selection, playing, playbackActive]);
  useEffect(() => highlightIp(null), [selection]);
  const night = useMemo(() => {
    if (!p.night) return null;
    const t = new Date(when),
      days = (when - Date.UTC(t.getUTCFullYear(), 0, 0)) / 86400000;
    return draw(
      geoCircle()
        .center([
          -(when % 86400000) / 240000,
          -23.44 * Math.sin(((days - 81) * Math.PI) / 182.625),
        ])
        .radius(90)(),
    );
  }, [p.night, when, draw]);
  const shapes = useMemo(
    () =>
      globe ? features.map((f) => [f.properties.name, draw(f)]) : countries,
    [draw, globe],
  );
  const spacing = v.spacing ?? v.k;
  const { points, counts, unique } = useMemo(() => {
    const counts = {};
    const groups = mapClusters(
      filtered,
      (e) => {
        if (e.time > when) return;
        const name = aliases[e.country] || e.country;
        if (e.country) counts[name] = (counts[name] || 0) + 1;
        if (located(e) && visible(e.lon, e.lat))
          return projection([e.lon, e.lat]);
      },
      (40 * unit) / spacing,
    );
    return { ...groups, counts };
  }, [filtered, when, spacing, projection, unit]);
  const max = Math.max(1, ...Object.values(counts));
  function change(k, c = v.c) {
    tip(null);
    const zoom = Math.max(1, Math.min(16, k));
    if (zoom === 1) {
      select(null);
      moveTo({ c: [500, 210], k: 1 });
    } else moveTo({ c, k: zoom });
  }
  function coords(evt) {
    return new DOMPoint(evt.clientX, evt.clientY).matrixTransform(
      svg.current.getScreenCTM().inverse(),
    );
  }
  function pan(evt) {
    if (!drag.current) return;
    const a = drag.current,
      b = coords(evt);
    if (globe && v.k === 1) {
      rotate([
        a.angle[0] + (b.x - a.x) * 0.32,
        Math.max(-89, Math.min(89, a.angle[1] - (b.y - a.y) * 0.32)),
      ]);
      return;
    }
    view({
      k: v.k,
      c: [
        Math.max(0, Math.min(1000, a.c[0] + a.x - b.x)),
        Math.max(0, Math.min(420, a.c[1] + a.y - b.y)),
      ],
    });
  }
  const k = v.k,
    r = 1 / k;
  // Anchor the destination at its geographic point, offset only its label when crowded.
  const iconScale = r * unit;
  const scale = Math.min(size.width / 1050, size.height / 440) * k;
  const onScreen = (x, y) => {
    const dx = (x - v.c[0]) * scale;
    return (
      dx >= -size.width / 2 &&
      dx < size.width / 2 - (selection && wide ? 350 : 0) &&
      Math.abs((y - v.c[1]) * scale) <= size.height / 2
    );
  };
  const markers = points.filter(({ x, y }) => onScreen(x, y));
  const clusters = markers.filter((point) => point.members.size > 1).length;
  const homeOffset =
    showHome && !small
      ? [
          [0, 0],
          [0, -44],
          [-44, 0],
          [44, 0],
          [0, 44],
          [-34, -34],
          [34, -34],
          [-34, 34],
          [34, 34],
          [0, -68],
          [0, 68],
        ].find(
          ([dx, dy]) =>
            onScreen(home[0] + dx * iconScale, home[1] + dy * iconScale) &&
            !markers.some(
              (g) =>
                Math.hypot(
                  (g.x - home[0]) / iconScale - dx,
                  (g.y - home[1]) / iconScale - dy,
                ) < 37,
            ),
        )
      : null;
  const css = {
    viewBox: [v.c[0] - 525 * r, v.c[1] - 220 * r, 1050 * r, 440 * r].join(" "),
  };
  return (
    <section className={"card world " + (small ? "small" : full ? "full" : "")}>
      {!small && (
        <header>
          <h2>
            <Globe2 />
            {replay ? "Historical attack map" : "Global Attack Map"}
          </h2>
          <div className="row">
            {!replay && (
              <button
                className={"switch " + (pos === 100 ? "active" : "")}
                onClick={() => {
                  setPos(100);
                  play(false);
                }}
              >
                <i />
                {pos === 100 ? "Live" : "Go live"}
              </button>
            )}
            <button
              title="Country heatmap"
              className={heat ? "on" : ""}
              onClick={() => setHeat(!heat)}
            >
              <Layers />
            </button>
            {expand && (
              <button title="Expand map" onClick={expand}>
                <Maximize />
              </button>
            )}
          </div>
        </header>
      )}
      {full && (
        <div className="maptools row padded">
          <select
            aria-label="Map style"
            value={p.map}
            onChange={(e) => {
              cancelAnimationFrame(motion.current);
              select(null);
              tip(null);
              view(reset());
              updateDevice({ map: e.target.value });
            }}
          >
            {["Theme", "Midnight", "Globe"].map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
          {!replay && (
            <>
              <select
                aria-label="Map severity"
                value={risk}
                onChange={(e) => level(e.target.value)}
              >
                <option value="">All severities</option>
                {levels.map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
              <select
                aria-label="Map status"
                value={access}
                onChange={(e) => block(e.target.value)}
              >
                <option value="">All policies</option>
                <option>Blocked</option>
                <option>Unblocked</option>
              </select>
              <label>
                Speed
                <select
                  value={p.speed}
                  onChange={(e) => updateDevice({ speed: +e.target.value })}
                >
                  {[0.5, 1, 2, 4].map((x) => (
                    <option key={x} value={x}>
                      {x}×
                    </option>
                  ))}
                </select>
              </label>
            </>
          )}
          <label>
            <input
              type="checkbox"
              checked={p.labels}
              onChange={(e) => updateDevice({ labels: e.target.checked })}
            />
            Country labels
          </label>
          <label>
            <input
              type="checkbox"
              checked={p.night}
              onChange={(e) => updateDevice({ night: e.target.checked })}
            />
            Day / night
          </label>
          <select
            aria-label="Investigate country"
            value=""
            onChange={(e) => drill(e.target.value)}
          >
            <option value="">Investigate country</option>
            {Object.keys(counts)
              .sort()
              .map((n) => (
                <option key={n} value={n}>
                  {n} · {counts[n]}
                </option>
              ))}
          </select>
        </div>
      )}
      {!small && unique > 0 && (
        <div className="mapReadout">
          <strong>{ipCount(unique)} mapped</strong>
          <span>
            {clusters} {clusters === 1 ? "cluster" : "clusters"} in view
          </span>
          {clusters > 0 && (
            <span className="mapHint">Select a number to zoom and inspect</span>
          )}
          <span className="zoomValue">{v.k.toFixed(1)}×</span>
        </div>
      )}
      <div
        className={
          "atlas " +
          (p.map === "Midnight" ? "midmap" : "") +
          (selection && wide ? " withPanel" : "")
        }
      >
        <div className={"mapSurface" + (size.width < 620 ? " narrowMap" : "")}>
          <svg
            ref={svg}
            {...css}
            className="geo"
            tabIndex={-1}
            onKeyDown={(evt) => {
              if (evt.key === "Escape" && selection) closeCluster();
            }}
            preserveAspectRatio="xMidYMid meet"
            onPointerDown={(evt) => {
              cancelAnimationFrame(motion.current);
              const { x, y } = coords(evt);
              if (v.spacing) view({ k: v.k, c: v.c });
              drag.current = { x, y, c: v.c, angle };
              evt.currentTarget.setPointerCapture(evt.pointerId);
            }}
            onPointerMove={pan}
            onLostPointerCapture={() => (drag.current = null)}
            onPointerUp={() => (drag.current = null)}
            onDoubleClick={(evt) => {
              const { x, y } = coords(evt);
              change(k * 1.6, [x, y]);
            }}
          >
            <defs>
              <pattern
                id={dotsId}
                patternTransform={"scale(" + r + ")"}
                patternUnits="userSpaceOnUse"
                width="4"
                height="4"
              >
                <circle cx="2" cy="2" r="1.05" fill="#46779d" opacity=".7" />
              </pattern>
            </defs>
            {globe ? (
              <>
                <circle
                  cx="500"
                  cy="210"
                  r="207"
                  fill="#0a233b"
                  stroke="#399dc1"
                  strokeWidth="2"
                />
                <path
                  d={draw(geoGraticule10())}
                  fill="none"
                  stroke="#27506c"
                  strokeWidth=".8"
                />
                {shapes.map(([name, d]) => (
                  <path
                    key={name}
                    d={d}
                    fill="#235174"
                    stroke="#447999"
                    vectorEffect="non-scaling-stroke"
                    strokeWidth=".55"
                  />
                ))}
              </>
            ) : (
              <>
                {base}
                <g fill={"url(#" + dotsId + ")"}>{dots}</g>
              </>
            )}
            {night && (
              <path
                d={night}
                fill="#010618"
                opacity=".45"
                pointerEvents="none"
              />
            )}
            {full &&
              shapes.map(([n, d]) =>
                counts[n] ? (
                  <path
                    key={n}
                    d={d}
                    fill="transparent"
                    style={{ cursor: "pointer" }}
                    onPointerDown={(e) => {
                      if (!globe) e.stopPropagation();
                    }}
                    onClick={() => {
                      if (!globe) drill(n);
                    }}
                  >
                    <title>
                      {n} · {counts[n]}
                    </title>
                  </path>
                ) : null,
              )}
            {heat &&
              shapes.map(([n, d]) =>
                counts[n] ? (
                  <path
                    key={n}
                    d={d}
                    fill="#ff6245"
                    pointerEvents="none"
                    opacity={0.23 + (0.7 * counts[n]) / max}
                  >
                    <title>
                      {n} · {counts[n]} {replay ? "records" : "attempts"}
                    </title>
                  </path>
                ) : null,
              )}
            {showHome &&
              !heat &&
              !small &&
              points
                .filter(({ e }) => !e.ban && (!replay || e === events[0]))
                .slice(0, 32)
                .map(({ x, y, e }, i) => {
                  const color = colors[levels.indexOf(severity(e.score))];
                  const d =
                    "M" +
                    x +
                    " " +
                    y +
                    " Q" +
                    (x + home[0]) / 2 +
                    " " +
                    (Math.min(y, home[1]) -
                      Math.min(165, Math.abs(x - home[0]) * 0.41 + 30)) +
                    " " +
                    home.join(" ");
                  return (
                    <g
                      key={e.id ?? e.ip}
                      fill="none"
                      stroke={color}
                      pointerEvents="none"
                    >
                      <path d={d} strokeWidth={r * 1.4} opacity=".61" />
                      <path
                        d={d}
                        pathLength={100}
                        strokeWidth={2 * r}
                        strokeDasharray="6 94"
                        className="trail"
                        style={{
                          animationDelay: -i * 0.57 + "s",
                          animationDuration:
                            (3 + (i % 4)) / (p.speed || 1) + "s",
                        }}
                      />
                    </g>
                  );
                })}
            {homeOffset && (
              <g
                className="home"
                transform={
                  "translate(" + home.join(" ") + ") scale(" + iconScale + ")"
                }
              >
                <title>Approximate home destination</title>
                {(homeOffset[0] !== 0 || homeOffset[1] !== 0) && (
                  <line
                    x2={homeOffset[0]}
                    y2={homeOffset[1]}
                    stroke="#0086ac"
                    strokeDasharray="3 2"
                    strokeWidth="2"
                  />
                )}
                <g transform={"translate(" + homeOffset.join(" ") + ")"}>
                  <circle r="20" fill="#00d9ff30" stroke="#00dcff" />
                  <circle r="14" fill="#00ddf9" />
                  <House
                    x="-9"
                    y="-9"
                    width="18"
                    height="18"
                    color="#061425"
                    strokeWidth="2.5"
                  />
                </g>
              </g>
            )}
            {markers.map((point) => {
              const { e, x, y, n } = point;
              const color = pinColor(e);
              const multiple = point.members.size > 1;
              const radius = 4 + Math.min(2, Math.log(n) / 2);
              return (
                <g
                  className={
                    "pin" +
                    (multiple ? " clusterPin" : "") +
                    (selection && highlight && point.members.has(highlight)
                      ? " linkedPin"
                      : "") +
                    (e.ban ? " banPin" : "") +
                    (replay && e === events[0] ? " currentPin" : "")
                  }
                  key={e.id ?? e.ip}
                  tabIndex="0"
                  role="button"
                  aria-label={
                    multiple
                      ? "Zoom into cluster of " +
                        ipCount(point.members.size) +
                        " · " +
                        n +
                        " records"
                      : (e.ban ? "Home Assistant ban" : "Investigate") +
                        " " +
                        (masked ? e.country || "source" : e.ip)
                  }
                  onPointerDown={(evt) => evt.stopPropagation()}
                  onPointerEnter={() => tip(point)}
                  onPointerLeave={() => tip(null)}
                  onKeyDown={(evt) => {
                    if (evt.key === "Enter" || evt.key === " ") {
                      evt.preventDefault();
                      explore(point, evt.currentTarget);
                    }
                  }}
                  onDoubleClick={(evt) => evt.stopPropagation()}
                  onClick={(evt) => explore(point, evt.currentTarget)}
                  transform={
                    "translate(" +
                    x +
                    " " +
                    y +
                    ") scale(" +
                    r * (small ? 1 : unit) +
                    ")"
                  }
                  fill={color}
                >
                  {selection && highlight && point.members.has(highlight) && (
                    <circle
                      r={multiple ? 21 : 15}
                      stroke="var(--accent)"
                      strokeWidth="2"
                      fill="none"
                      strokeDasharray="5 3"
                      className="linkedRing"
                    />
                  )}
                  {p.labels && (
                    <text x={multiple ? 19 : 10} y="-9">
                      {e.country}
                    </text>
                  )}
                  {multiple ? (
                    <Badge point={point} />
                  ) : (
                    <>
                      <circle r="15" opacity=".12" />
                      {(!replay || e === events[0]) && (
                        <circle
                          className="pulse"
                          r="10"
                          fill="none"
                          stroke={color}
                        />
                      )}
                      {e.ban && (
                        <path
                          d="M0 -10 L10 0 L0 10 L-10 0Z"
                          stroke={color}
                          fill="var(--card)"
                          strokeWidth="2"
                        />
                      )}
                      <circle
                        r={radius}
                        style={{ filter: "drop-shadow(0 0 5px " + color + ")" }}
                      />
                      <circle r="2" fill="white" />
                    </>
                  )}
                </g>
              );
            })}
          </svg>
          {hover && markers.includes(hover) && (
            <span className="mapTip">
              {hover.members.size > 1
                ? ipCount(hover.members.size) + " · Select to zoom"
                : place(hover.e) + (masked ? "" : " · " + hover.e.ip)}
              {" · "}
              {hover.n} {hover.n === 1 ? "record" : "records"}
            </span>
          )}
          <div className="zoom">
            <button title="Zoom in" onClick={() => change(k * 1.5)}>
              <Plus />
            </button>
            <button title="Zoom out" onClick={() => change(k / 1.5)}>
              <Minus />
            </button>
            <button
              title="Recenter map"
              onClick={() => {
                select(null);
                tip(null);
                moveTo(reset());
                rotate([0, -15]);
              }}
            >
              <LocateFixed />
            </button>
          </div>
          {!markers.length && (
            <span className="mapTip">
              {points.length
                ? "Recenter to see all pins"
                : replay
                  ? "No pins visible at this step"
                  : "No geolocated events"}
            </span>
          )}
        </div>
        {selection && (
          <ClusterPanel
            key={selection.point.e.id}
            point={selection.point}
            highlight={highlightIp}
            masked={masked}
            close={() => closeCluster()}
            inspect={inspect || open}
            jump={
              replay
                ? (e) => {
                    closeCluster();
                    open(e);
                  }
                : undefined
            }
          />
        )}
      </div>
      {!small && (
        <footer>
          <div className="legend">
            {replay && (
              <span>
                <i
                  style={{
                    background: "var(--banPin)",
                    borderRadius: 0,
                    transform: "rotate(45deg)",
                  }}
                />{" "}
                HA ban
              </span>
            )}
            {levels
              .slice()
              .reverse()
              .map((l, i) => (
                <span key={l}>
                  <i style={{ background: colors[3 - i] }} />
                  {l}
                </span>
              ))}
            {showHome && (
              <span>
                <House color="var(--accent)" />
                Home
              </span>
            )}
          </div>
          {!replay && (
            <button
              className="play"
              onClick={() => {
                if (pos === 100) setPos(0);
                play(!playing);
              }}
            >
              {playing ? <Pause /> : <Play />}
              {playing ? "Pause" : "Playback"}
            </button>
          )}
        </footer>
      )}
      {!small && !replay && (pos < 100 || full) && (
        <div className="slider">
          <input
            aria-label="Historical playback"
            type="range"
            min="0"
            max="100"
            value={pos}
            onChange={(e) => {
              play(false);
              setPos(+e.target.value);
            }}
          />
          {new Date(when).toLocaleString()}
        </div>
      )}
    </section>
  );
}
