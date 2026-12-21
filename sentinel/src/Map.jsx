import React, { useState, useRef, useMemo, useEffect } from "react";
import {
  geoEquirectangular,
  geoPath,
  geoOrthographic,
  geoDistance,
  geoInterpolate,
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
  RadioTower,
  Globe2,
} from "lucide-react";
import { Badge, ClusterPanel, ipCount, pinColor, place } from "./Clusters.jsx";
import { ThreatContext, mapSignals, rings } from "./Threats";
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
export const miniMap = { land: base, project };
const dots = (
  <g>
    {countries.map(([name, d]) => (
      <path key={name} d={d} />
    ))}
  </g>
);
export function World({
  focusIPs,
  focusASN,
  heatTime,
  events,
  config,
  open,
  expand,
  small = false,
  full = false,
  command = false,
  reviewsOnly = false,
  wall = false,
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
  const viewWidth = globe ? 480 : 1050;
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

  const signals = React.useContext(ThreatContext);
  const [overlays, showOverlays] = useState(true);
  const [heat, setHeat] = useState(false),
    [follow, track] = useState(true),
    [spin, turn] = useState(command),
    [reduced, reduce] = useState(
      () => window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    ),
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
  const masked = small || wall || p.mask || p.privacy;
  const [selection, select] = useState(null);
  const [highlight, highlightIp] = useState(null);
  const dotsId = React.useId();
  const [size, measure] = useState({ width: 1050, height: 440 });
  const motion = useRef(),
    origin = useRef();
  const wide = size.width >= 790;
  const calm = p.calm || p.eco || reduced;
  const camera = useRef(angle);
  camera.current = angle;
  const followTarget =
    replay && globe && follow && located(events[0]) ? events[0] : null;
  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const change = () => reduce(mq.matches);
    mq.addEventListener("change", change);
    return () => mq.removeEventListener("change", change);
  }, []);
  useEffect(() => {
    if (!globe || selection || v.k !== 1) return;
    const start = camera.current;
    if (followTarget && calm) {
      rotate([-followTarget.lon, -followTarget.lat]);
      return;
    }
    if (!followTarget && (calm || !spin || hover)) return;
    const route =
      followTarget &&
      geoInterpolate(
        [-start[0], -start[1]],
        [followTarget.lon, followTarget.lat],
      );
    let id,
      last = 0,
      elapsed = 0;
    function frame(t) {
      if (!last) last = t - 32;
      if (t - last >= (route ? 16 : 30)) {
        elapsed += Math.min(100, t - last);
        last = t;
        if (route) {
          const f = Math.min(
            1,
            elapsed /
              (playbackActive ? Math.min(760, 1250 / (p.speed || 1)) : 650),
          );
          const [x, y] = route(f * f * (3 - 2 * f));
          rotate([-x, -y]);
          if (f === 1) return;
        } else rotate([(start[0] + elapsed * 0.004) % 360, start[1]]);
      }
      id = requestAnimationFrame(frame);
    }
    id = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(id);
  }, [
    globe,
    spin,
    calm,
    followTarget,
    !!hover && !replay,
    selection,
    v.k,
    playbackActive,
    p.speed,
  ]);
  const unit = Math.max(
    0.8,
    1 / Math.min(size.width / viewWidth, size.height / 440),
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
      p.eco ||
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
    if (wall) return;
    turn(false);
    tip(null);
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
    moveTo(
      clusterView(
        point,
        v.k,
        size.width,
        size.height,
        wide ? 350 : 0,
        viewWidth,
      ),
    );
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
  const { points, counts, unique, hasLocations } = useMemo(() => {
    const counts = Object.create(null),
      projected = new Map();
    const groups = mapClusters(
      filtered,
      (e) => {
        if (e.time > when) return;
        const name = aliases[e.country] || e.country;
        if (e.country) counts[name] = (counts[name] || 0) + 1;
        if (!located(e)) return;
        const key = e.lon + "/" + e.lat;
        if (!projected.has(key))
          projected.set(
            key,
            visible(e.lon, e.lat) ? projection([e.lon, e.lat]) : null,
          );
        return projected.get(key);
      },
      (40 * unit) / spacing,
    );
    return { ...groups, counts, hasLocations: projected.size > 0 };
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
      turn(false);
      track(false);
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
  const scale = Math.min(size.width / viewWidth, size.height / 440) * k;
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
    viewBox: [
      v.c[0] - (viewWidth / 2) * r,
      v.c[1] - 220 * r,
      viewWidth * r,
      440 * r,
    ].join(" "),
  };
  return (
    <section className={"card world " + (small ? "small" : full ? "full" : "")}>
      {!small && (
        <header>
          <h2>
            <Globe2 />
            {reviewsOnly
              ? "Reviewed HA bans"
              : replay
                ? "Historical attack map"
                : "Global Attack Map"}
          </h2>
          {!wall && (
            <div className="row">
              {globe &&
                (!replay ? (
                  <button
                    className="globeSwitch"
                    disabled={calm}
                    aria-pressed={spin && !calm}
                    onClick={() => {
                      if (v.k !== 1) {
                        select(null);
                        view(reset());
                      }
                      turn(!spin);
                    }}
                  >
                    {spin && !calm ? "Stop rotation" : "Rotate globe"}
                  </button>
                ) : (
                  <button
                    className="globeSwitch"
                    aria-pressed={follow}
                    onClick={() => {
                      select(null);
                      view(reset());
                      track(!follow);
                    }}
                  >
                    Follow replay
                  </button>
                ))}
              {!replay && !command && (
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
              {!masked && (
                <button
                  aria-pressed={overlays}
                  title="Current intelligence overlays"
                  className={overlays ? "on" : ""}
                  onClick={() => showOverlays(!overlays)}
                >
                  <RadioTower />
                </button>
              )}
              <button
                title="Country heatmap"
                aria-pressed={heat}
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
          )}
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
          <strong>
            {ipCount(unique)} {globe ? "on hemisphere" : "mapped"}
          </strong>
          <span>
            {clusters} {clusters === 1 ? "cluster" : "clusters"} in view
          </span>
          {!wall && clusters > 0 && (
            <span className="mapHint">Select a number to zoom and inspect</span>
          )}
          {heat && (
            <small>
              Heat · {replay || reviewsOnly ? "records" : "attempts"} per
              location
            </small>
          )}
          <span className="zoomValue">{v.k.toFixed(1)}×</span>
        </div>
      )}
      <div
        className={
          "atlas " +
          (globe ? "sphere " : "") +
          (heat ? "thermal " : "") +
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
              <radialGradient id={dotsId + "sea"} cx="35%" cy="27%" r="80%">
                <stop stopColor="#1a5076" />
                <stop offset=".66" stopColor="#082437" />
                <stop offset="1" stopColor="#040d20" />
              </radialGradient>
              <radialGradient id={dotsId + "shade"} cx="39%" cy="32%" r="68%">
                <stop stopColor="#acf3ff" stopOpacity=".12" />
                <stop offset=".65" stopColor="#011226" stopOpacity=".04" />
                <stop offset=".93" stopColor="#010718" stopOpacity=".68" />
                <stop offset="1" stopColor="#09acdf" stopOpacity=".42" />
              </radialGradient>
              <radialGradient id={dotsId + "hot"}>
                <stop stopColor="#ffde72" stopOpacity=".96" />
                <stop offset=".36" stopColor="#fd7339" stopOpacity=".62" />
                <stop offset="1" stopColor="#f83256" stopOpacity="0" />
              </radialGradient>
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
                {!p.eco && (
                  <g
                    pointerEvents="none"
                    aria-hidden="true"
                    className="evStars"
                  >
                    {Array.from({ length: 160 }, (_, i) => (
                      <circle
                        key={i}
                        cx={(i * 983.17) % 1000}
                        cy={(i * i * 31.7) % 420}
                        r={0.42 + (i % 5) * 0.14}
                        fill="#b7e6ff"
                        opacity={0.28 + (i % 6) * 0.1}
                      />
                    ))}
                  </g>
                )}
                <circle
                  cx="500"
                  cy="210"
                  r="207"
                  className="atmosphere"
                  fill={"url(#" + dotsId + "sea)"}
                  stroke="#399dc1"
                  strokeWidth="2"
                />
                <path
                  d={draw(geoGraticule10())}
                  fill="none"
                  stroke="#60badb"
                  opacity=".35"
                  strokeWidth=".8"
                />
                {shapes.map(([name, d]) => (
                  <path
                    key={name}
                    d={d}
                    fill="#256188"
                    stroke="#5898b1"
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
            {globe && (
              <circle
                cx="500"
                cy="210"
                r="207"
                pointerEvents="none"
                fill={"url(#" + dotsId + "shade)"}
              />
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
                      {n} · {counts[n]}{" "}
                      {replay || reviewsOnly ? "records" : "attempts"}
                    </title>
                  </path>
                ) : null,
              )}
            {heat && (
              <g pointerEvents="none" className="heatCells">
                {markers.map(({ e, x, y, n }) => (
                  <circle
                    key={e.id ?? e.ip}
                    cx={x}
                    cy={y}
                    r={iconScale * (20 + Math.min(48, 9 * Math.log2(n + 1)))}
                    fill={"url(#" + dotsId + "hot)"}
                  />
                ))}
              </g>
            )}
            {config.destination &&
              (showHome || globe) &&
              !heat &&
              !small &&
              points
                .filter(({ e }) => !e.ban && (!replay || e === events[0]))
                .slice(0, 32)
                .map(({ x, y, e }, i) => {
                  const color = colors[levels.indexOf(severity(e.score))];
                  const d = globe
                    ? draw({
                        type: "LineString",
                        coordinates: [
                          [e.lon, e.lat],
                          [lon, lat],
                        ],
                      })
                    : "M" +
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
                      <path d={d} strokeWidth={r * 1.4} opacity=".48" />
                      {!p.eco &&
                        [0.14, 0.32].map((opacity, j) => (
                          <path
                            key={j}
                            d={d}
                            pathLength={100}
                            strokeWidth={(4 - j) * r}
                            strokeLinecap="round"
                            strokeDasharray={j ? "10 90" : "16 84"}
                            opacity={opacity}
                            className={
                              "trail evTail" + (e.score >= 80 ? " rxHot" : "")
                            }
                            style={{
                              animationDelay: -i * 0.57 + "s",
                              animationDuration:
                                (3 + (i % 4)) / (p.speed || 1) + "s",
                              "--offset": j ? 4 : 10,
                            }}
                          />
                        ))}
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
              const marks =
                overlays && !masked ? mapSignals(point, signals) : [];
              const multiple = point.members.size > 1;
              const radius = 4 + Math.min(2, Math.log(n) / 2);
              return (
                <g
                  className={
                    "pin" +
                    ((focusIPs &&
                      [...point.members.keys()].some((ip) =>
                        focusIPs.has(ip),
                      )) ||
                    (focusASN &&
                      [...point.members.values()].some(
                        (m) => m.latest.asn === focusASN,
                      ))
                      ? " networkPin"
                      : "") +
                    (multiple ? " clusterPin" : "") +
                    (selection && highlight && point.members.has(highlight)
                      ? " linkedPin"
                      : "") +
                    (e.ban ? " banPin" : "") +
                    (replay && e === events[0] ? " currentPin" : "")
                  }
                  key={e.id ?? e.ip}
                  tabIndex={wall ? -1 : 0}
                  role={wall ? "img" : "button"}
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
                  aria-description={
                    marks.length
                      ? "Current signals · " +
                        marks.map((i) => rings[i][0]).join(", ")
                      : undefined
                  }
                  onPointerDown={(evt) => evt.stopPropagation()}
                  onPointerEnter={(e) => {
                    if (e.pointerType !== "touch" && !wall) tip(point);
                  }}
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
                  {marks.map((id, i) => (
                    <circle
                      key={id}
                      className={"intelRing" + (!calm ? " rotatingIntel" : "")}
                      r={(multiple ? 19 : 11) + i * 3}
                      fill="none"
                      stroke={rings[id][1]}
                      strokeWidth="2"
                      strokeDasharray={rings[id][2]}
                      pointerEvents="none"
                    >
                      <title>{rings[id][0]}</title>
                    </circle>
                  ))}
                  {heatTime > 0 && (
                    <circle
                      className="revHalo"
                      r={21 + Math.min(44, Math.log2(n + 1) * 6)}
                      fill={color}
                      stroke="none"
                      opacity={heatTime - e.time < 3600000 ? 0.28 : 0.08}
                      pointerEvents="none"
                    />
                  )}
                  {e.score >= 80 && !calm && !p.eco && (
                    <circle
                      className="rxRing"
                      r={radius + 5}
                      fill="none"
                      stroke={color}
                      pointerEvents="none"
                    />
                  )}
                  {(replay || command) && !calm && (
                    <circle className="arrive2" r="15" pointerEvents="none" />
                  )}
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
          {!wall && (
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
          )}
          {!markers.length && (
            <span className="mapTip">
              {points.length
                ? "Recenter to see all pins"
                : globe && hasLocations
                  ? "Rotate to see sources on the far side"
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
            {overlays && !masked && (
              <span className="intelLegend">
                Current signals{" "}
                {rings.map(([name, color]) => (
                  <span key={name}>
                    <i style={{ borderColor: color }} />
                    {name}
                  </span>
                ))}
              </span>
            )}
            {(replay || reviewsOnly) && (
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
            {!reviewsOnly &&
              levels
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
          {!replay && !command && (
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
