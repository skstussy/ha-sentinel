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
        strokeWidth=".65"
      />
    ))}
  </g>
);
const dots = (
  <g>
    {countries.map(([name, d]) => (
      <path key={name} d={d} fill="url(#dots)" />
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
  const masked = p.mask || p.privacy;
  const pinColor = (e) =>
    e.ban ? "var(--banPin)" : colors[levels.indexOf(severity(e.score))];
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
  const { points, counts } = useMemo(() => {
    const groups = [],
      counts = {};
    for (const e of filtered) {
      if (e.time > when) continue;
      const name = aliases[e.country] || e.country;
      if (e.country) counts[name] = (counts[name] || 0) + 1;
      if (!located(e)) continue;
      if (!visible(e.lon, e.lat)) continue;
      const [x, y] = projection([e.lon, e.lat]);
      const g = groups.find((p) => Math.hypot(p.x - x, p.y - y) < 26 / v.k);
      if (g) {
        g.n++;
        continue;
      }
      groups.push({ x, y, e, n: 1 });
    }
    return { points: groups, counts };
  }, [filtered, when, v.k, projection]);
  const max = Math.max(1, ...Object.values(counts));
  const change = (k, c = v.c) => view({ c, k: Math.max(1, Math.min(16, k)) });
  function coords(evt) {
    return new DOMPoint(evt.clientX, evt.clientY).matrixTransform(
      svg.current.getScreenCTM().inverse(),
    );
  }
  function pan(evt) {
    if (!drag.current) return;
    const a = drag.current,
      b = coords(evt);
    if (globe) {
      rotate([
        a.angle[0] + (b.x - a.x) * 0.32,
        Math.max(-89, Math.min(89, a.angle[1] - (b.y - a.y) * 0.32)),
      ]);
      return;
    }
    view({
      ...v,
      c: [
        Math.max(0, Math.min(1000, a.c[0] + a.x - b.x)),
        Math.max(0, Math.min(420, a.c[1] + a.y - b.y)),
      ],
    });
  }
  const k = v.k,
    r = 1 / k;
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
      <div className={"atlas " + (p.map === "Midnight" ? "midmap" : "")}>
        <svg
          ref={svg}
          {...css}
          className="geo"
          preserveAspectRatio="xMidYMid meet"
          onPointerDown={(evt) => {
            const { x, y } = coords(evt);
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
              id="dots"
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
                  strokeWidth=".55"
                />
              ))}
            </>
          ) : (
            <>
              {base}
              {dots}
            </>
          )}
          {night && (
            <path d={night} fill="#010618" opacity=".45" pointerEvents="none" />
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
                  <g key={e.ip} fill="none" stroke={color} pointerEvents="none">
                    <path d={d} strokeWidth={r * 1.4} opacity=".61" />
                    <path
                      d={d}
                      pathLength={100}
                      strokeWidth={2 * r}
                      strokeDasharray="6 94"
                      className="trail"
                      style={{
                        animationDelay: -i * 0.57 + "s",
                        animationDuration: (3 + (i % 4)) / (p.speed || 1) + "s",
                      }}
                    />
                  </g>
                );
              })}
          {points.map((point) => {
            const { e, x, y, n } = point;
            const color = pinColor(e);
            const radius = 4 + Math.min(2, Math.log(n) / 2);
            return (
              <g
                className={
                  "pin" +
                  (e.ban ? " banPin" : "") +
                  (replay && e === events[0] ? " currentPin" : "")
                }
                key={e.id ?? e.ip}
                tabIndex="0"
                role="button"
                aria-label={
                  (e.ban ? "Home Assistant ban" : "Investigate") +
                  " " +
                  (masked ? e.country || "source" : e.ip)
                }
                onPointerDown={(evt) => evt.stopPropagation()}
                onPointerEnter={() => tip(point)}
                onPointerLeave={() => tip(null)}
                onKeyDown={(evt) => evt.key === "Enter" && open(e)}
                onClick={() => open(e)}
                transform={"translate(" + x + " " + y + ") scale(" + r + ")"}
                fill={color}
              >
                {p.labels && (
                  <text x="10" y="-9">
                    {e.country}
                  </text>
                )}
                <circle r="15" opacity=".12" />
                {(!replay || e === events[0]) && (
                  <circle className="pulse" r="10" fill="none" stroke={color} />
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
              </g>
            );
          })}
          {showHome && !small && (
            <g
              transform={"translate(" + home.join(" ") + ") scale(" + r + ")"}
              className="home"
            >
              <title>Approximate home destination</title>
              <circle r="33" fill="#00e7ff22" stroke="#00dcff66" />
              <circle r="22" fill="#00d9ff30" stroke="#00dcff" />
              <circle r="16" fill="#00ddf9" />
              <House
                x="-10"
                y="-10"
                width="20"
                height="20"
                color="#061425"
                strokeWidth="2.5"
              />
            </g>
          )}
        </svg>
        {hover && (!replay || points.includes(hover)) && (
          <span className="mapTip">
            {hover.e.city || hover.e.country} {masked ? "" : " · " + hover.e.ip}{" "}
            · {hover.n} {replay ? "records" : "attempts"} in cluster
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
              view(reset());
              rotate([0, -15]);
            }}
          >
            <LocateFixed />
          </button>
        </div>
        {!points.length && (
          <span className="mapTip">
            {replay ? "No pins visible at this step" : "No geolocated events"}
          </span>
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
