import React, { useEffect, useLayoutEffect, useState } from "react";
import {
  ArrowUp,
  ArrowDown,
  ShieldCheck,
  Maximize,
  Minimize,
  Search,
  Eye,
  EyeOff,
  SlidersHorizontal,
  Check,
} from "lucide-react";
export const themes = {
  ha: "Home Assistant",
  midnight: "Midnight Sentinel",
  carbon: "Carbon",
  oled: "OLED Black",
  light: "Light",
};
const widgets = [
  "Attack map",
  "Event feed",
  "Attack frequency",
  "Top countries",
  "Recent events",
  "Login methods",
];
const defaults = {
  theme: "ha",
  accent: "",
  density: "Comfortable",
  size: 100,
  calm: false,
  eco: false,
  station: "Desktop",
  layouts: {},
  mask: false,
  privacy: false,
  order: [0, 1, 2, 3, 4, 5],
  hide: [],
  wide: [],
  preset: "Overview",
  map: "Theme",
  speed: 1,
  labels: false,
  night: false,
};
const key = "ha-sentinel-device-1";
function initial() {
  try {
    return { ...defaults, ...JSON.parse(localStorage.getItem(key)) };
  } catch {
    return defaults;
  }
}
function sync(p) {
  const root = document.documentElement;
  const native = p.theme === "ha";
  const dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  let host;
  if (native)
    try {
      if (window.parent !== window) {
        const doc = window.parent.document;
        host = window.parent.getComputedStyle(
          doc.querySelector("home-assistant") || doc.documentElement,
        );
      }
    } catch {}
  const sample = (k, f) => {
    const x = host?.getPropertyValue("--" + k)?.trim();
    return x && CSS.supports("color", x) ? x : f;
  };
  const light = p.theme === "light" || (native && !dark);
  const card = sample(
    "ha-card-background",
    sample("card-background-color", light ? "#ffffff" : "#1c1c1c"),
  );
  const ctx = document.createElement("canvas").getContext("2d");
  ctx.fillStyle = card;
  ctx.fillRect(0, 0, 1, 1);
  const [r, g, b] = ctx.getImageData(0, 0, 1, 1).data;
  const bright = r * 0.299 + g * 0.587 + b * 0.114 > 140;
  root.dataset.theme = p.theme;
  root.dataset.tone = native
    ? bright
      ? "light"
      : "dark"
    : light
      ? "light"
      : "dark";
  root.style.colorScheme = root.dataset.tone;
  const fallback = root.dataset.tone === "light";
  const palette = {
    bg: sample("primary-background-color", fallback ? "#f1f4f7" : "#111"),
    side: sample("sidebar-background-color", card),
    card,
    line: sample("divider-color", fallback ? "#d9e1e8" : "#384049"),
    sub: sample("secondary-text-color", fallback ? "#566778" : "#acb7c2"),
    ink: sample("primary-text-color", fallback ? "#172634" : "#f2f6fa"),
    accent: sample("primary-color", fallback ? "#007fae" : "#22bef4"),
  };
  if (["carbon", "oled", "midnight"].includes(p.theme)) {
    Object.assign(palette, {
      bg: "#080e19",
      side: "#0b1321",
      card: "#0f1929",
      ink: "#f1f6ff",
      line: "#203045",
      sub: "#94a6bd",
      accent: "#27ddf5",
    });
    if (p.theme === "carbon")
      Object.assign(palette, {
        bg: "#17191d",
        side: "#1e2025",
        card: "#25272d",
        line: "#393d46",
        accent: "#81baff",
        sub: "#b2baca",
      });
    if (p.theme === "oled")
      Object.assign(palette, {
        bg: "#000",
        side: "#000",
        card: "#050505",
        line: "#262626",
        accent: "#33e8c4",
      });
  }
  if (p.accent) palette.accent = p.accent;
  for (const [k, v] of Object.entries(palette))
    root.style.setProperty("--" + k, v);
  root.dataset.calm = p.calm || p.eco;
  root.dataset.density = p.density;
  root.dataset.private = p.privacy;
  root.dataset.mask = p.mask || p.privacy;
  root.style.setProperty("--zoom", p.size / 100);
}
export function useDevice() {
  const [p, set] = useState(initial);
  useLayoutEffect(() => {
    sync(p);
    try {
      localStorage.setItem(key, JSON.stringify(p));
    } catch {}
    if (p.theme === "ha") {
      const t = setInterval(() => sync(p), 1300);
      return () => clearInterval(t);
    }
  }, [p]);
  return [p, (patch) => set((old) => ({ ...old, ...patch }))];
}
export function Appearance({ p, update }) {
  return (
    <section className="card padded settings preferences">
      <h2>Appearance</h2>
      <p>
        Saved on this device. Home Assistant follows the dashboard palette when
        available and otherwise follows system light or dark mode.
      </p>
      <div className="swatches">
        {Object.entries(themes).map(([id, name], i) => (
          <button
            key={id}
            onClick={() => update({ theme: id, accent: "" })}
            aria-pressed={p.theme === id}
          >
            <div
              style={{
                background: [
                  "linear-gradient(120deg,#f6f9fa 50%,#222 50%)",
                  "#0b1526",
                  "#25282c",
                  "#000",
                  "#f7f8fa",
                ][i],
                color: ["#03a9f4", "#27ddf5", "#81baff", "#33e8c4", "#067392"][
                  i
                ],
              }}
            >
              <ShieldCheck />
              {p.theme === id && <Check />}
            </div>
            {name}
          </button>
        ))}
      </div>
      <label>
        Accent colour{" "}
        <input
          type="color"
          value={p.accent || "#039ac9"}
          onChange={(e) => update({ accent: e.target.value })}
        />
        <button className="link" onClick={() => update({ accent: "" })}>
          Use theme colour
        </button>
      </label>
      <label>
        Density
        <select
          value={p.density}
          onChange={(e) => update({ density: e.target.value })}
        >
          {["Compact", "Comfortable", "Spacious"].map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
      </label>
      <label>
        Text and controls · {p.size}%
        <input
          type="range"
          min="90"
          max="125"
          step="5"
          value={p.size}
          onChange={(e) => update({ size: +e.target.value })}
        />
      </label>
      {Object.entries({
        calm: "Reduce motion",
        eco: "Low resource mode · static globe and simpler effects",
        mask: "Mask IP addresses",
        privacy: "Screenshot privacy · hide identifiers, notes and home marker",
      }).map(([k, label]) => (
        <label key={k}>
          {label}
          <input
            type="checkbox"
            checked={p[k]}
            onChange={(e) => update({ [k]: e.target.checked })}
          />
        </label>
      ))}
      <button onClick={() => update(defaults)} className="btn">
        Restore defaults
      </button>
    </section>
  );
}
export function Tools({ p, update, go, editing, edit, focus, setFocus, page }) {
  const [search, toggle] = useState(false);
  useEffect(() => {
    const fn = (e) => {
      if (e.key === "Escape") {
        setFocus(false);
        toggle(false);
      }
      if ((e.ctrlKey || e.metaKey) && e.key === "k") {
        e.preventDefault();
        toggle(true);
      }
    };
    const change = () => setFocus(!!document.fullscreenElement);
    window.addEventListener("keydown", fn);
    document.addEventListener("fullscreenchange", change);
    return () => {
      window.removeEventListener("keydown", fn);
      document.removeEventListener("fullscreenchange", change);
    };
  }, []);
  return (
    <div className="toolset">
      <button title="Global search" onClick={() => toggle(!search)}>
        <Search />
      </button>
      <button
        title="Screenshot privacy"
        aria-pressed={p.privacy}
        onClick={() => update({ privacy: !p.privacy })}
      >
        {p.privacy ? <EyeOff /> : <Eye />}
      </button>
      {page === 0 && (
        <button
          title="Customize dashboard"
          aria-pressed={editing}
          onClick={() => edit(!editing)}
        >
          <SlidersHorizontal />
        </button>
      )}
      <button
        title="Fullscreen monitor"
        onClick={() => {
          if (focus) {
            document.exitFullscreen?.().catch(() => {});
            setFocus(false);
          } else {
            setFocus(true);
            document.documentElement.requestFullscreen?.().catch(() => {});
          }
        }}
      >
        {focus ? <Minimize /> : <Maximize />}
      </button>
      {search && (
        <form
          className="popup card padded global"
          onSubmit={(e) => {
            e.preventDefault();
            go(3, { q: e.target.query.value });
            toggle(false);
          }}
        >
          <input
            name="query"
            autoFocus
            type="search"
            placeholder="IP, country, user, event…"
            required
          />
          <button className="primary">Search</button>
        </form>
      )}
    </div>
  );
}
export function Layout({ p, update, children, editing }) {
  const nodes = React.Children.toArray(children);
  const toggle = (field, i) =>
    update({
      [field]: p[field].includes(i)
        ? p[field].filter((x) => x !== i)
        : [...p[field], i],
      preset: "Custom",
    });
  const move = (j, d) => {
    let order = [...p.order];
    order.splice(j + d, 0, ...order.splice(j, 1));
    update({ order, preset: "Custom" });
  };
  return (
    <>
      {editing && (
        <section className="card padded arrange">
          <h2>Dashboard layout</h2>
          <div className="row">
            {[
              ["Overview", defaults.order, [], []],
              ["Investigation", [4, 1, 3, 5, 0, 2], [0], [4]],
              ["Live monitoring", [0, 1, 2, 3, 4, 5], [3, 4, 5], [2]],
            ].map(([preset, order, hide, wide]) => (
              <button
                key={preset}
                className="btn"
                aria-pressed={preset === p.preset}
                onClick={() => update({ preset, order, hide, wide })}
              >
                {preset}
              </button>
            ))}
          </div>
          {p.order.map((i, j) => (
            <div className="line" key={i}>
              <span className="spacer">{widgets[i]}</span>
              <button
                title={"Move up " + widgets[i]}
                disabled={!j}
                onClick={() => move(j, -1)}
              >
                <ArrowUp />
              </button>
              <button
                title={"Move down " + widgets[i]}
                disabled={j === 5}
                onClick={() => move(j, 1)}
              >
                <ArrowDown />
              </button>
              <button onClick={() => toggle("wide", i)}>
                {p.wide.includes(i) ? "Auto width" : "Full width"}
              </button>
              <button onClick={() => toggle("hide", i)}>
                {p.hide.includes(i) ? "Show" : "Hide"}
              </button>
            </div>
          ))}
        </section>
      )}
      <div className="grid">
        {p.order
          .filter((i) => !p.hide.includes(i))
          .map((i) => (
            <div
              className={"widget " + (p.wide.includes(i) ? "wide" : "")}
              key={i}
            >
              {nodes[i]}
            </div>
          ))}
      </div>
    </>
  );
}
export const Mask = ({ children }) => (
  <code className="address">{children}</code>
);
export function Period({ a, b, set }) {
  return (
    <div className="period row">
      {["From", "Through"].map((x, i) => (
        <label key={x}>
          {x}{" "}
          <input
            type="date"
            max={i ? undefined : b}
            min={i ? a : undefined}
            value={i ? b : a}
            onChange={(e) => {
              if (e.target.value)
                set(i ? [a, e.target.value] : [e.target.value, b]);
            }}
          />
        </label>
      ))}
    </div>
  );
}
