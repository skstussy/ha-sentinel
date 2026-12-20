// HA Sentinel · aggregate data only. All dynamic text goes through textContent.
const views = {
  overview: "Security overview",
  map: "Live attack map",
  threat: "Threat level",
  events: "Recent events",
  countries: "Top countries",
  health: "Security health",
  incidents: "Active incidents",
};
for (const [key, title] of Object.entries(views)) {
  const tag = "ha-sentinel-" + key;
  if (customElements.get(tag)) continue;
  class SentinelCard extends HTMLElement {
    static getStubConfig() {
      return { title };
    }
    setConfig(config) {
      this.cfg = config;
      this.render();
    }
    set hass(value) {
      this.h = value;
      this.render();
    }
    getCardSize() {
      return ["events", "map", "countries"].includes(key) ? 5 : 3;
    }
    render() {
      if (!this.cfg || !this.h) return;
      const entity = (k) =>
        this.h.states[(this.cfg.prefix || "sensor.ha_sentinel_") + k];
      const root = this.shadowRoot || this.attachShadow({ mode: "open" });
      root.innerHTML =
        "<style>ha-card{display:block;padding:18px;color:var(--primary-text-color)}header{font-size:17px;font-weight:550;margin-bottom:16px}b{font-size:32px;color:var(--primary-color)}section{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:10px 0}span{color:var(--secondary-text-color)}meter,svg{display:block;width:100%;margin-top:12px}svg{background:var(--secondary-background-color);border-radius:12px}circle{fill:var(--error-color,#e05b42);stroke:var(--card-background-color)}</style><ha-card><header></header></ha-card>";
      const card = root.querySelector("ha-card");
      card.firstChild.textContent = this.cfg.title || title;
      function add(t, x, into = card) {
        let el = document.createElement(t);
        el.textContent = x;
        into.append(el);
        return el;
      }
      const row = (a, b) => {
        const s = add("section", "");
        add("span", a, s);
        add("strong", b, s);
      };
      const source = entity("failed_logins");
      if (!source || ["unknown", "unavailable"].includes(source.state)) {
        add("span", "Waiting for a Sentinel snapshot");
        return;
      }
      const { last = [], countries = [] } = source.attributes;
      if (key === "overview")
        for (const k of [
          "failed_logins",
          "unique_ips",
          "attacks_today",
          "blocked_ips",
          "threat_score",
        ])
          row(k.replaceAll("_", " "), entity(k)?.state || "—");
      if (key === "countries") for (const c of countries) row(c.name, c.n);
      if (key === "events")
        for (const e of last)
          row(
            new Date(e.time).toLocaleTimeString() + " · " + e.country,
            e.type + " · " + e.score,
          );
      if (key === "map") {
        const svg = document.createElementNS(
          "http://www.w3.org/2000/svg",
          "svg",
        );
        svg.setAttribute("viewBox", "0 0 360 180");
        const image = document.createElementNS(svg.namespaceURI, "image");
        image.setAttribute("href", "/ha-sentinel-assets/world.svg");
        image.setAttribute("width", 360);
        image.setAttribute("height", 180);
        svg.append(image);
        for (const c of countries)
          if (Number.isFinite(c.lon) && Number.isFinite(c.lat)) {
            let circle = document.createElementNS(svg.namespaceURI, "circle");
            circle.setAttribute("cx", c.lon + 180);
            circle.setAttribute("cy", 90 - c.lat);
            circle.setAttribute("r", 2 + Math.min(6, Math.sqrt(c.n)));
            const tip = document.createElementNS(svg.namespaceURI, "title");
            tip.textContent = c.name + " · " + c.n;
            circle.append(tip);
            svg.append(circle);
          }
        card.append(svg);
        add("span", "Approximate country averages · 7 days");
      }
      if (["countries", "map"].includes(key) && !countries.length)
        add("span", "No country data");
      if (key === "events" && !last.length) add("span", "No failed requests");
      if (["incidents", "threat", "health"].includes(key)) {
        const v = entity(
          {
            threat: "threat_score",
            health: "security_health",
            incidents: "active_incidents",
          }[key],
        )?.state;
        add("b", v || "—");
        if (key !== "incidents" && Number.isFinite(+v)) {
          add("span", " / 100");
          let m = add("meter", "");
          m.max = 100;
          m.value = +v;
          m.low = 30;
          m.high = 70;
          m.optimum = key === "health" ? 100 : 0;
        }
        if (key === "incidents")
          row("Repeat offenders", entity("repeat_offenders")?.state || "—");
      }
    }
  }
  customElements.define(tag, SentinelCard);
  window.customCards = window.customCards || [];
  window.customCards.push({
    type: tag,
    name: "HA Sentinel · " + title,
    description: "Local security monitoring",
    preview: true,
  });
}
