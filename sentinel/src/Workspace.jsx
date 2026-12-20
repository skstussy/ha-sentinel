import React, { useMemo, useState, useEffect } from "react";
import {
  ScanSearch,
  Layers,
  ShieldBan,
  ArrowRight,
  Smartphone,
  History,
  Network,
  ChevronLeft,
  ChevronRight,
} from "lucide-react";
import {
  banRecords,
  deviceEvidence,
  groupSources,
  prefix,
  reputation,
} from "./insights.mjs";
import { num, Flag } from "./ui";
import { confidence } from "../shared.mjs";

const stamp = (t) =>
  t == null
    ? "Unknown time"
    : new Date(t).toLocaleString(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      });

export function NetworkGroups({
  records,
  choose,
  masked = false,
  compact = false,
}) {
  const [mode, change] = useState("asn"),
    [active, select] = useState(null),
    [limit, more] = useState(7);
  const groups = useMemo(() => groupSources(records, mode), [records, mode]);
  const max = Math.max(1, ...groups.map((g) => g.ips.size));
  return (
    <section className="card opsCard networks">
      <div className="opsHead">
        <h2>
          <Network />
          Network intelligence
        </h2>
        <select
          aria-label="Group network activity"
          value={mode}
          onChange={(e) => {
            change(e.target.value);
            select(null);
            more(7);
          }}
        >
          <option value="asn">ASN</option>
          <option value="provider">Provider</option>
          {!masked && <option value="prefix">IP range</option>}
        </select>
      </div>
      <p>
        Ranked by high-risk attempts, then unique IPs.{" "}
        {mode === "prefix" && "Ranges use IPv4 /24 and IPv6 /48."}
      </p>
      {!groups.length && <p>No network observations in this period.</p>}
      {groups.slice(0, compact ? 6 : limit).map((g) => {
        const expanded = active === g.key && !masked;
        return (
          <div className="netLine" key={g.key}>
            <button
              disabled={masked || compact}
              aria-expanded={expanded}
              onClick={() => select(expanded ? null : g.key)}
            >
              <span>
                <b>{masked && mode === "prefix" ? "Masked range" : g.key}</b>
                <small>
                  {g.attempts} attempts · {g.bans} bans · {g.high} high risk
                </small>
              </span>
              <strong>
                {num(g.ips.size)} {g.ips.size === 1 ? "IP" : "IPs"}
              </strong>
              <i style={{ width: (100 * g.ips.size) / max + "%" }} />
            </button>
            {expanded && (
              <div className="netMembers">
                {[...g.ips].map((ip) => (
                  <button className="btn" key={ip} onClick={() => choose(ip)}>
                    {ip}
                    <ArrowRight />
                  </button>
                ))}
              </div>
            )}
          </div>
        );
      })}
      {!compact && groups.length > limit && (
        <button className="btn" onClick={() => more(limit + 10)}>
          More networks
        </button>
      )}
    </section>
  );
}

function DeviceCheck({ ip, at, events, cases }) {
  const [ref, set] = useState(""),
    [when, time] = useState("");
  const info = deviceEvidence(
    events,
    ip,
    at,
    ref,
    when ? Date.parse(when) : null,
  );
  const resolved = cases.filter(
    (c) => c.ip === ip && c.stage === "False positive",
  );
  return (
    <section className="deviceCheck">
      <h3>
        <Smartphone />
        Device correlation
      </h3>
      <p>
        {info.count} matching HA failures ·{" "}
        {info.agents.join(", ") || "No client name recorded"}
      </p>
      <div>
        {at == null
          ? "Ban timestamp unavailable"
          : info.nearby.length + " within 15 minutes of " + stamp(at)}
        {info.nearAgents.length > 0 && " · " + info.nearAgents.join(", ")}
      </div>
      {resolved.length > 0 && (
        <p>
          {resolved.length} prior incident(s) on this IP were marked as false
          positives.
        </p>
      )}
      <p>
        Compare with the last-used IP and local time from a known HA session
        under Profile → Security. This comparison stays in this view.
      </p>
      <div className="deviceInputs">
        <label>
          Known session IP
          <input
            value={ref}
            autoComplete="off"
            spellCheck={false}
            maxLength={64}
            onChange={(e) => set(e.target.value)}
          />
        </label>
        <label>
          Session time (optional)
          <input
            type="datetime-local"
            value={when}
            onChange={(e) => time(e.target.value)}
          />
        </label>
        <button
          className="btn"
          onClick={() => {
            set("");
            time("");
          }}
        >
          Clear
        </button>
      </div>
      {ref && (
        <p role="status">
          {info.same === null
            ? "Enter a valid IP address."
            : !info.same
              ? "Different IP addresses."
              : info.gap == null
                ? "Same IP. No time comparison available."
                : info.gap <= 15
                  ? "Same IP and within 15 minutes."
                  : "Same IP, outside the 15-minute window."}
        </p>
      )}
      <small>
        IP sharing, reassignment and generic client names limit attribution.
        Verify the device independently before removing a ban.
      </small>
    </section>
  );
}

import { Clues } from "./Centre";
function Profile({ ip, state, ban, open, go, api }) {
  const [loaded, set] = useState(null),
    [cap, more] = useState(5);
  const newest = state.all.find((e) => e.ip === ip);
  const [anchor, focus] = useState("auto");
  useEffect(() => {
    let active = true;
    Promise.all([
      api("source?ip=" + encodeURIComponent(ip)),
      api("reputation?ip=" + encodeURIComponent(ip)),
    ])
      .then(([rows, history]) => {
        if (active) set({ rows, history });
      })
      .catch(() => {
        if (active) set({ failed: true });
      });
    return () => {
      active = false;
    };
  }, [ip, newest?.id, newest?.checkedAt, ban?.at, state.all]);
  const rows = loaded?.rows || state.all.filter((e) => e.ip === ip);
  const head = rows[0];
  const facts = { ...head, ...ban };
  const series = useMemo(
    () => reputation(rows, ban, loaded?.history),
    [rows, ban, loaded],
  );
  const reference =
    anchor === "event" ? head?.time : ban ? ban.time : head?.time;
  const obs = ban
    ? Object.fromEntries(
        Object.entries(ban.review)
          .filter(([, r]) => r.evidence)
          .map(([k, r]) => [k, r.evidence]),
      )
    : head?.observations || {};
  const entries = Object.keys(obs);
  const policy = state.policy.find((r) => r.ip === ip);
  return (
    <article className="card opsCard sourceProfile">
      <div className="opsHead">
        <h2>
          <Flag cc={facts.cc} />
          <code>{ip}</code>
        </h2>
        <strong>{ban ? "HA ban" : policy?.status || "No active block"}</strong>
      </div>
      <p>
        {[
          facts.city,
          facts.country || facts.cc,
          facts.asn && "AS" + facts.asn,
          facts.org || facts.isp,
          prefix(ip),
        ]
          .filter(Boolean)
          .join(" · ")}
      </p>
      {!loaded && <small>Loading retained history…</small>}
      {loaded?.failed && (
        <p role="alert">
          Some history could not be loaded. Showing dashboard evidence only.
        </p>
      )}
      <div className="opsFacts">
        <span>
          Failures<b>{num(rows.length)}</b>
        </span>
        <span>
          Last attempt<b>{head ? stamp(head.time) : "None retained"}</b>
        </span>
        <span>
          HA ban<b>{ban ? stamp(ban.time) : "None reviewed"}</b>
        </span>
      </div>
      <Clues {...{ state, ip, rows, ban }} />
      <div className="opsLinks">
        <button className="btn" onClick={() => go(13, { sourceIp: ip })}>
          Open case file
        </button>
        {head && (
          <button className="btn" onClick={() => open(head)}>
            Latest event
          </button>
        )}
        {head && (
          <button className="btn" onClick={() => go(3, { ip, exact: ip })}>
            All attempts
          </button>
        )}
        {ban && (
          <button className="btn" onClick={() => go(5, { review: ip })}>
            <ShieldBan />
            Review ban
          </button>
        )}
      </div>
      <h3>
        <Layers />
        Saved intelligence
      </h3>
      {entries.length ? (
        <>
          <small>
            {confidence(obs).label} · {ban ? "Ban review" : "Latest event"}
          </small>
          {entries.map((name) => {
            const d = obs[name];
            return (
              <div key={name} className="evidenceLine">
                <b>{name}</b>
                <span>
                  {[
                    d.cc,
                    d.org || d.isp,
                    d.networkType,
                    d.activity,
                    d.host,
                    d.tor != null && (d.tor ? "Tor exit" : "No Tor signal"),
                    d.noise != null &&
                      (d.noise ? "Scanner observed" : "No scanner signal"),
                    d.abuse != null && d.abuse + "% confidence",
                    d.malicious != null && d.malicious + " malicious",
                  ]
                    .filter(Boolean)
                    .join(" · ") || "Checked"}
                </span>
                <time>{stamp(d.at)}</time>
              </div>
            );
          })}
        </>
      ) : (
        <p>No provider observations on this record.</p>
      )}
      <h3>
        <History />
        Reputation history
      </h3>
      {!series.length && (
        <p>No retained provider verdicts. Opening this view uses no quota.</p>
      )}
      {series.slice(0, cap).map((s) => (
        <div className="evidenceLine" key={s.at + s.name}>
          <b>{s.name}</b>
          <span>
            {s.label}
            {s.reports != null && " · " + s.reports + " reports"}
            {Number.isFinite(s.score) && (
              <meter
                min="0"
                max="100"
                value={s.score}
                aria-label="Abuse confidence"
              />
            )}
          </span>
          <time>{stamp(s.at)}</time>
        </div>
      ))}
      {series.length > cap && (
        <button className="link" onClick={() => more(cap + 20)}>
          Older checks
        </button>
      )}
      {ban && head && (
        <label className="matchRef">
          Compare device against{" "}
          <select value={anchor} onChange={(e) => focus(e.target.value)}>
            <option value="auto">HA ban</option>
            <option value="event">Latest failure</option>
          </select>
        </label>
      )}
      <DeviceCheck ip={ip} at={reference} events={rows} cases={state.cases} />
    </article>
  );
}

export function Workspace({ state, open, go, api, initial, masked }) {
  const [chosen, choose] = useState(initial),
    [search, find] = useState(""),
    [page, flip] = useState(0);
  const bans = useMemo(() => banRecords(state.bans), [state.bans]);
  const data = useMemo(() => [...bans, ...state.all], [bans, state.all]);
  const list = useMemo(() => {
    const map = new Map();
    for (const e of data) {
      if (!map.has(e.ip)) map.set(e.ip, { ...e, count: 0 });
      if (!e.ban) map.get(e.ip).count++;
    }
    return [...map.values()];
  }, [data]);
  useEffect(() => {
    choose(initial);
  }, [initial]);
  const target = list.find((e) => e.ip === chosen);
  const results = list.filter((e) =>
    [e.ip, e.org, e.isp, e.city, e.cc, e.country, e.asn && "AS" + e.asn]
      .join(" ")
      .toLowerCase()
      .includes(search.trim().toLowerCase()),
  );
  const current = Math.min(
    page,
    Math.max(0, Math.ceil(results.length / 8) - 1),
  );
  function select(ip) {
    choose(ip);
    const panel = document.getElementById("originProfile");
    if (
      panel &&
      (panel.getBoundingClientRect().top < 0 || window.innerWidth <= 1180)
    )
      panel.scrollIntoView({ block: "start" });
  }
  if (masked)
    return (
      <div className="card opsCard">
        <p>Turn off masking to inspect source details.</p>
      </div>
    );
  return (
    <section className="workspaceGrid" aria-label="IP investigation workspace">
      <section className="card opsCard sourcesList">
        <h2>
          <ScanSearch />
          Investigate an IP
        </h2>
        <p>{num(list.length)} sources from loaded attempts and reviewed bans</p>
        <input
          type="search"
          aria-label="Search saved sources"
          placeholder="IP, city, ASN or provider"
          onChange={(e) => {
            find(e.target.value);
            flip(0);
          }}
          value={search}
        />
        {results.slice(current * 8, current * 8 + 8).map((e) => (
          <button
            className="sourceChoice"
            key={e.ip}
            aria-pressed={chosen === e.ip}
            onClick={() => select(e.ip)}
          >
            <Flag cc={e.cc} />
            <span>
              <code>{e.ip}</code>
              <small>
                {e.ban ? "HA ban · " : ""}
                {e.count} attempts {e.asn && " · AS" + e.asn}
              </small>
            </span>
            <ArrowRight />
          </button>
        ))}
        {!results.length && <p>No matching records.</p>}
        {results.length > 8 && (
          <div className="opsPages">
            <button
              title="Previous sources"
              disabled={!current}
              onClick={() => flip(current - 1)}
            >
              <ChevronLeft />
            </button>
            {current + 1} / {Math.ceil(results.length / 8)}
            <button
              title="Next sources"
              disabled={(current + 1) * 8 >= results.length}
              onClick={() => flip(current + 1)}
            >
              <ChevronRight />
            </button>
          </div>
        )}
      </section>
      <div id="originProfile">
        {target ? (
          <Profile
            key={chosen}
            ip={chosen}
            ban={target.ban ? target : null}
            {...{ state, open, go, api }}
          />
        ) : (
          <NetworkGroups records={data} choose={select} />
        )}
      </div>
      {target && (
        <div className="workspaceWide">
          <NetworkGroups records={data} choose={select} />
        </div>
      )}
    </section>
  );
}
