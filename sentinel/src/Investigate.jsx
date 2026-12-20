import React, { useState } from "react";
import { Badge, Empty, Flag, ago } from "./ui";
import { ShieldCheck, FileDown, ChevronRight } from "lucide-react";
import { Mask } from "./Customize";
export function Health({ state, go }) {
  const [show, toggle] = useState(false);
  return (
    <section className="health card">
      <div className="row">
        <button onClick={() => toggle(!show)} aria-expanded={show}>
          <ShieldCheck /> Security health{" "}
          <b>{state.totals.security_health}/100</b>
          <ChevronRight />
        </button>
        <button className="link" onClick={() => go(10)}>
          {state.totals.active_incidents} open incidents
        </button>
        <span className="spacer" />
        <button onClick={() => go(11)}>
          <i className={state.health.connected ? "" : "offline"} />
          {state.demo
            ? "Simulated stream"
            : state.health.connected
              ? "Stream connected"
              : "Stream offline"}
        </button>
      </div>
      {show && (
        <>
          <p>
            Sentinel configuration and recent checks. This score does not assess
            your whole network.
          </p>
          {state.checks.map(([ok, n, t]) => (
            <div className="line" key={t}>
              <span>
                {ok ? "✓" : "○"} {t}
              </span>
              <b>
                {ok ? n : 0} / {n}
              </b>
            </div>
          ))}
        </>
      )}
    </section>
  );
}
function CaseForm({ item, action, open, go, all }) {
  const [owner, assign] = useState(item.owner),
    [stage, change] = useState(item.stage),
    [note, write] = useState("");
  const itemEvent = all.find((e) => e.incident === item.id);
  return (
    <form
      className="caseForm"
      onSubmit={async (e) => {
        e.preventDefault();
        if (await action("case", { incident: item.id, owner, stage, note }))
          write("");
      }}
    >
      <p>
        {new Date(item.first).toLocaleString()} –{" "}
        {new Date(item.last).toLocaleString()} · {item.attempts} failures within
        a sequence with gaps of at most 30 minutes.
      </p>
      <div className="row">
        <input
          placeholder="Assign investigator"
          className="sensitive"
          value={owner}
          maxLength={60}
          onChange={(e) => assign(e.target.value)}
        />
        <select
          aria-label="Incident status"
          value={stage}
          onChange={(e) => change(e.target.value)}
        >
          {["Open", "Investigating", "Resolved", "False positive"].map((t) => (
            <option key={t}>{t}</option>
          ))}
        </select>
        <input
          className="sensitive"
          placeholder="Investigation update"
          maxLength={600}
          value={note}
          onChange={(e) => write(e.target.value)}
        />
        <button className="primary">Update incident</button>
        {itemEvent && (
          <button type="button" className="btn" onClick={() => open(itemEvent)}>
            Investigate
          </button>
        )}
        <button
          type="button"
          className="link"
          onClick={() =>
            go(3, {
              ip: item.ip,
              exact: item.ip,
              a: item.first,
              b: item.last + 1,
            })
          }
        >
          View attempts
        </button>
      </div>
      {item.history.map((h, i) => (
        <p key={i}>
          {new Date(h.time).toLocaleString()} · {h.stage}{" "}
          <span className="sensitive">
            {h.actor} → {h.owner || "Unassigned"} · {h.text}
          </span>
        </p>
      ))}
    </form>
  );
}
export function Incidents({ state, action, open, go }) {
  const [filter, set] = useState(""),
    [limit, more] = useState(30),
    [expanded, pick] = useState();
  const rows = state.cases.filter((x) =>
    [x.ip, x.stage, x.owner, "#" + x.id]
      .join(" ")
      .toLowerCase()
      .includes(filter.toLowerCase()),
  );
  return (
    <section className="card padded">
      <h2>Grouped incidents</h2>
      <p>
        Three or more attempts from one source or a score of at least 60.
        Showing the latest 1,000 groups. Resolve a case to review its events or
        mark a false positive to dismiss them.
      </p>
      <input
        type="search"
        placeholder="IP, status, owner or case #"
        value={filter}
        onChange={(e) => set(e.target.value)}
      />
      {rows.slice(0, limit).map((x) => (
        <div className="case" key={x.id}>
          <button
            className="line"
            onClick={() => pick(expanded === x.id ? null : x.id)}
          >
            <small>#{x.id}</small>
            <Mask>{x.ip}</Mask>
            <b>{x.attempts} attempts</b>
            <span>{x.stage}</span>
            <span className="sensitive">{x.owner || "Unassigned"}</span>
            <Badge e={{ score: x.score }} />
            <time>{ago(x.last, state.now)}</time>
            <ChevronRight />
          </button>
          {expanded === x.id && (
            <CaseForm {...{ item: x, action, open, go, all: state.all }} />
          )}
        </div>
      ))}
      {!rows.length && <Empty>No matching incidents</Empty>}
      {rows.length > limit && (
        <button className="btn" onClick={() => more(limit + 30)}>
          Load more
        </button>
      )}
    </section>
  );
}
export function Compare({ all, open, go }) {
  const sources = new Map();
  for (const e of all) {
    if (!sources.has(e.ip)) sources.set(e.ip, { ...e, n: 0 });
    sources.get(e.ip).n++;
  }
  const [a, first] = useState(""),
    [b, second] = useState("");
  const rows = [...sources.values()].sort((a, b) => b.n - a.n);
  const picks = [sources.get(a) || rows[0], sources.get(b) || rows[1]];
  const nets = new Map();
  for (const e of rows)
    if (e.org) nets.set(e.org, (nets.get(e.org) || 0) + e.n);
  if (!rows.length) return null;
  return (
    <section className="card padded compare">
      <h2>Compare IP reputation</h2>
      <p>
        Most frequent sources first. Scores reflect each source’s latest event.
      </p>
      <div className="profileGrid">
        {picks.map(
          (e, i) =>
            e && (
              <div key={i}>
                <select
                  className="sensitive"
                  aria-label={"Compare source " + (i + 1)}
                  value={e.ip}
                  onChange={(t) => (i ? second : first)(t.target.value)}
                >
                  {rows.map((r) => (
                    <option key={r.ip}>{r.ip}</option>
                  ))}
                </select>
                <div className="line">
                  <Flag cc={e.cc} />
                  {e.country || "Unknown"} <Badge e={e} />
                </div>
                <div className="line">
                  {e.n} attempts {e.n >= 3 ? "· Repeat offender" : ""}{" "}
                  <b>{e.score}/100</b>
                </div>
                <p>
                  {e.org || "Network unavailable"} ·{" "}
                  {e.asn ? "AS" + e.asn : "ASN unavailable"}
                  <br />
                  Abuse confidence{" "}
                  {e.abuse != null ? e.abuse + "%" : "unavailable"} ·{" "}
                  {e.reports ?? "Unknown"} reports
                </p>
                <button className="link" onClick={() => open(e)}>
                  Investigate source
                </button>
              </div>
            ),
        )}
      </div>
      <h3>Networks by attempt volume</h3>
      <div className="row">
        {[...nets]
          .sort((a, b) => b[1] - a[1])
          .slice(0, 8)
          .map(([name, n]) => (
            <button
              key={name}
              className="btn"
              onClick={() => go(3, { q: name })}
            >
              {name} · {n}
            </button>
          ))}
      </div>
    </section>
  );
}
export function ActivityLog({ audit, now }) {
  const [q, set] = useState(""),
    [kind, filter] = useState("");
  const rows = audit.filter(
    (x) =>
      [x.action, x.target, x.actor]
        .join(" ")
        .toLowerCase()
        .includes(q.toLowerCase()) &&
      (!kind || kind === x.action),
  );
  return (
    <section className="card padded log">
      <h2>Activity log</h2>
      <p>
        Latest 200 administrative and service events · Live refresh every six
        seconds
      </p>
      <div className="row">
        <input
          type="search"
          placeholder="Search activity"
          value={q}
          onChange={(e) => set(e.target.value)}
        />
        <select
          aria-label="Action"
          value={kind}
          onChange={(e) => filter(e.target.value)}
        >
          <option value="">All actions</option>
          {[...new Set(audit.map((x) => x.action))].map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
      </div>
      {rows.map((a) => (
        <div key={a.id} className="line">
          <i
            className={
              /failed|denied|offline|unavailable/i.test(a.action + a.target)
                ? "offline"
                : ""
            }
          />
          <time>{new Date(a.time).toLocaleString()}</time>
          <b>{a.action}</b>
          <code className="sensitive spacer">{a.target}</code>
          <small className="sensitive">{a.actor}</small>
          <small>{ago(a.time, now)}</small>
        </div>
      ))}
      {!rows.length && <Empty>No matching activity</Empty>}
    </section>
  );
}
export function Evidence({ e, demo, action, config }) {
  return (
    <>
      <h3>IP reputation · provider evidence</h3>
      {demo ? (
        <p>Simulated provider evidence. Refresh is disabled in demo mode.</p>
      ) : e.addressKind !== "public" ? (
        <p>Lookup skipped. Only public IP addresses are eligible.</p>
      ) : (
        <>
          <button
            className="btn"
            disabled={!config.providers.length}
            onClick={() => action("refresh", { ip: e.ip })}
          >
            Refresh latest source intelligence
          </button>
          <p>
            {config.osintMode === "active"
              ? "Queries enabled providers for this public address. Refresh updates the latest event only."
              : "Passive mode only checks local files. Use IP Tools to review all saved evidence."}
          </p>
        </>
      )}
      {e.conflicts?.length > 0 && (
        <p className="warning">
          Provider disagreement · {[...new Set(e.conflicts)].join(", ")}
        </p>
      )}
      {Object.entries(e.observations || {}).map(
        ([provider, { at, ...data }]) => (
          <details key={provider}>
            <summary>
              {provider} · {new Date(at).toLocaleString()}
            </summary>
            {Object.entries(data).map(([k, v]) => (
              <div className="line" key={k}>
                {k}
                <code className="sensitive">{String(v)}</code>
              </div>
            ))}
          </details>
        ),
      )}
    </>
  );
}
export function Report({ items, demo, action }) {
  const byIP = new Map();
  for (const e of items) {
    if (!byIP.has(e.ip)) byIP.set(e.ip, { ...e, n: 0 });
    const x = byIP.get(e.ip);
    x.n++;
    x.score = Math.max(e.score, x.score);
  }
  return (
    <details className="printable">
      <summary>Printable incident report</summary>
      <h2>HA Sentinel · Security report {demo ? "· Simulation" : ""}</h2>
      <p>
        {items.length} failed requests · {byIP.size} sources · Generated{" "}
        {new Date().toLocaleString()}. Network origins are approximate.
        Techniques are inferred.
      </p>
      <button
        className="btn export"
        onClick={() => {
          action("export", { count: items.length });
          window.print();
        }}
      >
        <FileDown /> Print or save PDF
      </button>
      {[...byIP.values()]
        .sort((a, b) => b.score - a.score)
        .map((r) => (
          <div key={r.ip} className="line">
            <Mask>{r.ip}</Mask>
            {r.country || "Unknown"} · {r.n} attempts · latest {r.type} · peak{" "}
            {r.score}/100
          </div>
        ))}
    </details>
  );
}
