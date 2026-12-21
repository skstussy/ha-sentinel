import React, { useState, useMemo, useEffect } from "react";
import {
  Network,
  ShieldQuestion,
  ArrowUpRight,
  ScanLine,
  Clock3,
  Radio,
} from "lucide-react";
import { campaignGroups, compareVPN } from "./insights.mjs";
import "./campaigns.css";

const when = (t) => (t ? new Date(t).toLocaleString() : "Time unknown");
function Period({ value, change, all = false }) {
  return (
    <div className="ciTabs" role="group" aria-label="Comparison period">
      {[7, 30, 90, ...(all ? [0] : [])].map((n) => (
        <button key={n} aria-pressed={value === n} onClick={() => change(n)}>
          {n ? n + " days" : "All loaded"}
        </button>
      ))}
    </div>
  );
}
function Graph({ group, selected, focus, profiles }) {
  const start = Math.max(0, Math.floor(group.ips.indexOf(selected) / 10) * 10);
  const ips = group.ips.slice(start, start + 10);
  return (
    <div className="ciGraph">
      <svg viewBox="0 0 420 294" aria-hidden="true">
        <circle cx="210" cy="147" r="114" />
        <circle cx="210" cy="147" r="83" />
        {ips.map((ip, i) => {
          const angle = (2 * Math.PI * i) / ips.length;
          return (
            <path
              key={ip}
              className={ip === selected ? "ciActive" : ""}
              d={
                "M210 147L" +
                (210 + 153 * Math.cos(angle)) +
                " " +
                (147 + 114 * Math.sin(angle))
              }
            />
          );
        })}
      </svg>
      <div className="ciCore">
        <Network />
        <b>{group.ips.length} IPs</b>
      </div>
      {ips.map((ip, i) => {
        const angle = (2 * Math.PI * i) / ips.length;
        return (
          <button
            key={ip}
            style={{
              left: 50 + 36.43 * Math.cos(angle) + "%",
              top: 50 + 38.78 * Math.sin(angle) + "%",
            }}
            aria-pressed={ip === selected}
            title={ip}
            aria-label={"Inspect " + ip}
            onClick={() => focus(ip)}
            data-dispute={!!profiles?.[ip]?.disputed}
          >
            {start + i + 1}
          </button>
        );
      })}
    </div>
  );
}

export function Campaigns({ state, go, masked }) {
  const [days, period] = useState(0),
    [key, pick] = useState(""),
    [source, focus] = useState(""),
    [filter, set] = useState(""),
    [limit, more] = useState(30);
  const groups = useMemo(
    () => (masked ? [] : campaignGroups(state, days)),
    [
      masked,
      state.all,
      state.bans,
      state.profiles,
      state.threats,
      state.updates,
      days,
    ],
  );
  if (masked)
    return (
      <section className="card opsCard">
        Campaign details are hidden in privacy mode.
      </section>
    );
  const list = groups.filter((g) =>
    [...g.links, ...g.ips].some((s) =>
      s.toLowerCase().includes(filter.trim().toLowerCase()),
    ),
  );
  const group = list.find((g) => g.key === key) || list[0],
    ip = group?.ips.includes(source) ? source : group?.ips[0],
    p = state.profiles?.[ip];
  const page = group ? Math.floor(group.ips.indexOf(ip) / 10) : 0;
  return (
    <div className="stack2 ciPage">
      <section className="card opsCard stack2 ciBanner">
        <div className="opsHead">
          <h2>
            <Network /> Campaign Intelligence Centre
          </h2>
          <Period value={days} change={period} all />
        </div>
        <p>
          Explore shared networks across loaded failures and reviewed bans.
          Related infrastructure can belong to unrelated users. Timing and
          repeated signals help prioritise review.
        </p>
        <div className="opsHead">
          <b>{list.length} possible groups</b>
          <input
            type="search"
            aria-label="Filter campaigns"
            placeholder="IP, network or organisation"
            value={filter}
            onChange={(e) => set(e.target.value)}
          />
        </div>
      </section>
      {!group ? (
        <section className="card opsCard">
          No shared networks in this view. Try All loaded to include bans with
          unknown dates.
        </section>
      ) : (
        <div className="ciSplit">
          <section className="ciList" aria-label="Campaign groups">
            {list.slice(0, limit).map((g) => (
              <button
                key={g.key}
                aria-pressed={g === group}
                onClick={() => {
                  pick(g.key);
                  focus("");
                }}
              >
                <small>{g.strength}</small>
                <b>{g.key}</b>
                <span>
                  {g.ips.length} IPs · {g.days} UTC days
                </span>
                <small>
                  {g.disputes} VPN disputes · {g.high} high priority
                </small>
              </button>
            ))}
            {list.length > limit && (
              <button onClick={() => more(limit + 30)}>Show more groups</button>
            )}
          </section>
          <section className="card opsCard stack2 ciFocus">
            <div className="opsHead">
              <h2>{group.links.join(" · ")}</h2>
              <button
                className="primary"
                disabled={!group.last}
                onClick={() => go(2, { replay: true, campaign: group })}
              >
                Replay group <ArrowUpRight />
              </button>
            </div>
            <div className="ciStats">
              {[
                [group.attempts, "failures"],
                [group.count - group.attempts, "bans"],
                [group.countries.length, "countries"],
                [group.changes, "IPs with changes"],
              ].map(([value, label]) => (
                <div key={label}>
                  <b>{value}</b>
                  <small>{label}</small>
                </div>
              ))}
            </div>
            <small>
              <Clock3 size={14} /> {when(group.first)} – {when(group.last)} ·{" "}
              {group.undated} undated
            </small>
            <details className="ciContext">
              <summary>
                {group.bursts} timing overlaps · {group.common.length} shared
                signals · How are these linked?
              </summary>
              <p>
                Timing overlaps count adjacent records from different sources
                within ten minutes. Each signal shows the number of sources that
                share it.
              </p>
              <div className="rxTabs">
                {group.common.map((c) => (
                  <span key={c} className="rxChip">
                    {c}
                  </span>
                ))}
              </div>
              <small>
                Current provider data can fill missing network details. Changes
                reflect recent recorded comparisons. Replay shows dated records
                for these sources in the group interval.
              </small>
            </details>
            <Graph
              group={group}
              selected={ip}
              focus={focus}
              profiles={state.profiles}
            />
            <div className="opsHead">
              <b>
                Source {group.ips.indexOf(ip) + 1} of {group.ips.length}
              </b>
              {group.ips.length > 10 && (
                <div className="ciTabs">
                  <button
                    disabled={!page}
                    onClick={() => focus(group.ips[10 * (page - 1)])}
                  >
                    Previous
                  </button>
                  <button
                    disabled={10 * (page + 1) >= group.ips.length}
                    onClick={() => focus(group.ips[10 * (page + 1)])}
                  >
                    Next
                  </button>
                </div>
              )}
            </div>
            <div className="ciNodes">
              {group.ips.slice(page * 10, page * 10 + 10).map((x, i) => (
                <button
                  key={x}
                  aria-pressed={ip === x}
                  onClick={() => focus(x)}
                >
                  {page * 10 + i + 1} · {x}
                </button>
              ))}
            </div>
            <div className="ciDetail" key={ip}>
              <div className="opsHead">
                <b>{ip}</b>
                <button
                  className="btn"
                  onClick={() => go(13, { sourceIp: ip })}
                >
                  Open investigation
                </button>
              </div>
              <p>
                {p?.label || "No current VPN comparison"} ·{" "}
                {p?.assessment?.kind || "Review retained evidence"}
              </p>
              <small>
                {p?.assessment?.explanation ||
                  "A shared network cannot establish identity. Compare session times and client details."}
              </small>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}

function Analyst({ p, count, known }) {
  const [summary, set] = useState("");
  const facts = JSON.stringify({
    failures: count,
    positive: p?.positive || 0,
    negative: p?.negative || 0,
    disputed: !!p?.disputed,
    recognised: known,
  });
  useEffect(() => {
    set("");
  }, [facts]);
  async function summarise() {
    let session;
    try {
      set("Checking local model…");
      const lm = globalThis.LanguageModel;
      if (!lm || (await lm.availability()) !== "available") throw Error();
      session = await lm.create();
      const result = await session.prompt(
        "Describe these aggregate Home Assistant security observations in one short sentence. Positive and negative refer to VPN provider flags. Do not infer identity, intent or recommend actions. " +
          facts,
      );
      set(String(result).slice(0, 360));
    } catch {
      set(
        "No ready on-device model. The evidence summary above remains available offline.",
      );
    } finally {
      session?.destroy();
    }
  }
  return (
    <div className="ciDetail">
      <b>
        <ShieldQuestion size={16} /> Local interpretation
      </b>
      <p>
        {known
          ? "This source has a local device label. Check its current credentials and confirm the event time."
          : count > 1
            ? "Repeated failures can also come from a client retrying an old password. Compare the timestamps with your own device activity."
            : "Check your devices and HA sessions before changing access."}{" "}
        {p?.assessment?.explanation}
      </p>
      <details>
        <summary>Optional on-device summary</summary>
        <small>
          Uses a ready browser model with counts and flags only. No downloads or
          cloud fallback. Generated text can be wrong and cannot trigger
          actions.
        </small>
        <button
          className="btn"
          onClick={summarise}
          disabled={summary === "Checking local model…"}
        >
          Summarise on device
        </button>
        {summary && <p role="status">{summary}</p>}
      </details>
    </div>
  );
}

export function CaseReview({ ip, state, series = [], rows, ban, api, go }) {
  const [days, period] = useState(30),
    [snapshot, save] = useState(null);
  const p = state.profiles?.[ip],
    stats = compareVPN(series, state.now, days, state.config.staleHours);
  const tag = stats.providers.filter((r) => r.yes > 0).length;
  const known = !!state.registry?.some(
    (x) => x.kind === "Device" && x.target === ip,
  );
  const at = ban?.time || rows[0]?.time;
  const enabled = state.config.providers.includes("X4BNet");
  useEffect(() => {
    let active = true;
    save(null);
    if (at && enabled)
      api("range-history?ip=" + encodeURIComponent(ip) + "&at=" + at)
        .then((r) => {
          if (active) save(r);
        })
        .catch(() => {
          if (active) save({ error: true });
        });
    return () => {
      active = false;
    };
  }, [ip, at, enabled, api]);
  return (
    <section className="ciCase stack2">
      <Analyst p={p} count={rows.length} known={known} />
      <div className="opsHead">
        <h3>
          <Radio size={16} /> VPN history
        </h3>
        <Period value={days} change={period} />
      </div>
      <b>
        {p?.disputed
          ? "Current disagreement"
          : stats.unresolved
            ? "Earlier disagreement · unresolved"
            : stats.resolved
              ? "Providers converged · " + when(stats.resolved)
              : stats.providers.length < 2
                ? "Not enough sources to compare"
                : "No disagreement observed in this window"}
      </b>
      <small>
        {stats.checks} distinct observations across {stats.providers.length}{" "}
        sources in loaded history. {tag} reported a positive at least once.
        Repeat results show persistence. Missing checks cannot resolve a
        dispute.
      </small>
      {!!stats.providers.length && (
        <div className="ciTable">
          <table>
            <thead>
              <tr>
                <th>Provider</th>
                <th>Yes</th>
                <th>No</th>
                <th>Neutral</th>
                <th>Changes</th>
              </tr>
            </thead>
            <tbody>
              {stats.providers.map((r) => (
                <tr key={r.name}>
                  <th>{r.name}</th>
                  <td>{r.yes}</td>
                  <td>{r.no}</td>
                  <td>{r.neutral}</td>
                  <td>{r.changes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {stats.providers.map((r) => (
        <details key={r.name}>
          <summary>
            {r.name} · {when(r.points.at(-1).at)}
          </summary>
          <div className="ciTimeline">
            {r.points
              .slice()
              .reverse()
              .map((point) => (
                <div key={point.at} data-vote={point.vote}>
                  {when(point.at)} ·{" "}
                  {point.vote > 0
                    ? "Detected"
                    : point.vote < 0
                      ? "Negative"
                      : "No range match"}
                </div>
              ))}
          </div>
        </details>
      ))}
      {enabled && (
        <small>
          X4BNet at {ban?.time ? "ban" : "latest failure"} ·{" "}
          {snapshot?.error
            ? "Unavailable"
            : snapshot
              ? (snapshot.match ? "Listed" : "No match") +
                " · snapshot " +
                when(snapshot.at)
              : "No contemporaneous snapshot"}
        </small>
      )}
      <div className="rxTabs">
        <button className="btn" onClick={() => go(18)}>
          Explore campaigns
        </button>
      </div>
    </section>
  );
}

export function ResponseBrief({ state, e, go }) {
  const p = state.profiles?.[e.ip];
  const count = state.all.filter((r) => r.ip === e.ip).length;
  return (
    <details className="ciDrawer">
      <summary>
        <ScanLine size={16} /> Investigation brief
      </summary>
      <Analyst
        p={p}
        count={count}
        known={
          !!state.registry?.some(
            (r) => r.kind === "Device" && r.target === e.ip,
          )
        }
      />
      <p>
        {p?.label || "No comparable VPN observations"} · {count} loaded failures
      </p>
      <button className="btn" onClick={() => go(13, { sourceIp: e.ip })}>
        Compare evidence
      </button>
    </details>
  );
}
