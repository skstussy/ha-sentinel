import { CaseEvidence } from "./Evidence";
import React, { useState, useEffect, useMemo } from "react";
import ipaddr from "ipaddr.js";
import { SourceEvidence } from "./ui";
import { banRecords, prefix, reputation } from "./insights.mjs";
import { countryConflict, day } from "../shared.mjs";
import { FolderSearch, ShieldCheck, Download } from "lucide-react";
const stamp = (t) => (t ? new Date(t).toLocaleString() : "Unknown");
export function indicators(e) {
  return [
    ["vpn", "VPN"],
    ["proxy", "Proxy"],
    ["hosting", "Hosting"],
    ["cloud", "Cloud"],
    ["tor", "Tor"],
    ["noise", "Scanner"],
  ]
    .filter(([k]) => e[k] === true || (k === "hosting" && !!e[k]))
    .map(([, name]) => name);
}
function match(r, e) {
  try {
    if (r.kind === "Network") {
      const [a, n] = ipaddr.parseCIDR(r.target);
      return ipaddr.process(e.ip).match(a, n);
    }
    if (r.kind === "Watch ASN") return String(e.asn) === r.target;
    return r.target === e.ip;
  } catch {
    return false;
  }
}
export function Clues({ state, ip, rows, ban }) {
  const e = { ...ban, ...rows[0], ip },
    matches = (state.registry || []).filter((r) => match(r, e));
  const recent = rows.filter((x) => x.time >= state.now - 7 * day);
  const recurring = recent.filter((x) =>
    ["Token exchange", "WebSocket"].includes(x.method),
  );
  const history = state.all.filter(
    (x) => x.ip !== ip && e.asn && e.asn === x.asn,
  );
  return (
    <div className="clues">
      <strong>Device evidence</strong>
      {matches.map((r) => (
        <p key={r.id}>
          {r.kind} · {r.label} ·{" "}
          {r.kind === "Device"
            ? r.agent
              ? recent.some((x) => x.agent === r.agent)
                ? "IP and recent client family match"
                : "IP only · client unconfirmed"
              : "IP match only"
            : "Shared network or watch match"}
        </p>
      ))}
      {!matches.length && (
        <p>
          No registry match.{" "}
          {rows.length
            ? "Compare the times and client families with a known session."
            : "No retained failure links this address to a device."}
        </p>
      )}
      {recurring.length >= 3 && (
        <p>
          {recurring.length} token or WebSocket failures in seven days. Check
          for a client using expired credentials.
        </p>
      )}
      {history.length > 0 && (
        <p>
          Previously seen ASN · {new Set(history.map((x) => x.ip)).size} other
          event sources
        </p>
      )}
      {indicators(e).length > 0 && (
        <p>Provider signals · {indicators(e).join(" · ")}</p>
      )}
      <small>
        Networks and client families can be shared. These clues never grant
        access.
      </small>
    </div>
  );
}
export function Registry({ state, action, address, watch = false }) {
  const [kind, set] = useState(watch ? "Watch IP" : "Device"),
    [days, period] = useState(0),
    [target, edit] = useState(address || "");
  const providers = state.config.providers.filter((x) =>
    ["AbuseIPDB", "GreyNoise", "Tor", "VirusTotal"].includes(x),
  );
  return (
    <section className="card opsCard stack2">
      <h2>
        <ShieldCheck /> Devices & watchlists
      </h2>
      <p>
        Labels are local observations. Watch alerts are configured under
        Notifications.
      </p>
      <form
        className="tools2"
        onSubmit={async (ev) => {
          ev.preventDefault();
          const form = ev.currentTarget,
            d = Object.fromEntries(new FormData(form));
          if (
            days &&
            !window.confirm(
              "Schedule checks of " +
                target +
                " with " +
                d.provider +
                " every " +
                days +
                " day(s)? External services may receive this public IP.",
            )
          )
            return;
          if (
            await action("registry", {
              ...d,
              target,
              kind,
              days,
              confirmed: !!days,
              provider: d.provider || "",
            })
          ) {
            form.reset();
            set("Device");
            period(0);
            edit("");
          }
        }}
      >
        <label>
          Entry type
          <select
            value={kind}
            onChange={(ev) => {
              set(ev.target.value);
              period(0);
              edit(
                ev.target.value === "Network" && address
                  ? prefix(address)
                  : ev.target.value === "Watch ASN"
                    ? ""
                    : address || "",
              );
            }}
          >
            {["Device", "Network", "Watch IP", "Watch ASN"].map((k) => (
              <option key={k}>{k}</option>
            ))}
          </select>
        </label>
        <label>
          {kind === "Network"
            ? "Network CIDR"
            : kind === "Watch ASN"
              ? "ASN"
              : "IP address"}
          <input
            required
            maxLength={100}
            value={target}
            onChange={(e) => edit(e.target.value)}
          />
        </label>
        <label>
          Local label
          <input name="label" required maxLength={64} />
        </label>
        {kind === "Device" && (
          <label>
            Client family (optional)
            <input name="agent" placeholder="HomeAssistant" maxLength={40} />
          </label>
        )}
        {kind === "Watch IP" && state.config.osintMode !== "active" && (
          <small>Scheduled checks require Active OSINT.</small>
        )}
        {kind === "Watch IP" && state.config.osintMode === "active" && (
          <>
            <label>
              Recheck
              <select value={days} onChange={(ev) => period(+ev.target.value)}>
                <option value="0">Off · local only</option>
                <option value="1">Daily</option>
                <option value="7">Weekly</option>
              </select>
            </label>
            {!!days && (
              <label>
                Saved provider
                <select required name="provider">
                  <option value="">Select provider</option>
                  {providers.map((p) => (
                    <option key={p}>{p}</option>
                  ))}
                </select>
              </label>
            )}
          </>
        )}
        <button className="btn">Add entry</button>
      </form>
      {kind === "Watch IP" && !!days && (
        <small>
          Only reviewed public IPs or retained event sources. Uses saved limits
          and cache. Remove the entry to stop.
        </small>
      )}
      {state.registry?.map((r) => (
        <div key={r.id} className="row2">
          <span>
            <b>{r.label}</b> · {r.kind} · {r.target}
            <small>
              {r.agent}
              {r.days
                ? " · " +
                  r.provider +
                  " · " +
                  r.result +
                  " · next " +
                  stamp(r.due)
                : ""}
            </small>
          </span>
          <button
            className="btn"
            onClick={() =>
              window.confirm("Remove this local entry and any schedule?") &&
              action("remove-registry", { id: r.id, confirmed: true })
            }
          >
            Remove entry
          </button>
        </div>
      ))}
    </section>
  );
}
function pdf(file) {
  // Only fixed labels, numeric aggregates and validated stages. No page URL or user text.
  const lines = [
    "HA SENTINEL  /  CASE REPORT",
    "Redacted summary",
    "Status   " + file.stage,
    "Case revisions   " + file.revision,
    "Original ban date   " +
      (file.initial.ban
        ? new Date(file.initial.ban).toISOString().slice(0, 10)
        : "Unknown"),
    "Original event score   " + (file.initial.event?.score ?? "Unavailable"),
    "Provider records   " +
      Object.keys(file.initial.review || file.initial.event?.observations || {})
        .length,
    "Recent decisions (UTC)",
    ...file.changes
      .slice(-16)
      .map(
        (c) => new Date(c.time).toISOString().slice(0, 10) + "    " + c.stage,
      ),
    "Source details, notes and attachments withheld.",
  ];
  const body =
    "BT /F1 14 Tf 52 770 Td 26 TL " +
    lines
      .map((t) => "(" + t.replace(/[^A-Za-z0-9 .\/-]/g, "") + ") Tj T*")
      .join(" ") +
    " ET";
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    "<< /Length " + body.length + " >>\nstream\n" + body + "\nendstream",
  ];
  let doc = "%PDF-1.4\n",
    xref = "xref\n0 6\n0000000000 65535 f \n";
  objects.forEach((s, i) => {
    xref += String(doc.length).padStart(10, "0") + " 00000 n \n";
    doc += i + 1 + " 0 obj\n" + s + "\nendobj\n";
  });
  doc +=
    xref +
    "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n" +
    doc.length +
    "\n%%EOF\n";
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([doc], { type: "application/pdf" }));
  a.download = "sentinel-case-redacted.pdf";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}
// Read local evidence only. A failed history request must not hide a saved ban or disable case notes.
export function useRetained(ip, state, ban, api, initial) {
  const [loaded, set] = useState(null);
  const fallback = useMemo(
    () => state.all.filter((e) => e.ip === ip),
    [ip, state.all],
  );
  useEffect(() => {
    let active = true;
    const key = "?ip=" + encodeURIComponent(ip);
    Promise.allSettled([api("source" + key), api("reputation" + key)]).then(
      ([events, history]) => {
        if (active)
          set({
            rows: events.value,
            history: history.value,
            failed:
              events.status === "rejected" || history.status === "rejected",
          });
      },
    );
    return () => {
      active = false;
    };
  }, [ip, state.all]);
  const rows = loaded?.rows || fallback;
  const series = useMemo(
    () => reputation(rows, ban, loaded?.history, initial),
    [rows, ban, loaded, initial],
  );
  return { rows, series, loading: !loaded, failed: loaded?.failed };
}
export function EvidenceAge({ at, state }) {
  if (!at || !state) return null;
  const h = Math.max(0, Math.floor((state.now - at) / 3600000));
  const stale = h >= (state.config.staleHours ?? 72);
  return (
    <small className="evidenceAge" data-stale={stale}>
      {stale ? "Stale · " : ""}
      {h < 1 ? "Under 1h old" : h + "h old"}
    </small>
  );
}
function Trend({ series, field, title }) {
  const rows = series
    .filter((s) => s.name === "AbuseIPDB" && Number.isFinite(s[field]))
    .slice(0, 30)
    .reverse();
  if (rows.length < 2) return null;
  const high =
    field === "score" ? 100 : Math.max(1, ...rows.map((s) => s[field]));
  const value = rows.at(-1)[field],
    diff = value - rows.at(-2)[field];
  const points = rows.map((s, i) => [
    5 + (190 * i) / (rows.length - 1),
    51 - (45 * s[field]) / high,
  ]);
  const delta =
    diff === 0
      ? "Unchanged"
      : (diff > 0 ? "+" : "") + diff + (field === "score" ? " pts" : "");
  return (
    <div className="verdictTrend" key={rows.at(-1).at}>
      <small>{title}</small>
      <div>
        <strong>
          {value}
          {field === "score" ? "%" : ""}
        </strong>{" "}
        <span>{delta}</span>
      </div>
      <svg
        role="img"
        aria-label={
          title +
          " over " +
          rows.length +
          " checks, oldest first. " +
          rows.map((s) => s[field]).join(", ")
        }
        viewBox="0 0 200 57"
      >
        <path
          d="M5 6H195M5 28.5H195M5 51H195"
          stroke="currentColor"
          opacity=".16"
          fill="none"
        />
        <polyline
          points={points.map((p) => p.join(",")).join(" ")}
          pathLength="1"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinejoin="round"
          fill="none"
        />
        {points.map(([x, y], i) => (
          <circle
            key={i}
            cx={x}
            cy={y}
            r={i === points.length - 1 ? 3.5 : 2}
            fill="currentColor"
          >
            <title>{stamp(rows[i].at) + " · " + rows[i][field]}</title>
          </circle>
        ))}
      </svg>
      <small>{rows.length} checks · latest change</small>
    </div>
  );
}
export function Verdicts({ series, state }) {
  const [cap, more] = useState(5);
  return (
    <>
      {!series.length && (
        <p>No retained provider verdicts. Opening this view uses no quota.</p>
      )}
      {!!series.length && <EvidenceAge state={state} at={series[0].at} />}
      <div className="verdictTrends">
        <Trend series={series} field="score" title="Abuse confidence" />
        <Trend series={series} field="reports" title="Abuse reports" />
      </div>
      {series.slice(0, cap).map((s) => (
        <div className="evidenceLine" key={s.at + s.name}>
          <b>
            {s.name}
            {s.origin && <small>{s.origin} · Saved</small>}
          </b>
          <span>
            {s.label}
            {s.reports != null &&
              (s.label ? " · " : "") +
                s.reports +
                (s.reports === 1 ? " report" : " reports")}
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
    </>
  );
}
function Dossier({ ip, state, action, api, go, select }) {
  const [file, load] = useState(null),
    [error, fail] = useState(""),
    [busy, wait] = useState(false);
  const [reload, refresh] = useState(0);
  const bans = useMemo(() => banRecords(state.bans), [state.bans]),
    ban = bans.find((e) => e.ip === ip);
  const { rows, series, loading, failed } = useRetained(
    ip,
    state,
    ban,
    api,
    file?.initial,
  );
  const facts = { ...ban, ...rows[0] },
    related = useMemo(() => {
      const range = prefix(ip),
        seen = new Set();
      for (const e of [...bans, ...state.all])
        if (
          e.ip !== ip &&
          ((facts.asn && facts.asn === e.asn) || prefix(e.ip) === range)
        )
          seen.add(e.ip);
      return [...seen];
    }, [bans, state.all, ip, facts.asn]);
  useEffect(() => {
    let dead = false;
    const key = "?ip=" + encodeURIComponent(ip);
    api("file" + key)
      .then((f) => {
        if (!dead) load(f);
      })
      .catch(() => {
        if (!dead) fail("Unable to load retained evidence.");
      });
    return () => {
      dead = true;
    };
  }, [ip, reload]);
  async function save(e) {
    e.preventDefault();
    const form = e.currentTarget,
      data = new FormData(form),
      f = data.get("attachment");
    if (f.size > 4096 || (f.size && !/\.txt$/i.test(f.name)))
      return fail("Use a text file of 4 KB or less.");
    wait(true);
    fail("");
    try {
      const ok = await action("case-file", {
        ip,
        revision: file.revision || 0,
        stage: data.get("stage"),
        note: data.get("note"),
        reason: data.get("reason"),
        attachment: await f.text(),
      });
      if (ok) {
        load(null);
        refresh((x) => x + 1);
      }
    } catch {
      fail("Cannot read this file.");
    } finally {
      wait(false);
    }
  }
  return (
    <article className="card opsCard stack2">
      <div className="opsHead">
        <h2>
          <FolderSearch />
          {ip}
        </h2>
        <button className="btn" onClick={() => go(15, { sourceIp: ip })}>
          Open IP Tools
        </button>
        <button className="btn" onClick={() => go(4, { sourceIp: ip })}>
          Open IP workspace
        </button>
      </div>
      <div className="facts2">
        <span>{rows.length} loaded failures</span>
        <span>HA ban · {stamp(ban?.time || file?.initial?.ban)}</span>
        <span>
          {facts.country || facts.cc || "Unknown location"}{" "}
          {facts.asn ? "· AS" + facts.asn : ""}
        </span>
      </div>
      <CaseEvidence {...{ state, ip, rows, facts, ban, series, select }} />
      <SourceEvidence detail record={ban} context="Ban review" />
      <SourceEvidence
        detail
        record={rows[0] || (!ban ? { ip } : undefined)}
        context="Latest event"
        saved={!ban}
      />
      {failed && (
        <p role="alert">
          Some local history could not be loaded. Counts may be incomplete.
        </p>
      )}
      <details className="verdicts">
        <summary>
          Reputation timeline ·{" "}
          {loading
            ? "Loading…"
            : series.length + (series.length === 1 ? " check" : " checks")}
        </summary>
        {!loading && (
          <>
            {!!series.length && (
              <small>
                Saved checks, newest first. Times refer to provider checks, not
                login attempts.
              </small>
            )}
            <Verdicts series={series} state={state} />
          </>
        )}
      </details>
      <Clues {...{ state, ip, rows, ban }} />
      {ban && (
        <button className="btn" onClick={() => go(5, { review: ip })}>
          Review unban steps
        </button>
      )}
      {error && <p role="alert">{error}</p>}
      {file && (
        <form key={file.revision || 0} className="stack2" onSubmit={save}>
          <div className="tools2">
            <label>
              Case status
              <select name="stage" defaultValue={file.stage || "New"}>
                {[
                  "New",
                  "Investigating",
                  "Suspicious",
                  "Legitimate",
                  "Resolved",
                ].map((k) => (
                  <option key={k}>{k}</option>
                ))}
              </select>
            </label>
            <label>
              Decision reason
              <input name="reason" maxLength={600} />
            </label>
          </div>
          <label>
            Investigation note
            <textarea name="note" maxLength={600} rows="3" />
          </label>
          <label>
            Attach plain text · up to 4 KB
            <input name="attachment" type="file" accept=".txt,text/plain" />
          </label>
          <small>
            Keep secrets out of case files. Decisions never modify a block.
            Files expire after {state.config.retention} days without an update.
          </small>
          <div className="tools2">
            <button className="primary" disabled={busy}>
              Save case
            </button>
            {file.initial && (
              <button type="button" className="btn" onClick={() => pdf(file)}>
                <Download />
                Redacted PDF
              </button>
            )}
          </div>
        </form>
      )}
      {file?.initial && (
        <details>
          <summary>Original evidence</summary>
          <SourceEvidence
            detail
            saved={false}
            record={file.initial}
            context="Original ban review"
          />
          <SourceEvidence
            detail
            saved={false}
            record={file.initial.event}
            context="Original event"
          />
          <pre>{JSON.stringify(file.initial, null, 2)}</pre>
        </details>
      )}
      {file?.changes
        ?.slice()
        .reverse()
        .map((c, i) => (
          <div key={i} className="clues">
            <strong>
              {stamp(c.time)} · {c.stage}
            </strong>
            <p>
              {c.reason} {c.note}
            </p>
            {c.attachment && (
              <details>
                <summary>Text attachment</summary>
                <pre>{c.attachment}</pre>
              </details>
            )}
          </div>
        ))}
      <details>
        <summary>
          Related sources · {related.length} with shared ASN or range
        </summary>
        {related.slice(0, 50).map((a) => (
          <button className="btn" key={a} onClick={() => select(a)}>
            {a}
          </button>
        ))}
      </details>
      <details>
        <summary>Events and recent actions</summary>
        {rows.slice(0, 50).map((e) => (
          <p key={e.id}>
            {stamp(e.time)} · {e.method} · {e.score}/100
          </p>
        ))}
        {state.audit
          .filter(
            (a) =>
              a.target?.split(" · ")[0] === ip ||
              rows.some((e) => a.target === "#" + e.id),
          )
          .map((a) => (
            <p key={a.id}>
              {stamp(a.time)} · {a.action}
            </p>
          ))}
      </details>
    </article>
  );
}
export function Centre({
  state,
  initialVPN,
  initial,
  action,
  api,
  go,
  masked,
}) {
  const [selected, select] = useState(initial || ""),
    [search, set] = useState("");
  const byIP = useMemo(
    () => new Map(state.files?.map((f) => [f.ip, f.stage])),
    [state.files],
  );
  const [feedFilter, setFeedFilter] = useState("");
  const [onlyVPN, toggleVPN] = useState(initialVPN);
  const [onlyConflicts, filterConflicts] = useState(false);
  const { choices, conflicts, sources } = useMemo(() => {
    const bans = banRecords(state.bans);
    const choices = [
      ...new Set(
        [...(state.files || []), ...bans, ...state.all]
          .map((e) => e.ip)
          .concat(state.manualSources || []),
      ),
    ];
    const conflicts = new Map(),
      sources = new Map();
    for (const e of state.all) {
      if (sources.has(e.ip)) continue;
      sources.set(e.ip, e);
      if (countryConflict(e)) conflicts.set(e.ip, e);
    }
    for (const e of bans) {
      sources.set(e.ip, e);
      if (countryConflict(e)) conflicts.set(e.ip, e);
    }
    return { choices, conflicts, sources };
  }, [state.files, state.bans, state.all, state.manualSources]);
  if (masked)
    return (
      <section className="card opsCard">
        Turn off privacy masking to inspect local case files.
      </section>
    );
  const disputed = choices.filter((a) => state.profiles?.[a]?.disputed).length;
  const matches = choices.filter(
    (a) =>
      (!feedFilter || state.threats?.[a]?.[feedFilter]?.length) &&
      (!onlyConflicts || conflicts.has(a)) &&
      (!onlyVPN || state.profiles?.[a]?.disputed) &&
      (a + " " + (byIP.get(a) || "Unfiled"))
        .toLowerCase()
        .includes(search.toLowerCase()),
  );
  // Keep an open draft mounted when the source list is filtered.
  const ip = selected || choices[0];
  return (
    <div className="caseGrid">
      <div className="stack2">
        <section className="card opsCard stack2">
          <h2>Case files</h2>
          <input
            type="search"
            aria-label="Filter case sources"
            placeholder="Find an IP or status"
            value={search}
            onChange={(e) => set(e.target.value)}
          />
          {(state.feedHealth?.files.length > 0 || feedFilter) && (
            <select
              aria-label="Local feed evidence"
              value={feedFilter}
              onChange={(e) => setFeedFilter(e.target.value)}
            >
              <option value="">All local evidence</option>
              <option value="hits">Feed matches</option>
              <option value="changes">Changed since previous file</option>
            </select>
          )}
          {(conflicts.size > 0 || onlyConflicts) && (
            <button
              className="btn"
              aria-pressed={onlyConflicts}
              onClick={() => filterConflicts(!onlyConflicts)}
            >
              Country conflicts · {conflicts.size}
            </button>
          )}
          {(disputed > 0 || onlyVPN) && (
            <button
              className="btn evFilter"
              aria-pressed={!!onlyVPN}
              onClick={() => toggleVPN(!onlyVPN)}
            >
              VPN disputes · {disputed}
            </button>
          )}
          <div className="caseList">
            {matches.slice(0, 200).map((a) => (
              <button
                className="row2"
                key={a}
                aria-pressed={a === ip}
                onClick={() => select(a)}
              >
                {a}
                <SourceEvidence
                  record={conflicts.get(a) || sources.get(a) || { ip: a }}
                />
                <small>{byIP.get(a) || "Unfiled"}</small>
                {state.profiles?.[a]?.rows.length > 0 && (
                  <small
                    className="evTag"
                    data-alert={state.profiles[a].disputed}
                  >
                    {state.profiles[a].label} · {state.profiles[a].rows.length}{" "}
                    checks
                  </small>
                )}
              </button>
            ))}
          </div>
          <small>
            {matches.length
              ? "Showing up to 200 matching sources."
              : "No matching sources."}
          </small>
        </section>
        <Registry key={ip} {...{ state, action, address: ip }} />
      </div>
      {ip ? (
        <Dossier key={ip} {...{ ip, state, action, api, go, select }} />
      ) : (
        <p>
          Case files become available with a retained event, ban review or saved
          manual verdict.
        </p>
      )}
    </div>
  );
}
