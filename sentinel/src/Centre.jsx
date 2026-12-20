import React, { useState, useEffect, useMemo } from "react";
import ipaddr from "ipaddr.js";
import { banRecords, prefix } from "./insights.mjs";
import { day } from "../shared.mjs";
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
function Registry({ state, action, address }) {
  const [kind, set] = useState("Device"),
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
        {kind === "Watch IP" && (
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
function Dossier({ ip, state, action, api, go, select }) {
  const [file, load] = useState(null),
    [error, fail] = useState(""),
    [busy, wait] = useState(false);
  const [history, setHistory] = useState([]),
    [reload, refresh] = useState(0);
  const rows = useMemo(
      () => state.all.filter((e) => e.ip === ip),
      [state.all, ip],
    ),
    bans = useMemo(() => banRecords(state.bans), [state.bans]),
    ban = bans.find((e) => e.ip === ip);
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
    Promise.all([api("file" + key), api("reputation" + key)])
      .then(([f, h]) => {
        if (!dead) {
          load(f);
          setHistory(h);
        }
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
        <summary>Reputation timeline · {history.length} checks</summary>
        {history.map((x, i) => (
          <p key={i}>
            {stamp(x.at)} · {x.provider} ·{" "}
            {Object.entries(x)
              .filter(([k]) => !["provider", "at"].includes(k))
              .map(([k, v]) => k + " " + v)
              .join(" · ")}
          </p>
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
export function Centre({ state, initial, action, api, go, masked }) {
  const [selected, select] = useState(initial || ""),
    [search, set] = useState("");
  const byIP = useMemo(
    () => new Map(state.files?.map((f) => [f.ip, f.stage])),
    [state.files],
  );
  const choices = useMemo(
    () => [
      ...new Set([
        ...(state.files || []).map((f) => f.ip),
        ...banRecords(state.bans).map((e) => e.ip),
        ...state.all.map((e) => e.ip),
      ]),
    ],
    [state.files, state.bans, state.all],
  );
  if (masked)
    return (
      <section className="card opsCard">
        Turn off privacy masking to inspect local case files.
      </section>
    );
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
          <div className="caseList">
            {choices
              .filter((a) =>
                (a + " " + (byIP.get(a) || "Unfiled"))
                  .toLowerCase()
                  .includes(search.toLowerCase()),
              )
              .slice(0, 200)
              .map((a) => (
                <button
                  className="row2"
                  key={a}
                  aria-pressed={a === ip}
                  onClick={() => select(a)}
                >
                  {a}
                  <small>{byIP.get(a) || "Unfiled"}</small>
                </button>
              ))}
          </div>
          <small>Showing up to 200 matching sources.</small>
        </section>
        <Registry key={ip} {...{ state, action, address: ip }} />
      </div>
      {ip ? (
        <Dossier key={ip} {...{ ip, state, action, api, go, select }} />
      ) : (
        <p>Case files become available with a retained event or ban review.</p>
      )}
    </div>
  );
}
