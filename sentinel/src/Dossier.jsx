import React, { useEffect, useState } from "react";
import {
  Network,
  ShieldCheck,
  History,
  MonitorSmartphone,
  FileCheck2,
  ChevronRight,
  Globe2,
} from "lucide-react";
import "./dossier.css";

const when = (t) => (t ? new Date(t).toLocaleString() : "Unknown");
const utc = (t) =>
  new Date(t).toISOString().replace("T", " ").replace(".000Z", "Z");
function Freshness({ row, now }) {
  if (!row) return <small>No saved result</small>;
  const minutes = Math.ceil((row.expires - now) / 60000);
  return (
    <small title={"Observed " + when(row.at)}>
      {minutes > 0
        ? "Cache · " +
          (minutes >= 60 ? Math.floor(minutes / 60) + "h " : "") +
          (minutes % 60) +
          "m left"
        : "Historical · " + when(row.at)}
    </small>
  );
}
function Report({ info, api, ip, reload }) {
  const [includeCount, count] = useState(true),
    [includeStart, start] = useState(true),
    [draft, edit] = useState(null),
    [ok, confirm] = useState(false),
    [busy, lock] = useState(false),
    [message, set] = useState("");
  const reset = () => {
    edit(null);
    confirm(false);
  };
  async function prepare() {
    set("");
    lock(true);
    try {
      edit(await api("abuse/preview", { ip, includeCount, includeStart }));
    } catch (e) {
      set(e.message);
      reload();
    } finally {
      lock(false);
    }
  }
  async function send() {
    if (!draft || !ok || busy) return;
    lock(true);
    try {
      const result = await api("abuse/submit", {
        ip,
        token: draft.token,
        confirmed: true,
      });
      set(
        result.status === "Submitted"
          ? "Submitted to AbuseIPDB."
          : result.status +
              " · Check the history before taking any further action.",
      );
    } catch (e) {
      set(
        e.message + " Check delivery history before taking any further action.",
      );
    } finally {
      reset();
      lock(false);
      reload();
    }
  }
  const e = info.evidence;
  return (
    <section className="netReport" aria-label="Abuse reporting">
      <h4>
        <FileCheck2 size={17} /> Abuse reporting
      </h4>
      <p>
        {e.total} eligible web login failures in 24 hours
        {e.total > 0 && " · Latest " + utc(e.last)}. Excludes previously
        submitted or attempted evidence.
      </p>
      {info.reason ? (
        <p>{info.reason}</p>
      ) : !draft ? (
        <>
          <p>
            Check the source, rule out a known device and verify repeated
            password guessing before reporting. AbuseIPDB may publish your
            comment.
          </p>
          <div className="netOptions">
            <label>
              <input
                type="checkbox"
                checked={includeCount}
                disabled={busy}
                onChange={(e) => count(e.target.checked)}
              />{" "}
              Include count
            </label>
            <label>
              <input
                type="checkbox"
                checked={includeStart}
                disabled={busy}
                onChange={(e) => start(e.target.checked)}
              />{" "}
              Include start time
            </label>
            <button className="btn" disabled={busy} onClick={prepare}>
              Prepare abuse report
            </button>
          </div>
        </>
      ) : (
        <div className="netPreview">
          <strong>Review public submission to AbuseIPDB</strong>
          <p>
            Category 18 · Brute-force login. Only these fields will be shared.
          </p>
          <pre>{JSON.stringify(draft.payload, null, 2)}</pre>
          <small>
            Approval expires at {when(draft.expires)}. Edit the included details
            to change the comment. Raw logs and account labels stay local.
          </small>
          <label>
            <input
              type="checkbox"
              checked={ok}
              onChange={(e) => confirm(e.target.checked)}
              disabled={busy}
            />{" "}
            I verified repeated abusive login attempts and approve sending these
            details.
          </label>
          <div className="netOptions">
            <button className="btn" disabled={busy} onClick={reset}>
              Edit or cancel
            </button>
            <button className="primary" disabled={!ok || busy} onClick={send}>
              {busy ? "Sending…" : "Send to AbuseIPDB"}
            </button>
          </div>
        </div>
      )}
      {message && <p role="status">{message}</p>}
      <details>
        <summary>Report history · {info.history.length}</summary>
        {info.history.length === 0 && <p>No attempts recorded.</p>}
        {info.history.map((r) => (
          <p key={r.at}>
            {utc(r.at)} · {r.total} events · {r.status}
          </p>
        ))}
      </details>
    </section>
  );
}
function label(row) {
  if (row.noPtr) return "No PTR record";
  return (
    row.names?.map((n) => n.name + " · " + n.status).join(", ") ||
    row.host ||
    row.registrant ||
    row.owner ||
    "No label"
  );
}
function NameEvidence({ dns }) {
  if (!dns)
    return <p>No saved DNS response. Use IP Tools to check this address.</p>;
  if (dns.noPtr)
    return (
      <p>
        The resolver found no PTR record. A missing name carries no risk score.
      </p>
    );
  const names = dns.names || [{ name: dns.host, status: "Unverified" }];
  return (
    <>
      {names.map((n) => {
        const hint = [
          ["linodeusercontent.com", "Linode"],
          ["contaboserver.net", "Contabo"],
          ["amazonaws.com", "AWS"],
          ["googleusercontent.com", "Google Cloud"],
          ["cloudapp.azure.com", "Azure"],
          ["digitalocean.com", "DigitalOcean"],
        ].find(
          ([domain]) => n.name === domain || n.name?.endsWith("." + domain),
        );
        return (
          <div className="netName" key={n.name}>
            <code>{n.name}</code>
            <span data-ok={n.status === "Confirmed"}>{n.status}</span>
            {hint && (
              <small>{hint[1]} hosting pattern · hostname clue only</small>
            )}
          </div>
        );
      })}
      {dns.omitted > 0 && (
        <small>{dns.omitted} other names beyond the safety limit.</small>
      )}
      <small>
        Confirmed means the hostname resolved back to this IP. A mismatch may
        reflect a stale record. Neither result proves who used the network.
      </small>
    </>
  );
}
function RegistryEvidence({ registry: r }) {
  if (!r) return <p>No saved registry response. Check RDAP in IP Tools.</p>;
  return (
    <dl>
      {Object.entries({
        Network: r.owner,
        Registrant: r.registrant,
        Allocation: r.start && r.end ? r.start + " – " + r.end : null,
        "Country on file": r.registryCountry,
        Registry: r.registry,
        Handle: r.handle,
        "Parent allocation": r.parent,
        Registered: r.registered?.slice(0, 10),
        "Last change": r.updated?.slice(0, 10),
        "Abuse contact": r.abuseContact || "No mailbox on file",
      }).map(
        ([k, v]) =>
          v && (
            <div key={k}>
              <dt>{k}</dt>
              <dd>{v}</dd>
            </div>
          ),
      )}
    </dl>
  );
}
export function IntelligenceTab({
  state,
  ip,
  rows,
  ban,
  facts,
  api,
  open,
  toggle,
}) {
  const [data, load] = useState(null),
    [error, fail] = useState(false),
    [nonce, bump] = useState(0);
  const reload = () => bump((v) => v + 1);
  useEffect(() => {
    if (!open) {
      load(null);
      fail(false);
      return;
    }
    let active = true;
    api("dossier?ip=" + encodeURIComponent(ip))
      .then((value) => {
        if (active) {
          load(value);
          fail(false);
        }
      })
      .catch(() => {
        if (active) fail(true);
      });
    return () => {
      active = false;
    };
  }, [open, ip, api, state.all, nonce]);
  const profile = state.profiles?.[ip] || {};
  const network = data?.network || [];
  function latest(service) {
    const saved = network.find((n) => n.service === service);
    if (saved) return saved;
    const old =
      ban?.review?.[service]?.evidence || facts.observations?.[service];
    if (old) return { ...old, service };
  }
  const dns = latest("Reverse DNS"),
    reg = latest("RDAP");
  const labels = (state.registry || []).filter(
    (r) => r.kind === "Device" && r.target === ip,
  );
  const groups = new Map();
  for (const e of rows) {
    const key =
      [e.companion ? "HA Companion" : e.agent, e.os, e.method]
        .filter(Boolean)
        .join(" · ") || "Unknown client";
    groups.set(key, (groups.get(key) || 0) + 1);
  }
  const timeline = [
    ...network.map((r) => ({ at: r.at, title: r.service, detail: label(r) })),
    ...rows
      .slice(0, 25)
      .map((e) => ({
        at: e.time,
        title: e.method || "Login failure",
        detail: [e.agent, e.os].filter(Boolean).join(" · ") || "Client unknown",
      })),
    ...(ban?.time
      ? [
          {
            at: ban.time,
            title: "Home Assistant ban",
            detail: "Imported timestamp",
          },
        ]
      : []),
    ...(data?.sessionAt
      ? [
          {
            at: data.sessionAt,
            title: "Successful sign-in",
            detail: "Trusted forwarder · receipt time",
          },
        ]
      : []),
    ...(data?.history || []).map((h) => ({
      at: h.at,
      title: "AbuseIPDB",
      detail: h.status,
    })),
  ].sort((a, b) => b.at - a.at);
  const dnsHistory = network.filter((r) => r.service === "Reverse DNS");
  const changed = dnsHistory.some(
    (x, i) =>
      i > 0 &&
      (x.names?.map((n) => n.name).join() ?? x.host) !==
        (dnsHistory[i - 1].names?.map((n) => n.name).join() ??
          dnsHistory[i - 1].host),
  );
  const completed = [dns, reg].filter(Boolean).length;
  const fresh = [dns, reg].filter((r) => r?.expires > state.now).length;
  const diagnostics = (service) =>
    ban?.review?.[service]?.status || facts.diagnostics?.[service];
  const operator = profile.org || facts.org || facts.isp;
  const asn = profile.asn || facts.asn;
  const abuse = profile.abuse ?? facts.abuse;
  return (
    <div className="netCase">
      <div className="netTabs" role="group" aria-label="Case view">
        <button aria-pressed={!open} onClick={() => toggle(false)}>
          Case overview
        </button>
        <button aria-pressed={open} onClick={() => toggle(true)}>
          <Network size={15} /> Intelligence
        </button>
      </div>
      {open && (
        <div className="netBody">
          {error ? (
            <p role="alert">
              Local evidence could not be loaded.{" "}
              <button className="btn" onClick={reload}>
                Retry
              </button>
            </p>
          ) : !data ? (
            <progress aria-label="Loading local evidence" />
          ) : (
            <>
              <div className="netHeader">
                <div>
                  <small>NETWORK DOSSIER</small>
                  <h3>
                    {operator ||
                      reg?.registrant ||
                      reg?.owner ||
                      "Operator unknown"}
                  </h3>
                </div>
                <div>
                  <small>
                    {completed} of 2 checks saved · {fresh} current
                  </small>
                  <progress
                    aria-label="Network coverage"
                    value={completed}
                    max={2}
                  />
                </div>
              </div>
              <div className="netPath">
                {[reg?.parent, reg?.handle || reg?.owner, asn && "AS" + asn, ip]
                  .filter(Boolean)
                  .map((v, i) => (
                    <React.Fragment key={i}>
                      {i > 0 && <ChevronRight size={14} />}
                      <code>{v}</code>
                    </React.Fragment>
                  ))}
              </div>
              <div className="netMetrics">
                <div>
                  <small>Abuse confidence</small>
                  <strong>{abuse == null ? "Unknown" : abuse + "%"}</strong>
                  <small>
                    {profile.abuseAt
                      ? when(profile.abuseAt)
                      : "Provider evidence"}
                  </small>
                </div>
                <div>
                  <small>VPN assessment</small>
                  <strong>
                    {profile.disputed
                      ? "Conflicting"
                      : profile.label || "Unconfirmed"}
                  </strong>
                  <small>
                    {profile.disputed
                      ? "Providers disagree"
                      : "See overview for VPN history"}
                  </small>
                </div>
                <div>
                  <small>Device attribution</small>
                  <strong>
                    {labels.length ? "Label match" : "Unconfirmed"}
                  </strong>
                  <small>
                    {data.sessionAt
                      ? "Sign-in recorded"
                      : "Verify independently"}
                  </small>
                </div>
              </div>
              <p>
                {data.sessionAt || labels.length
                  ? "Check recognised sessions and clients before acting."
                  : profile.disputed
                    ? "Hosting can support many services. Leave the VPN verdict open until the providers agree."
                    : !rows.length
                      ? "A ban alone cannot establish the original activity."
                      : "Review failure times and known clients before taking action."}
              </p>
              <div className="netColumns">
                <section>
                  <h4>
                    <Globe2 size={17} /> Reverse DNS
                  </h4>
                  <Freshness row={dns} now={state.now} />
                  {!dns && diagnostics("Reverse DNS") && (
                    <p>{diagnostics("Reverse DNS")}</p>
                  )}
                  <NameEvidence dns={dns} />
                  {changed && (
                    <p>Hostname history changed · compare dates below.</p>
                  )}
                </section>
                <section>
                  <h4>
                    <ShieldCheck size={17} /> Registry · RDAP
                  </h4>
                  <Freshness row={reg} now={state.now} />
                  {!reg && diagnostics("RDAP") && <p>{diagnostics("RDAP")}</p>}
                  <RegistryEvidence registry={reg} />
                </section>
              </div>
              <section>
                <h4>
                  <MonitorSmartphone size={17} /> Device and behaviour
                </h4>
                {labels.map((r) => (
                  <p key={r.id}>
                    {r.label} ·{" "}
                    {r.agent && rows.some((e) => e.agent === r.agent)
                      ? "IP and client match"
                      : "Address match only"}
                  </p>
                ))}
                {[...groups]
                  .sort((a, b) => b[1] - a[1])
                  .slice(0, 6)
                  .map(([key, n]) => (
                    <p key={key}>
                      {key} · {n} failures
                    </p>
                  ))}
                {!groups.size && <p>No retained client evidence.</p>}
                <small>
                  {data.sessionAt
                    ? "Successful sign-in received " + when(data.sessionAt)
                    : "No retained successful sign-in from a trusted forwarder."}{" "}
                  Client identifiers are self-reported. Shared IPs can represent
                  several devices.
                </small>
              </section>
              <details>
                <summary>
                  <History size={16} /> Evidence timeline · {timeline.length}
                </summary>
                <small>
                  Up to 25 recent failures, saved lookups, ban and report
                  activity. Times shown in UTC.
                </small>
                <ol>
                  {timeline.map((r, i) => (
                    <li key={i}>
                      <small>{utc(r.at)}</small>
                      <b>{r.title}</b>
                      <span>{r.detail}</span>
                    </li>
                  ))}
                </ol>
              </details>
              <Report info={data} {...{ ip, api, reload }} />
            </>
          )}
        </div>
      )}
    </div>
  );
}
