import React, { useState, useEffect, useRef } from "react";
import {
  Telescope,
  ShieldCheck,
  History,
  Network,
  Layers,
  Download,
  ListChecks,
  RefreshCw,
} from "lucide-react";
import { Registry, Verdicts } from "./Centre";
import { SourceEvidence } from "./ui";
import { canonical } from "./insights.mjs";

const date = (t) => (t ? new Date(t).toLocaleString() : "Unknown");
function Providers({ result, state, enqueue, busy }) {
  const [selected, pick] = useState([]);
  const enabled = state.config.providers.filter((p) => p !== "GeoLite2");
  const allow =
    !state.demo &&
    result.kind === "public" &&
    state.config.osintMode === "active";
  const chosen = selected.filter(
    (p) => enabled.includes(p) && !state.usage?.[p]?.disabled,
  );
  return (
    <section className="card opsCard stack2">
      <h2>
        <Layers /> Provider evidence
      </h2>
      <small>
        Most recent observation per source. Saved records can outlive their
        request cache. Provider times can differ.
      </small>
      {!result.services.length && (
        <p>No saved evidence. Configure providers in Settings.</p>
      )}
      {result.services.map(
        ({ name, data: d, origin, expires, retryAt, paused }) => {
          const remote = enabled.includes(name);
          const values = d
            ? [
                d.cc,
                d.city,
                d.asn && "AS" + d.asn,
                d.org,
                d.isp,
                d.owner,
                d.host,
                d.networkType,
                d.activity,
                d.noise != null &&
                  (d.noise ? "Scanner observed" : "No scanner signal"),
                d.abuse != null && d.abuse + "% abuse confidence",
                d.reports != null && d.reports + " reports",
                d.malicious != null && d.malicious + " malicious",
              ].filter(Boolean)
            : [];
          return (
            <div className="toolService" key={name}>
              <div className="opsHead">
                <b>{name}</b>
                <span>{origin}</span>
              </div>
              {values.length > 0 && (
                <div>{[...new Set(values)].join(" · ")}</div>
              )}
              {d && (
                <small>
                  Observed {date(d.at)} ·{" "}
                  {name === "GeoLite2"
                    ? "Local database"
                    : expires > state.now
                      ? "Cache expires " + date(expires)
                      : "Outside active cache"}
                </small>
              )}
              {remote && (
                <small>
                  {paused
                    ? "Paused"
                    : retryAt > state.now
                      ? "Limited until " + date(retryAt)
                      : state.usage?.[name]
                        ? Math.max(
                            0,
                            state.config.quotas[name].day -
                              state.usage[name].used.day,
                          ) + " requests left in 24-hour budget"
                        : ""}
                </small>
              )}
              {remote && allow && (
                <label className="toolChoice">
                  <input
                    type="checkbox"
                    disabled={paused || busy}
                    checked={chosen.includes(name)}
                    onChange={(e) =>
                      pick(
                        e.target.checked
                          ? [...selected, name]
                          : selected.filter((n) => n !== name),
                      )
                    }
                  />{" "}
                  Check {name}
                </label>
              )}
            </div>
          );
        },
      )}
      {allow && enabled.length > 0 && (
        <>
          <small>
            Only checked providers can receive this IP. Tor downloads a shared
            list. RDAP can use two requests. Cached results are reused.
          </small>
          <button
            className="primary"
            disabled={!chosen.length || busy}
            onClick={() => {
              if (
                window.confirm(
                  "Check " +
                    result.ip +
                    " with " +
                    chosen.join(", ") +
                    "? Selected services can receive this public IP. Tor uses a shared list.",
                )
              )
                enqueue(chosen);
            }}
          >
            Queue selected checks
          </button>
        </>
      )}
      {!allow && (
        <small>
          {state.demo
            ? "External checks are disabled in demo mode."
            : result.kind !== "public"
              ? "Only public sources can use external checks."
              : "Passive mode keeps investigations local."}
        </small>
      )}
    </section>
  );
}
function Queue({ jobs, cancel, select }) {
  return (
    <section className="card opsCard stack2">
      <h2>
        <ListChecks /> Investigation queue
      </h2>
      {!jobs.length && (
        <small>
          No manual checks queued. Completed jobs stay here for up to ten
          minutes.
        </small>
      )}
      {jobs.map((job) => (
        <div className="toolService" key={job.id}>
          <div className="opsHead">
            <button className="link" onClick={() => select(job.ip)}>
              {job.ip}
            </button>
            <small>
              {job.phase} · {job.done}/{job.providers.length}
            </small>
          </div>
          <progress
            aria-label="Checks completed"
            max={job.providers.length}
            value={job.done}
          />
          {job.current && <span>Checking {job.current}</span>}
          {Object.entries(job.status).map(([p, text]) => (
            <small key={p}>
              {p} · {text}
            </small>
          ))}
          {!job.end && (
            <button className="btn" onClick={() => cancel(job.id)}>
              Stop remaining checks
            </button>
          )}
        </div>
      ))}
    </section>
  );
}
export function IPTools({ initial, masked, state, api, go, action, download }) {
  const [input, edit] = useState(initial || ""),
    [result, set] = useState(null),
    [error, fail] = useState(""),
    [busy, wait] = useState(false),
    [jobs, list] = useState([]),
    [current, track] = useState(null);
  const serial = useRef(0);
  const active = state.config.osintMode === "active" && !state.demo;
  async function local(address) {
    const id = ++serial.current;
    edit(address);
    fail("");
    wait(true);
    set(null);
    try {
      const data = await api("tools", { ip: address });
      if (id === serial.current) {
        set(data.result);
        edit(data.result.ip);
      }
    } catch (e) {
      if (id === serial.current) fail(e.message);
    } finally {
      if (id === serial.current) wait(false);
    }
  }
  useEffect(() => {
    if (!masked && initial) local(initial);
    return () => {
      serial.current++;
    };
  }, [initial, masked]);
  useEffect(() => {
    if (masked) return;
    let stop = false,
      timer;
    async function poll() {
      try {
        const data = await api("tools");
        if (stop) return;
        list(data);
        if (current) {
          const job = data.find((j) => j.id === current.id);
          if (!job || job.end) {
            track(null);
            if (current.view === serial.current) local(current.ip);
            return;
          }
        }
        timer = setTimeout(poll, data.some((j) => !j.end) ? 800 : 6000);
      } catch {
        if (!stop) {
          fail("Queue unavailable. Retrying…");
          timer = setTimeout(poll, 6000);
        }
      }
    }
    poll();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [current, masked]);
  async function enqueue(providers) {
    if (!result) return;
    const view = serial.current;
    wait(true);
    fail("");
    try {
      const { job } = await api("tools", {
        ip: result.ip,
        providers,
        confirmed: true,
      });
      track({ id: job, ip: result.ip, view });
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  async function cancel(id) {
    try {
      await api("tools", { cancel: id });
      list(await api("tools"));
    } catch (e) {
      fail(e.message);
    }
  }
  if (masked)
    return (
      <section className="card opsCard">
        Turn off privacy masking to use IP Tools.
      </section>
    );
  const r = result;
  const saved = [
    ...new Set([
      ...(state.bans?.items || []).filter((b) => b.review).map((b) => b.ip),
      ...state.all.map((e) => e.ip),
    ]),
  ];
  return (
    <div className="stack2 toolsPage">
      <section className="card opsCard stack2 toolsLead">
        <div className="opsHead">
          <h2>
            <Telescope /> Investigate an address
          </h2>
          <button className="btn" onClick={() => go(9)}>
            {active ? "Active OSINT" : "Passive"} · Settings
          </button>
        </div>
        <p>
          {active
            ? "New public failures are checked automatically with enabled providers."
            : "Local evidence and cached results only."}{" "}
          Manual checks create no login events, alerts or blocks.
        </p>
        <form
          className="tools2"
          onSubmit={(e) => {
            e.preventDefault();
            local(input.trim());
          }}
        >
          <label>
            IP address
            <input
              aria-label="IP address to investigate"
              value={input}
              list="retained-addresses"
              autoComplete="off"
              spellCheck="false"
              maxLength={64}
              placeholder="IPv4 or IPv6"
              onChange={(e) => {
                edit(e.target.value);
                set(null);
                serial.current++;
                wait(false);
                fail("");
              }}
            />
          </label>
          <datalist id="retained-addresses">
            {saved.slice(0, 200).map((a) => (
              <option key={a} value={a} />
            ))}
          </datalist>
          <button disabled={!canonical(input) || busy} className="primary">
            <RefreshCw />
            {r ? "Re-evaluate locally" : "Run local tools"}
          </button>
        </form>
        {input && !canonical(input) && (
          <small>Enter a single IPv4 or IPv6 address.</small>
        )}
        {!r && !busy && saved.length > 0 && (
          <div className="tools2">
            <small>Recent sources</small>
            {saved.slice(0, 5).map((a) => (
              <button className="btn" key={a} onClick={() => local(a)}>
                {a}
              </button>
            ))}
          </div>
        )}
        {busy && <progress aria-label="Investigating" />}
        {error && <p role="alert">{error}</p>}
      </section>
      <div className="toolsGrid">
        <div className="stack2">
          {r ? (
            <React.Fragment key={r.ip}>
              <section className="card opsCard stack2">
                <div className="opsHead">
                  <h2>
                    <ShieldCheck />
                    {r.ip}
                  </h2>
                  <button
                    className="btn"
                    onClick={() =>
                      download("redacted-investigation", r.redacted)
                    }
                  >
                    <Download />
                    Redacted report
                  </button>
                </div>
                <div className="facts2">
                  <span>
                    {r.family} · {r.kind} · {r.scope}
                  </span>
                  <span>{r.subnet}</span>
                  {r.asn && <span>AS{r.asn}</span>}
                </div>
                <strong>
                  Evidence confidence · {r.analysis.evidence.label}
                </strong>
                <small>
                  {r.analysis.evidence.sources} sources · Confidence describes
                  provider agreement. It cannot identify a person.
                </small>
                <p>{r.analysis.summary}</p>
                <SourceEvidence detail record={r} />
                <div className="tools2">
                  {(r.reviewed || !!r.attempts) && (
                    <button
                      className="btn"
                      onClick={() => go(13, { sourceIp: r.ip })}
                    >
                      Open case file
                    </button>
                  )}
                  {!!r.attempts && (
                    <button
                      className="btn"
                      onClick={() => go(3, { ip: r.ip, exact: r.ip })}
                    >
                      View retained failures
                    </button>
                  )}
                </div>
              </section>
              <section className="card opsCard stack2">
                <h2>
                  <History /> Local history
                </h2>
                <p>
                  {r.attempts} failures · {r.forwarded} from HA logs ·{" "}
                  {r.reviewed ? "Ban reviewed" : "No current review"}
                </p>
                {!!r.attempts && (
                  <small>
                    First {date(r.first)} · Latest {date(r.last)}
                  </small>
                )}
                {r.banned != null && (
                  <small>
                    Banned {date(r.banned)} · {r.nearBan} forwarded failures
                    within 15 minutes
                  </small>
                )}
                {!!r.clients.length && (
                  <p>Client families · {r.clients.join(", ")}</p>
                )}
                {r.labels.map((m, i) => (
                  <span key={i}>
                    {m.kind} · {m.label}
                  </span>
                ))}
                <h3>Reputation timeline · {r.history.length}</h3>
                <Verdicts series={r.history} />
              </section>
              <section className="card opsCard stack2">
                <h2>
                  <Network /> Related sources · {r.relatedCount}
                </h2>
                <small>
                  Shared ASN or address range among current ban reviews and{" "}
                  {r.truncated ? "the latest 25,000" : "retained"} failures.
                  Shared infrastructure does not establish shared ownership.
                </small>
                {r.related.map((row) => (
                  <button
                    key={row.ip}
                    className="row2"
                    onClick={() => local(row.ip)}
                  >
                    {row.ip}{" "}
                    <small>
                      {[row.sameASN && "ASN", row.sameRange && "Subnet"]
                        .filter(Boolean)
                        .join(" + ")}
                    </small>
                  </button>
                ))}
                {r.relatedCount > 50 && (
                  <small>Showing the latest 50 matches.</small>
                )}
              </section>
              {r.kind === "public" && (r.attempts || r.reviewed) ? (
                <details>
                  <summary>Watch this IP and schedule rechecks</summary>
                  <Registry
                    watch
                    state={state}
                    action={action}
                    address={r.ip}
                  />
                </details>
              ) : null}
            </React.Fragment>
          ) : (
            <section className="card opsCard stack2">
              <h2>
                <Network /> Local investigation
              </h2>
              <p>
                Choose a saved source or enter one address to check its range,
                ASN, device labels, forwarded HA logs, provider history and
                related sources.
              </p>
              <small>
                Opening a source never sends it to a provider. The backend does
                not contact the target.
              </small>
            </section>
          )}
        </div>
        <div className="stack2">
          <Queue jobs={jobs} cancel={cancel} select={local} />
          {r && (
            <Providers
              key={r.ip}
              result={r}
              state={state}
              enqueue={enqueue}
              busy={busy || !!current}
            />
          )}
        </div>
      </div>
    </div>
  );
}
