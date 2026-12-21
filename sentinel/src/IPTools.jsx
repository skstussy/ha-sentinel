import { Help } from "./Help";
import { ToolSignals } from "./Evidence";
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
import { Registry, Verdicts, EvidenceAge } from "./Centre";
import { networkEvidence, signalLabels, signalConfidence } from "../shared.mjs";
import { SourceEvidence } from "./ui";
import { canonical } from "./insights.mjs";

const date = (t) => (t ? new Date(t).toLocaleString() : "Unknown");
function privacyStatus(rows, key) {
  const values = new Set(
    rows.map((r) => r[key]).filter((v) => typeof v === "boolean"),
  );
  return values.size === 2
    ? "Disputed"
    : values.has(true)
      ? "Reported"
      : values.has(false)
        ? "No signal"
        : "Unknown";
}
function TorHistory({ state, r, busy, enqueue }) {
  const [selected, select] = useState("");
  const days = r.historicalDays || [];
  const date = days.find((d) => d.date === selected)?.date || days[0]?.date;
  if (
    state.demo ||
    r.kind !== "public" ||
    !state.config.providers.includes("ExoneraTor")
  )
    return null;
  const active =
    state.config.osintMode === "active" && !state.usage?.ExoneraTor?.disabled;
  return (
    <section className="card opsCard stack2">
      <h2>
        <History /> Historical Tor check
      </h2>
      <p>
        ExoneraTor checks for relays within one day of a retained UTC date. A
        relay match cannot establish who connected or whether they used Tor.
      </p>
      {!date ? (
        <small>No event or ban date at least two UTC days old.</small>
      ) : (
        <>
          <label>
            Search date (UTC){" "}
            <select value={date} onChange={(e) => select(e.target.value)}>
              {days.map((d) => (
                <option key={d.date} value={d.date}>
                  {d.date} · {d.source}
                </option>
              ))}
            </select>
          </label>
          <button
            className="btn"
            disabled={busy || !active}
            onClick={() => {
              if (
                window.confirm(
                  "Send " +
                    r.ip +
                    " and " +
                    date +
                    " UTC to Tor Metrics if uncached? The historical result stays on the timeline until cleared.",
                )
              )
                enqueue(["ExoneraTor"], date);
            }}
          >
            Check ExoneraTor
          </button>
          {!active && (
            <small>Requires Active OSINT and an unpaused quota.</small>
          )}
          <small>
            See the investigation queue for progress and the reputation timeline
            for saved results. For a local comparison open Investigation Centre
            → Historical Tor exit archive. Only a selected month is sent when
            downloading an archive.
          </small>
        </>
      )}
    </section>
  );
}
function Privacy({ r, state }) {
  const rows = networkEvidence(r);
  const providers = Object.entries(r.observations).filter(
    ([, o]) =>
      o.privacySource ||
      [o.vpn, o.proxy, o.tor, o.relay].some((v) => typeof v === "boolean"),
  );
  return (
    <section className="card opsCard stack2">
      <h2>
        <ShieldCheck /> Network privacy
      </h2>
      <ToolSignals r={r} state={state} />
      <div className="privacyMatrix">
        {["vpn", "proxy", "residentialProxy", "relay", "tor", "hosting"].map(
          (k) => {
            const status = privacyStatus(rows, k),
              score = signalConfidence(rows, k);
            return (
              <div key={k} data-signal={status}>
                <small>{signalLabels[k]}</small>
                <strong>{status}</strong>
                {!!score.yes && (
                  <small>
                    {score.label} · {score.yes}/{score.total} positive
                  </small>
                )}
              </div>
            );
          },
        )}
      </div>
      <SourceEvidence saved={false} detail record={r} />
      {providers.map(([name, d]) => (
        <div key={name} className="toolService">
          <b>
            {[d.privacySource || name, d.privacyService]
              .filter(Boolean)
              .join(" · ")}
          </b>
          <small>
            {d.privacySource ? "Database built " : "Observed "}
            {date(d.privacyBuilt || d.at)}
            {d.vpnConfidence != null &&
              " · VPN confidence " + d.vpnConfidence + "%"}
            {d.privacySeen && " · Last seen " + d.privacySeen}
          </small>
          <EvidenceAge at={d.privacyBuilt || d.at} state={state} />
        </div>
      ))}
      <small>
        {r.analysis.evidence.label} · {r.analysis.evidence.sources} sources.{" "}
        {r.analysis.evidence.disagreement.length > 0 &&
          "Disagreement on " +
            r.analysis.evidence.disagreement.join(", ") +
            ". "}
        Unknown means no explicit verdict. Hosting or a country conflict alone
        cannot establish VPN use.
      </small>
    </section>
  );
}
function Compare({ r, api, download }) {
  const [other, choose] = useState(""),
    [pair, show] = useState(null),
    [error, fail] = useState("");
  const ticket = useRef(0);
  async function compare(e) {
    e.preventDefault();
    const view = ++ticket.current;
    fail("");
    show(null);
    try {
      const data = await Promise.all(
        [r.ip, other.trim()].map((ip) => api("tools", { ip })),
      );
      if (view === ticket.current) show(data.map((d) => d.result));
    } catch {
      if (view === ticket.current)
        fail("Unable to compare the selected sources.");
    }
  }
  return (
    <details className="card opsCard">
      <summary>Compare two addresses</summary>
      <form className="stack2" onSubmit={compare}>
        <label>
          Second IP address
          <input
            list="retained-addresses"
            value={other}
            placeholder="Choose a source or enter an IP"
            onChange={(e) => {
              ticket.current++;
              choose(e.target.value);
              show(null);
              fail("");
            }}
          />
        </label>
        <button
          className="btn"
          disabled={!canonical(other) || canonical(other) === r.ip}
        >
          Compare locally
        </button>
      </form>
      {error && <p role="alert">{error}</p>}
      {pair && (
        <div className="stack2">
          <div className="evidencePair">
            {pair.map((x) => {
              const abuse = x.history.find((s) => s.name === "AbuseIPDB"),
                rows = networkEvidence(x);
              return (
                <div key={x.ip}>
                  <strong>{x.ip}</strong>
                  <small>
                    {x.asn ? "AS" + x.asn : "Unknown ASN"} · {x.subnet}
                  </small>
                  <span>{x.attempts} failures</span>
                  <span>
                    {abuse?.score != null
                      ? abuse.score + "% abuse confidence"
                      : "No abuse score"}
                  </span>
                  <span>{abuse?.reports ?? "Unknown"} reports</span>
                  <small>{abuse && date(abuse.at)}</small>
                  {["vpn", "proxy", "tor", "hosting"].map((k) => (
                    <span key={k}>
                      {signalLabels[k]} · {privacyStatus(rows, k)}
                    </span>
                  ))}
                  <small>{x.analysis.evidence.label}</small>
                </div>
              );
            })}
          </div>
          <button
            className="btn"
            onClick={() =>
              download("redacted-comparison", {
                sources: pair.map((x) => x.redacted),
              })
            }
          >
            Redacted comparison report
          </button>
        </div>
      )}
    </details>
  );
}
import { Preview } from "./Workbench";
function Bulk({ state, api, onQueue, busy }) {
  const [ips, pick] = useState([]),
    [providers, enable] = useState([]),
    [filter, search] = useState(""),
    [error, fail] = useState(""),
    [pending, wait] = useState(false);
  const reviewed = (state.bans?.items || [])
    .filter((b) => b.eligible && b.review)
    .map((b) => b.ip);
  const pool = [
    ...new Set([
      ...reviewed,
      ...(state.manualSources || []),
      ...state.all.filter((e) => e.addressKind === "public").map((e) => e.ip),
    ]),
  ];
  const selected = ips.filter((a) => pool.includes(a));
  const enabled = state.config.providers.filter(
    (p) =>
      p !== "GeoLite2" && p !== "ExoneraTor" && !state.usage?.[p]?.disabled,
  );
  const chosen = providers.filter((p) => enabled.includes(p));
  const [page, turn] = useState(0);
  const matches = pool.filter((a) => a.includes(filter.trim())),
    end = Math.max(0, Math.ceil(matches.length / 100) - 1),
    at = Math.min(page, end),
    visible = matches.slice(at * 100, at * 100 + 100);
  async function submit() {
    if (
      !window.confirm(
        "Check " +
          selected.length +
          " public sources with " +
          chosen.join(", ") +
          "? Selected providers may receive these addresses. Tor and X4BNet use shared lists. Checks resume after quota resets while the app runs. Verdicts stay until cleared.",
      )
    )
      return;
    wait(true);
    fail("");
    try {
      const batch = await api("tools", {
        ips: selected,
        providers: chosen,
        confirmed: true,
      });
      pick([]);
      enable([]);
      await onQueue(batch, selected);
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  return (
    <details className="bulkTools">
      <summary>Bulk investigation · {pool.length} public sources</summary>
      <div className="stack2">
        <small>
          Choose up to 24 retained sources. Cached results count once. The queue
          waits for provider limits and resumes eligible work after restart. No
          login events are created.
        </small>
        <div className="tools2">
          <button
            className="btn"
            disabled={!reviewed.length}
            onClick={() => pick(reviewed.slice(0, 24))}
          >
            Select reviewed bans ({Math.min(24, reviewed.length)})
          </button>
          <button className="btn" onClick={() => pick([])}>
            Clear selection
          </button>
          <input
            aria-label="Filter public sources"
            value={filter}
            onChange={(e) => {
              turn(0);
              search(e.target.value);
            }}
            placeholder="Find a public IP"
          />
        </div>
        {end > 0 && (
          <div className="opsHead">
            <button className="btn" disabled={!at} onClick={() => turn(at - 1)}>
              Previous sources
            </button>
            {at + 1}/{end + 1}
            <button
              className="btn"
              disabled={at === end}
              onClick={() => turn(at + 1)}
            >
              Next sources
            </button>
          </div>
        )}
        <div className="bulkPicks">
          {visible.map((a) => (
            <label key={a} className="toolChoice">
              <input
                type="checkbox"
                checked={selected.includes(a)}
                disabled={selected.length >= 24 && !selected.includes(a)}
                onChange={(e) =>
                  pick(
                    e.target.checked
                      ? [...selected, a]
                      : selected.filter((x) => x !== a),
                  )
                }
              />
              {a}
            </label>
          ))}
        </div>
        {selected.length > 0 && <small>Selected · {selected.join(", ")}</small>}
        <div className="tools2">
          {enabled.map((p) => (
            <label key={p} className="toolChoice">
              <input
                type="checkbox"
                checked={chosen.includes(p)}
                onChange={(e) =>
                  enable(
                    e.target.checked
                      ? [...chosen, p]
                      : chosen.filter((x) => x !== p),
                  )
                }
              />
              Bulk · {p}
            </label>
          ))}
        </div>
        {chosen.map((p) => (
          <small key={p}>
            {p} ·{" "}
            {state.usage?.[p]?.until > state.now
              ? "Waiting until " + date(state.usage[p].until)
              : state.config.quotas[p].minute + " requests/minute"}{" "}
            ·{" "}
            {["Tor", "X4BNet"].includes(p)
              ? "shared list"
              : p === "RDAP"
                ? "up to two requests per IP"
                : p === "Reverse DNS"
                  ? "up to nine DNS queries per IP"
                  : "one request per uncached IP"}
          </small>
        ))}
        {!enabled.length && (
          <small>Enable a provider in Settings to queue checks.</small>
        )}
        <Preview {...{ api, ips: selected, chosen }} />
        <button
          className="primary"
          onClick={submit}
          disabled={pending || busy || !chosen.length || !selected.length}
        >
          Queue {selected.length} sources
        </button>
        {error && <p role="alert">{error}</p>}
      </div>
    </details>
  );
}
function Providers({ result, state, enqueue, busy }) {
  const [selected, pick] = useState([]);
  const enabled = state.config.providers.filter(
    (p) => p !== "GeoLite2" && p !== "ExoneraTor",
  );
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
                d.registrant,
                d.registry,
                d.abuseContact,
                d.noPtr && "No PTR record",
                d.names?.length
                  ? d.names
                      .map((x) => x.name + " (" + x.status + ")")
                      .join(" · ")
                  : d.host,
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
                            (
                              state.usage[name].limits ||
                              state.config.quotas[name]
                            ).day - state.usage[name].used.day,
                          ) + " requests left in 24-hour budget"
                        : ""}
                </small>
              )}
              {d && name !== "GeoLite2" && (
                <EvidenceAge at={d.at} state={state} />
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
            Only checked providers can receive this IP. Tor and X4BNet download
            shared lists. RDAP can use two requests. Reverse DNS can use nine
            resolver queries. Cached results are reused. Sentinel keeps the IP,
            provider, time and reputation verdicts in Investigation Centre until
            you clear them.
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
                    "? Selected services can receive this public IP. Tor and X4BNet use shared lists. Reputation verdicts stay on this system until you clear them.",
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
  const batches = [...new Set(jobs.map((j) => j.batch).filter(Boolean))];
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
      {batches.map((b) => {
        const rows = jobs.filter((j) => j.batch === b),
          done = rows.filter((j) => j.end).length;
        return (
          <div className="batchProgress" key={b}>
            <b>
              Batch · {done} of {rows.length} finished
            </b>
            <div className="batchTrack">
              <div style={{ width: (100 * done) / rows.length + "%" }} />
            </div>
            {done < rows.length && (
              <button className="btn" onClick={() => cancel(b, true)}>
                Stop batch
              </button>
            )}
          </div>
        );
      })}
      {jobs.map((job) => (
        <div className="toolService" key={job.id}>
          <div className="opsHead">
            <button className="link" onClick={() => select(job.ip)}>
              {job.ip}
              {job.date && " · " + job.date + " UTC"}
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
          {job.retryAt && !job.end && (
            <small>Next quota check · {date(job.retryAt)}</small>
          )}
          {Object.entries(job.status).map(([p, text]) => (
            <small key={p}>
              {p} · {text}
              {job.saved?.includes(p) && " · Saved to timeline"}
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
    [group, groupBy] = useState("all"),
    [current, track] = useState(null);
  const serial = useRef(0);
  const active = state.config.osintMode === "active" && !state.demo;
  async function local(address) {
    const id = ++serial.current;
    edit(address);
    fail("");
    wait(true);
    set(null);
    groupBy("all");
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
        timer = setTimeout(
          poll,
          data.some((j) => !j.end && !j.retryAt) ? 800 : 6000,
        );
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
  async function enqueue(providers, date) {
    if (!result) return;
    const view = serial.current;
    wait(true);
    fail("");
    try {
      const { job } = await api("tools", {
        ip: result.ip,
        date,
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
  async function cancel(id, batch = false) {
    try {
      await api("tools", batch ? { cancelBatch: id } : { cancel: id });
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
      ...(state.manualSources || []),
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
          Manual checks create no login events, alerts or blocks. Start with
          local tools to read saved results without sending the address.
        </p>
        <div>
          <Help
            topic="schedule"
            first="Passive vs Active OSINT"
            label="Which checks share an address?"
          />
        </div>

        {state.recoverable && (
          <div className="stack2">
            <small>
              {state.recoverable.count} newer cached{" "}
              {state.recoverable.count === 1 ? "verdict" : "verdicts"} for
              reviewed bans. The original lookup type is unknown. Save this
              evidence locally before the cache expires without contacting
              providers.
            </small>
            <button
              className="btn"
              disabled={busy || !!current}
              onClick={async () => {
                if (
                  window.confirm(
                    "Keep the cached verdicts for reviewed bans until cleared? This uses no provider requests.",
                  )
                ) {
                  const view = serial.current;
                  const ok = await action("save-reviewed-cache", {
                    confirmed: true,
                    token: state.recoverable.token,
                  });
                  if (ok && r && serial.current === view) local(r.ip);
                }
              }}
            >
              Save cached verdicts for reviewed bans
            </button>
          </div>
        )}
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
        {active && (
          <Bulk
            state={state}
            api={api}
            busy={busy}
            onQueue={async (batch, ips) => {
              const i = ips.indexOf(r?.ip);
              if (i >= 0)
                track({ id: batch.jobs[i], ip: r.ip, view: serial.current });
              else list(await api("tools"));
            }}
          />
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
                <div className="tools2">
                  {(r.reviewed || !!r.attempts || r.hasManual) && (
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
              <Privacy r={r} state={state} />
              <TorHistory
                key={r.ip}
                state={state}
                r={r}
                busy={busy || !!current}
                enqueue={enqueue}
              />
              <Compare r={r} api={api} download={download} />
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
                {(r.mobile || r.deviceClues?.length > 0) && (
                  <div className="clues">
                    <strong>Device correlation</strong>
                    {r.mobile && (
                      <p>
                        Mobile network · Addresses can rotate or be shared by
                        many subscribers.
                      </p>
                    )}
                    {r.deviceClues?.map((d, i) => (
                      <p key={i}>
                        {d.label} · {d.exact ? "Same IP" : "Related network"}{" "}
                        and matching client family · {d.count} matching failures
                        {d.near ? " · Within 15 minutes of ban" : ""}
                      </p>
                    ))}
                    <small>
                      {!r.deviceClues?.length &&
                        "No matching client family in retained HA logs. "}
                      Verify session times independently before changing a ban.
                    </small>
                  </div>
                )}
                <h3>Reputation timeline · {r.history.length}</h3>
                <Verdicts series={r.history} state={state} />
                {r.hasManual && (
                  <details>
                    <summary>Manage saved verdicts</summary>
                    <p>
                      Manual and recovered verdicts survive cache expiry and
                      routine cleanup. Clearing them leaves events, notes, ban
                      reviews, active cache entries and existing backups intact.
                    </p>
                    <button
                      className="btn"
                      disabled={busy || !!current}
                      onClick={async () => {
                        if (
                          window.confirm(
                            "Permanently clear all manual and recovered verdicts for " +
                              r.ip +
                              "?",
                          )
                        ) {
                          const view = serial.current;
                          const ok = await action("clear-manual-history", {
                            confirmed: true,
                            ip: r.ip,
                          });
                          if (ok && serial.current === view) local(r.ip);
                        }
                      }}
                    >
                      Clear saved verdicts for this IP
                    </button>
                  </details>
                )}
              </section>
              <section className="card opsCard stack2">
                <h2>
                  <Network /> Related infrastructure · {r.relatedCount}
                </h2>
                <small>
                  Shared ASN, subnet or network provider among current ban
                  reviews and {r.truncated ? "the latest 25,000" : "retained"}{" "}
                  failures. Shared infrastructure does not establish shared
                  ownership.
                </small>
                {r.related.length > 0 && (
                  <div className="tools2">
                    {Object.entries({
                      all: "All",
                      sameASN: "ASN",
                      sameRange: "Subnet",
                      sameProvider: "Provider",
                    }).map(([key, label]) => (
                      <button
                        key={key}
                        className="btn"
                        aria-pressed={group === key}
                        onClick={() => groupBy(key)}
                      >
                        {label} ·{" "}
                        {
                          r.related.filter((row) => key === "all" || row[key])
                            .length
                        }
                      </button>
                    ))}
                  </div>
                )}
                {r.related
                  .filter((row) => group === "all" || row[group])
                  .map((row) => (
                    <button
                      key={row.ip}
                      className="row2"
                      onClick={() => local(row.ip)}
                    >
                      {row.ip}{" "}
                      <small>
                        {[
                          row.sameASN && "ASN",
                          row.sameRange && "Subnet",
                          row.sameProvider && "Provider",
                        ]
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
