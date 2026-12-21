import { Guide, Signals } from "./Evidence";
import { SourceEvidence } from "./ui";
import React, { useState } from "react";
import { ScanSearch } from "lucide-react";
import { Mask } from "./Customize";

const date = (t) => (t == null ? "Unknown" : new Date(t).toLocaleString());

function UnbanSteps({ ip, ingress, action, go }) {
  const [device, verify] = useState(false),
    [fixed, repair] = useState(false),
    [ready, record] = useState(false);
  return (
    <details className="unban">
      <summary>Unban in Home Assistant</summary>
      <p>
        Confirm ownership using independent session evidence. A shared IP may
        represent multiple people. Restart Home Assistant after removing a
        native ban.
      </p>
      <button className="btn" onClick={() => go(13, { sourceIp: ip })}>
        Review case and device clues
      </button>
      <div className="stack2">
        <label>
          <input
            type="checkbox"
            checked={device}
            onChange={(e) => {
              verify(e.target.checked);
              record(false);
            }}
          />
          I verified the device and ban time
        </label>
        <label>
          <input
            type="checkbox"
            checked={fixed}
            onChange={(e) => {
              repair(e.target.checked);
              record(false);
            }}
          />
          I fixed the credentials or stopped the failing client
        </label>
        <button
          className="btn"
          disabled={!device || !fixed || ready}
          onClick={async () =>
            record(await action("unban-review", { ip, confirmed: true }))
          }
        >
          Record review
        </button>
        {ready && (
          <>
            <p>
              Review saved. No policy changed. Open Configure in the HA Sentinel
              integration, select this address and confirm. Restart Home
              Assistant to apply. Check proxy blocks separately.
            </p>
            {ingress && (
              <a
                className="btn"
                target="_top"
                href="/config/integrations/integration/ha_sentinel"
              >
                Open HA Sentinel integration
              </a>
            )}
          </>
        )}
      </div>
      <small>
        Requires companion 1.7.0 or later. Only a Home Assistant administrator
        can remove this ban.
      </small>
    </details>
  );
}
function Evidence({ review }) {
  return Object.entries(review).map(([name, { status, evidence, checked }]) => {
    const e = evidence || {};
    const location = [e.city, e.region, e.cc].filter(Boolean).join(", ");
    const fields = [
      location,
      e.asn && "AS" + e.asn,
      e.org,
      e.isp,
      e.owner,
      e.networkType,
      e.host,
      e.activity,
      e.tor != null && (e.tor ? "Tor exit" : "No Tor signal"),
      e.abuse != null && "Abuse confidence " + e.abuse + "%",
      e.reports != null && e.reports + " reports",
      e.malicious != null && e.malicious + " malicious detections",
      e.noise != null && (e.noise ? "Scanner observed" : "No scanner signal"),
    ].filter(Boolean);
    return (
      <div className="banEvidence" key={name}>
        <strong>{name}</strong> · {status}
        {fields.length > 0 && <div>{fields.join(" · ")}</div>}
        <small>
          {e.at ? "Evidence from " + date(e.at) : "Checked " + date(checked)}
        </small>
      </div>
    );
  });
}

export function BanReview({
  state,
  bans,
  config,
  action,
  go,
  ingress,
  masked,
  initialIp,
}) {
  const [estimate, quote] = useState(null);
  const [remote, select] = useState([]);
  const [busy, setBusy] = useState(false);
  const [search, setSearch] = useState(initialIp || "");
  if (!bans?.items.length) return null;
  const enabled = config.providers.filter(
    (p) =>
      p !== "ExoneraTor" && (p === "GeoLite2" || config.osintMode === "active"),
  );
  const selected = enabled.filter(
    (name) => name === "GeoLite2" || remote.includes(name),
  );
  const eligible = bans.items.filter((item) => item.eligible).length;
  const reviewed = bans.items.filter((item) => item.review).length;
  const running = !!bans.remaining;
  const items = bans.items.filter(
    (item) => masked || item.ip.includes(search.trim().toLowerCase()),
  );
  const token = bans.revision + selected.join("/");
  async function start() {
    setBusy(true);
    try {
      if (
        await action("import-bans", {
          revision: bans.revision,
          providers: selected,
        })
      )
        select([]);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="card padded banReview">
      <div className="row">
        <h2>Home Assistant bans</h2>
        {bans.items.some(
          (item) => item.eligible && item.banned != null && item.review,
        ) && (
          <button className="btn" onClick={() => go(2, { replay: true })}>
            Replay on attack map
          </button>
        )}
      </div>
      <p>
        {bans.items.length} listed · {eligible} public · {reviewed} checked
      </p>
      <p>
        Import existing bans for investigation without adding login attempts.
        Ban times come from Home Assistant. Results describe the network today.
      </p>
      {!running && eligible > 0 && (
        <>
          {enabled.includes("GeoLite2") && <p>GeoLite2 runs locally.</p>}
          {!!enabled.filter((n) => n !== "GeoLite2").length && (
            <fieldset>
              <legend>Optional external checks</legend>
              <p>
                Tor and X4BNet download shared lists. Other external services
                receive the public IPs. Saved limits and caching apply.
              </p>
              {enabled
                .filter((n) => n !== "GeoLite2")
                .map((name) => (
                  <label key={name}>
                    <input
                      type="checkbox"
                      checked={remote.includes(name)}
                      onChange={(e) =>
                        select(
                          e.target.checked
                            ? [...remote, name]
                            : remote.filter((n) => n !== name),
                        )
                      }
                    />
                    {name}
                  </label>
                ))}
            </fieldset>
          )}
          {selected.length > 0 && (
            <div className="stack2">
              <button
                className="btn"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const r = await action("preview-bans", {
                      providers: selected,
                      revision: bans.revision,
                    });
                    quote({ token, rows: r?.estimate });
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                Estimate requests
              </button>
              {estimate?.token === token &&
                estimate.rows?.map((r) => (
                  <small key={r.name}>
                    {r.name} · {r.hits} cached · up to {r.requests} requests now{" "}
                    {r.missing
                      ? "· key missing"
                      : r.paused
                        ? "· paused"
                        : r.until
                          ? "· deferred until " + date(r.until)
                          : ""}
                  </small>
                ))}
              <small>
                Estimates use local data. Deferred checks may use quota later.
                Unfinished batches resume after restart while the ban list and
                permissions still match.
              </small>
            </div>
          )}
          <div className="row">
            <button
              className="primary"
              disabled={!selected.length || busy}
              onClick={start}
            >
              <ScanSearch />
              Import and investigate {eligible} {eligible === 1 ? "IP" : "IPs"}
            </button>
            <button className="btn" onClick={() => go(9)}>
              Provider settings
            </button>
          </div>
          {!selected.length && (
            <p>Select a service or enable GeoLite2 in Settings first.</p>
          )}
        </>
      )}
      {running && (
        <div className="row">
          <span role="status">
            {bans.remaining} remaining{" "}
            {bans.retryAt > Date.now() &&
              " · Waiting for quota until " + date(bans.retryAt)}
          </span>
          <button className="btn" onClick={() => action("cancel-import")}>
            Stop investigation
          </button>
        </div>
      )}
      {!masked && (
        <input
          type="search"
          placeholder="Find banned IP"
          aria-label="Find banned IP"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      )}
      {items.map(({ ip, banned, eligible, review }) => (
        <details key={ip} open={ip === initialIp || undefined}>
          <summary>
            <Mask>{ip}</Mask> · Banned{" "}
            {banned == null ? "at an unknown time" : date(banned)}{" "}
            {!masked && <SourceEvidence record={{ ip, review }} />}
            <small>
              {!eligible
                ? "Local or reserved · skipped"
                : review
                  ? Object.entries(review)
                      .map(([name, r]) => name + " · " + r.status)
                      .join(" / ")
                  : "Awaiting investigation"}
            </small>
          </summary>
          {review && !masked && (
            <>
              <SourceEvidence detail record={{ ip, review }} />
              <Signals compact profile={state.profiles?.[ip]} />
              <Guide {...{ state, ip, banned }} />
              <Evidence review={review} />
              <button className="btn" onClick={() => go(4, { sourceIp: ip })}>
                Compare device activity
              </button>
            </>
          )}
          {masked && (
            <p>Turn off masking to inspect evidence or review a ban.</p>
          )}
          <button
            className="btn"
            disabled={masked}
            onClick={() => go(3, { ip, exact: ip })}
          >
            View Sentinel events
          </button>
          {!masked && <UnbanSteps {...{ ip, ingress, action, go }} />}
        </details>
      ))}
      {!items.length && <p>No matching bans</p>}
    </section>
  );
}
