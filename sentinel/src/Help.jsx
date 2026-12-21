import React, { useRef, useState, useId } from "react";
import { createPortal } from "react-dom";
import {
  CircleHelp,
  X,
  Search,
  ShieldCheck,
  Radio,
  MapPinned,
  Network,
  CalendarClock,
  Database,
  ChevronRight,
} from "lucide-react";

// Help is local and static. Search never sends a query or reads the case under review.
const topics = {
  campaigns: [
    Network,
    "Campaigns",
    "Read a campaign",
    "Groups highlight links across reviewed bans and loaded events.",
    [
      [
        "What links the sources?",
        "A /24 IPv4 or /48 IPv6 range, a shared network number (ASN), or the same organisation. A network can have many unrelated users. The graph shows group membership. Select a numbered source to inspect it. An exclamation mark indicates a VPN disagreement.",
      ],
      [
        "How should I interpret timing?",
        "Adjacent records from different sources within ten minutes count as a timing overlap. Bans are separate from login failures. Unknown dates only appear under All loaded. Use Replay group to check the sequence.",
      ],
      [
        "What about private VPNs?",
        "Two current provider flags plus hosting can suggest an unnamed tunnel. A negative flag leaves a dispute. A shared server, stale evidence or repeated reports cannot establish who connected. Compare with your own session records.",
      ],
    ],
  ],
  response: [
    ShieldCheck,
    "Response",
    "Review before acting",
    "Choose an event. Open its case, compare client activity and record your reason.",
    [
      [
        "What does a decision change?",
        "Review marks this event reviewed. False positive resolves the case. Legitimate records your device decision. Both dismiss just this event. Use Blocklist separately for access changes.",
      ],
      [
        "What can be blocked?",
        "Temporary automatic blocking is off by default. Detection Rules explains its requirements. Only a configured reverse proxy can enforce this policy.",
      ],
      [
        "How do I check Tor history?",
        "Enable automatic month downloads in Settings or check a date inside a case. Unknown means coverage is missing. A match describes an address on a date, never a person.",
      ],
      [
        "What does recurring mean?",
        "Reports count a source as recurring when it was seen before the selected week in retained history. Expired history can affect this comparison.",
      ],
    ],
  ],
  activity: [
    ShieldCheck,
    "Activity",
    "Start with the event",
    "Compare the time and client with your own activity. Open the case before changing access.",
    [
      [
        "Failed login or ban?",
        "A failed login is an authentication error Sentinel recorded. A ban is a block recorded by Home Assistant. Importing an older ban adds a review without inventing login attempts.",
      ],
      [
        "Why do the counts differ?",
        "Overview includes all current blocks. Investigation Centre can review public addresses. Local or reserved addresses stay out of provider checks. A filter or an unknown ban date can also reduce the replay count.",
      ],
      [
        "Threat score and incidents",
        "Sentinel scores observed activity using detection rules. An incident groups related events. A clear dashboard can coexist with high-risk addresses on the historical blocklist.",
      ],
      [
        "AbuseIPDB score",
        "This is a provider’s confidence that an address has been used for abuse. Even 100% cannot identify the person behind a particular connection. Check report dates and local evidence.",
      ],
      [
        "Can I lift a ban?",
        "First verify the device, address and time independently. Repair any saved credentials. A matching network or a low score alone is weak evidence. Blocklist shows the available review steps.",
      ],
      [
        "What’s changed",
        "Compare the last two saved readings from the same provider or two versions of a list. The arrow runs from the older value to the newer one. A first check has no comparison.",
      ],
    ],
  ],
  vpn: [
    Radio,
    "VPN & proxy",
    "Read the provider answers",
    "Compare when each service checked the address and what it actually observed. A network label alone cannot establish who signed in.",
    [
      [
        "Intelligence and DNS",
        "In Investigation Centre choose Intelligence. A confirmed name resolves back to this IP. A mismatch may be stale. RDAP identifies a network registration and sometimes its abuse contact. Neither establishes who signed in.",
      ],
      [
        "When can I report abuse?",
        "Enable manual reporting in Settings. Three new HA web login failures in 24 hours are required. Verify repeated abuse yourself. Review the exact public fields before approving. An imported ban or a high score cannot qualify alone.",
      ],
      [
        "VPN disputed",
        "At least one current source flagged a VPN and another explicitly disagreed. The disagreement stays visible even if more sources take one side. Look at the dated rows before drawing a conclusion.",
      ],
      [
        "No range match vs explicit negative",
        "X4BNet checks a list of network ranges. An address outside the list gets no vote. An explicit negative means a provider checked the VPN flag and returned no. Either source can miss VPNs.",
      ],
      [
        "Known VPN exit",
        "ipapi.is reported recent exit activity at this address. It can still be a shared server. The report cannot establish that a particular login travelled through the VPN.",
      ],
      [
        "VPN provider infrastructure",
        "The address belongs to a listed server or range. Servers can host several services. Overlapping infrastructure lists count as one type of supporting evidence.",
      ],
      [
        "Suspected VPN or insufficient evidence",
        "Suspected means a service supplied a positive flag without stronger exit or infrastructure details. Insufficient means no current positive signal. Both leave room for uncertainty.",
      ],
      [
        "Radar, votes and stale evidence",
        "The centre number counts current positive checks. Each dot represents a result, up to twelve. Grey marks are stale or neutral. The saved vote summary can include older checks that no longer affect the current assessment.",
      ],
      [
        "ProxyCheck detection dates",
        "First and last seen describe general provider detections. They can cover other services and do not date the start or end of a VPN session.",
      ],
      [
        "Proxy, hosting and Tor",
        "A proxy forwards traffic. Hosting means a server network, which can run many kinds of applications. A Tor exit is a public gateway out of the Tor network. These are separate signals.",
      ],
    ],
  ],
  network: [
    Network,
    "Networks",
    "Follow a shared attribute",
    "Select a branch to see which addresses share it. Select a connected address to open its case.",
    [
      [
        "Possible campaigns and activity heat",
        "Two or more sources shared a network and a method, client or current list within an hour. Shared infrastructure can group unrelated users. Replay halos show volume and brighten for the most recent hour.",
      ],
      [
        "ASN and IP prefix",
        "An autonomous system number identifies a routed network. A prefix groups nearby addresses, using /24 for IPv4 or /48 for IPv6. An ISP or cloud network can serve many unrelated customers.",
      ],
      [
        "Country conflict",
        "Location databases assign the address to different countries. Hosting, routing and database update times can contribute. No single location identifies the person or proves VPN use.",
      ],
      [
        "Client family and device clues",
        "Sentinel compares the registered address and client family with forwarded Home Assistant failures within 15 minutes of the ban. A shared browser name can match multiple devices.",
      ],
      [
        "No forwarded failures",
        "A ban can predate log forwarding or outlast the retained logs. Missing records cannot show that a device was safe or that it never attempted to sign in.",
      ],
    ],
  ],
  replay: [
    MapPinned,
    "Replay",
    "Keep the two clocks separate",
    "Use the map to replay activity. Use Play checks in a case to replay what Sentinel learned later.",
    [
      [
        "Cluster numbers",
        "A number represents distinct source IPs grouped on the map. Select the cluster to zoom and inspect its members. Zooming can separate neighbouring locations.",
      ],
      [
        "Map coordinates and time",
        "Markers show approximate network locations. A dated HA ban appears at the time Home Assistant recorded the block. The replay skips idle periods. A globe can hide addresses on the far side.",
      ],
      [
        "Current intelligence overlays",
        "Rings show present-day scanner, VPN, proxy or high-risk signals. Turn overlays off to concentrate on original records.",
      ],
      [
        "Evidence checkpoint",
        "The slider steps through saved observations in time order. The assessment above it stays current. A cached check keeps its original timestamp.",
      ],
      [
        "No preceding commercial snapshot",
        "The address has no usable commercial list snapshot from before the event within one refresh interval. Today’s list cannot fill that gap.",
      ],
    ],
  ],
  feeds: [
    Database,
    "Lists & cache",
    "Separate local checks from requests",
    "Look in System Health for file coverage and the provider’s outbound counter. Opening a saved case uses local data.",
    [
      [
        "Commercial VPN lists",
        "Sentinel compares addresses with downloaded operator files on this device. A match identifies infrastructure. A miss only describes the lists available at the time.",
      ],
      [
        "DROP and IPsum",
        "Spamhaus DROP flags high-risk network ranges. IPsum counts lists that include an address. A count of three means three lists include the address. Login attempts are counted separately. These sources can overlap.",
      ],
      [
        "OpenFilters and MISP",
        "These lists identify scanner ranges. A match suggests automated network activity. It cannot establish intent or attribute a specific request.",
      ],
      [
        "Pending, stale and expired",
        "Pending files have no validated copy yet. Stale files can appear for context. Expired files stop contributing. DROP downloads are staggered by at least an hour. Check the eligible time before retrying.",
      ],
      [
        "Cached, fresh and outbound",
        "Cached means a saved result was reused. Fresh means a new result was obtained. Outbound counts requests to a provider. One shared file can serve many checks. Unchanged means a downloaded file was revalidated without new contents.",
      ],
      [
        "Provider backoff and health",
        "Three consecutive failed lookups start a 15-minute pause. Repeated failures extend it. Longer provider cooldowns win. An empty bar means no network checks in that period. A cached answer does not prove the service is reachable.",
      ],
      [
        "Historical Tor evidence",
        "ExoneraTor sends an address and date for a relay search within one day either side. The optional CollecTor download sends only the month and checks observed exits locally for that UTC day. A missing record cannot exclude Tor.",
      ],
      [
        "Cache share and remaining quota",
        "Cache share counts successful lookups across restarts. Quotas use rolling time windows and survive restarts. Other apps using the same key can reduce your remaining allowance.",
      ],
    ],
  ],
  schedule: [
    CalendarClock,
    "Scheduling",
    "Check when a review can run",
    "Choose providers under Settings, enable Active mode and select the services allowed for scheduled reviews. Save, then check System Health.",
    [
      [
        "Active with nothing due",
        "Each eligible address has a separate schedule for each selected provider. A recent manual result can delay its next check. Zero due means none are ready to run right now.",
      ],
      [
        "High, disputed and routine",
        "High priority takes precedence when recent AbuseIPDB confidence is at least 75%, DROP matches or IPsum lists the address at least three times. Otherwise a VPN dispute uses its own interval. The remaining cases follow the routine interval.",
      ],
      [
        "Daily address budget",
        "This counts distinct addresses attempted automatically over the last 24 hours. Several providers can check one address. A manual batch has separate progress and shares provider quotas.",
      ],
      [
        "Next eligible and cooldown",
        "This is the earliest opportunity for a check. A provider cooldown, a daily limit or another queued review may delay it. Sentinel reuses valid cached answers.",
      ],
      [
        "Passive vs Active OSINT",
        "Passive uses local data and saved evidence. Active lets selected services receive public addresses. Scheduled AbuseIPDB, ProxyCheck and ipapi.is lookups share the address on a cache miss. Tor and X4BNet use shared lists. Neither mode probes the source. Scheduled reviews never change a ban.",
      ],
      [
        "Change alerts",
        "The first reading establishes a baseline. Optional notifications for changes use existing routes and quiet hours. They omit addresses and are limited to one per five minutes.",
      ],
    ],
  ],
};
const start = {
  "Campaign Intelligence": "campaigns",
  "Response Centre": "response",
  Reports: "response",
  "Attack Map": "replay",
  "Investigation Centre": "vpn",
  "IP Tools": "vpn",
  "IP Intelligence": "network",
  "System Health": "feeds",
  Providers: "feeds",
  Settings: "schedule",
  Notifications: "schedule",
};
export function Help({
  page,
  topic = start[page] || "activity",
  label = "Help",
  first,
}) {
  const ref = useRef(null),
    id = useId(),
    [open, setOpen] = useState(false),
    [selected, set] = useState(topic),
    [value, search] = useState("");
  const term = value.trim().toLowerCase();
  const [Icon, , title, lead] = topics[selected];
  const rows = !open
    ? []
    : Object.entries(topics).flatMap(([key, [, category, , , entries]]) =>
        entries
          .filter(([heading, body]) =>
            term
              ? term
                  .split(/\s+/)
                  .every((q) =>
                    (category + " " + heading + " " + body)
                      .toLowerCase()
                      .includes(q),
                  )
              : key === selected,
          )
          .map(([heading, body]) => ({ category, heading, body })),
      );
  if (!term && first && selected === topic) {
    const index = rows.findIndex((r) => r.heading === first);
    if (index > 0) rows.unshift(...rows.splice(index, 1));
  }
  const choose = (k) => {
    set(k);
    search("");
  };
  return (
    <>
      <button
        className={"guideTrigger" + (page ? " guideGlobal" : "")}
        type="button"
        aria-haspopup="dialog"
        aria-label={page ? "Help for " + page : label}
        title={page ? "Help for " + page : label}
        onClick={() => {
          choose(topic);
          setOpen(true);
          ref.current.showModal();
        }}
      >
        <CircleHelp />
        <span>{label}</span>
      </button>
      {createPortal(
        <dialog
          ref={ref}
          aria-labelledby={id}
          className="guideDialog"
          onClose={() => setOpen(false)}
          onKeyDown={(e) => e.stopPropagation()}
          onClick={(e) => {
            if (e.target === ref.current) ref.current.close();
          }}
        >
          <div className="guideBody">
            <div className="guideTop">
              <div>
                <small>HA Sentinel</small>
                <h2 id={id}>{page ? page + " help" : "Investigation guide"}</h2>
              </div>
              <button
                type="button"
                aria-label="Close help"
                onClick={() => ref.current.close()}
              >
                <X />
              </button>
            </div>
            {open && (
              <>
                <label className="guideFind">
                  <Search />
                  <input
                    type="search"
                    aria-label="Search help"
                    placeholder="Search help, e.g. VPN or ASN"
                    value={value}
                    onChange={(e) => search(e.target.value)}
                  />
                </label>
                <div className="guideTabs">
                  {Object.entries(topics).map(([k, [Symbol, n]]) => (
                    <button
                      type="button"
                      key={k}
                      aria-pressed={!term && k === selected}
                      onClick={() => choose(k)}
                    >
                      <Symbol />
                      {n}
                    </button>
                  ))}
                </div>
                <div className="guideResults" key={term || selected}>
                  {!term && (
                    <div className="guideIntro">
                      <Icon />
                      <div>
                        <b>{title}</b>
                        <p>{lead}</p>
                      </div>
                    </div>
                  )}
                  {term && (
                    <p role="status">
                      {rows.length
                        ? rows.length +
                          (rows.length === 1 ? " match" : " matches")
                        : "No matching explanation. Try VPN, ASN, cache or ban."}
                    </p>
                  )}
                  {rows.map(({ category, heading, body }, i) => (
                    <details key={heading} open={i === 0}>
                      <summary>
                        <ChevronRight />
                        <span>
                          {term && <small>{category}</small>}
                          {heading}
                        </span>
                      </summary>
                      <p>{body}</p>
                    </details>
                  ))}
                </div>
              </>
            )}
          </div>
        </dialog>,
        document.body,
      )}
    </>
  );
}
