import { SourceEvidence } from "./ui";
import React, { useEffect, useRef, useState } from "react";
import {
  X,
  ChevronRight,
  History,
  Layers,
  ShieldBan,
  KeyRound,
} from "lucide-react";
import { levels, colors, severity } from "../shared.mjs";

export const pinColor = (e) =>
  e.ban ? "var(--banPin)" : colors[levels.indexOf(severity(e.score))];
export const place = (e) =>
  [e.city, e.country].filter(Boolean).join(", ") || "Unknown location";
export const ipCount = (n) => n.toLocaleString() + (n === 1 ? " IP" : " IPs");

export function Badge({ point }) {
  const size = point.members.size;
  const parts = new Map();
  for (const { latest } of point.members.values()) {
    const color = pinColor(latest);
    parts.set(color, (parts.get(color) || 0) + 1);
  }
  let offset = 0;
  const r = size < 100 ? 14 : size < 1000 ? 16 : 18;
  return (
    <g className="ipBadge">
      <circle r={r + 3} fill="#07182d" stroke="#ffffff99" strokeWidth="1" />
      {[...parts].map(([color, count]) => {
        const start = offset;
        offset += count;
        return (
          <circle
            key={color}
            r={r}
            stroke={color}
            strokeWidth="3"
            fill="none"
            transform="rotate(-90)"
            pathLength={size}
            strokeDasharray={count + " " + (size - count)}
            strokeDashoffset={-start}
          />
        );
      })}
      <text
        textAnchor="middle"
        y="0.5"
        dominantBaseline="central"
        style={{ fontSize: size >= 10000 ? 9 : size >= 1000 ? 11 : 13 }}
      >
        {size}
      </text>
    </g>
  );
}

const localTime = (ms) =>
  new Date(ms).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });

export function ClusterPanel({
  point,
  masked,
  close,
  inspect,
  jump,
  highlight,
}) {
  const [query, search] = useState("");
  const [limit, more] = useState(25);
  const closeButton = useRef();
  const rows = [...point.members.values()];
  const matches =
    masked || !query.trim()
      ? rows
      : rows.filter(({ latest: e }) =>
          [e.ip, place(e), e.org, e.asn && "AS" + e.asn].some(
            (value) =>
              value && value.toLowerCase().includes(query.trim().toLowerCase()),
          ),
        );
  useEffect(() => {
    closeButton.current?.focus({ preventScroll: true });
  }, [point]);
  const together = point.left === point.right && point.top === point.bottom;
  return (
    <section
      className="clusterPanel"
      aria-label="Cluster investigation"
      onKeyDown={(evt) => {
        if (evt.key === "Escape") {
          evt.stopPropagation();
          close();
        }
      }}
    >
      <div className="clusterHead">
        <Layers />
        <div>
          <strong>{ipCount(rows.length)}</strong>
          <small>
            {point.n.toLocaleString()} records ·{" "}
            {together ? "Shared location" : "Selected area"}
          </small>
        </div>
        <button ref={closeButton} title="Close cluster" onClick={close}>
          <X />
        </button>
      </div>
      {!masked && (
        <input
          type="search"
          aria-label="Search cluster"
          placeholder="Find IP, location or network"
          value={query}
          onChange={(e) => {
            search(e.target.value);
            more(25);
          }}
        />
      )}
      <div className="clusterRows">
        {matches
          .slice(0, limit)
          .map(({ latest: e, attempts, ban, event }, i) => (
            <div
              className="clusterMember"
              key={e.ip}
              onPointerEnter={() => highlight(e.ip)}
              onPointerLeave={() => highlight(null)}
              onFocus={() => highlight(e.ip)}
              onBlur={() => highlight(null)}
            >
              <div>
                <code>{masked ? "Source " + (i + 1) : e.ip}</code>
                {jump && (
                  <button title="Show on timeline" onClick={() => jump(e)}>
                    <History />
                  </button>
                )}
              </div>
              <small>
                {place(e)}
                {!masked && e.asn ? " · AS" + e.asn : ""}
              </small>
              {[event, ban].filter(Boolean).map((r) => (
                <button
                  className="clusterAction"
                  key={r.id}
                  disabled={masked}
                  onClick={() => inspect(r)}
                >
                  {r.ban ? (
                    <ShieldBan style={{ color: pinColor(r) }} />
                  ) : (
                    <KeyRound style={{ color: pinColor(r) }} />
                  )}
                  <span>
                    {r.ban
                      ? "View ban"
                      : attempts === 1
                        ? "View event"
                        : "Latest of " + attempts + " attempts"}
                    {!masked && <SourceEvidence record={r} />}
                    <time dateTime={new Date(r.time).toISOString()}>
                      {localTime(r.time)}
                    </time>
                  </span>
                  <ChevronRight />
                </button>
              ))}
            </div>
          ))}
        {!matches.length && <p>No matching IPs in this cluster.</p>}
        {matches.length > limit && (
          <button className="btn" onClick={() => more(limit + 25)}>
            Show more · {matches.length - limit} remaining
          </button>
        )}
      </div>
      {masked && <small>Turn off masking to view IP details.</small>}
    </section>
  );
}
