import { Help } from "./Help";
import { ReviewSettings } from "./Evidence";
import React, { useEffect, useState, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  LayoutDashboard,
  Radio,
  Globe2,
  History,
  ScanSearch,
  ShieldBan,
  SlidersHorizontal,
  Bell,
  ChartNoAxesCombined,
  Settings,
  CalendarDays,
  Menu,
  X,
  FlaskConical,
  RefreshCcw,
  House,
  PanelLeftClose,
  PanelLeftOpen,
  ArrowRight,
  Download,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Check,
  MonitorPlay,
} from "lucide-react";
import {
  Sandbox,
  Brief,
  Diagnostics,
  LocalData,
  RateSettings,
  ProviderRow,
} from "./Intelligence";
import { providerNames, providerTestIP } from "../shared.mjs";
import { World } from "./Map";
import { Replay } from "./Replay";
import { BanReview } from "./BanReview";
import {
  Metrics,
  Feed,
  Timeline,
  Ranking,
  Flag,
  SourceEvidence,
  EvidenceProvider,
  Badge,
  Empty,
  Select,
  ago,
  num,
} from "./ui";
import { severity, levels, day, rules } from "../shared.mjs";
import "@fontsource-variable/inter/index.css";
import "@fontsource/jetbrains-mono/400.css";
import "./style.css";
import "./themes.css";
import "./command.css";
import "./studio.css";
import "./evidence.css";
import "./help.css";
import "./workbench.css";
import "./revision.css";
import { Providers, VersionNotice } from "./Revision.jsx";
import { Onboarding, ProviderTests } from "./Workbench";
import { Campaigns } from "./Campaigns";
import { Network } from "lucide-react";
import { ResponseCentre, ThreatToast, Weekly } from "./Response";
import { Centre, downloadPdf } from "./Centre";
import { IPTools } from "./IPTools";
import { FeedSettings } from "./Threats";
import { Health as SystemHealth } from "./Studio";
import { Command, Briefing } from "./Command.jsx";
import { Workspace } from "./Workspace.jsx";
import {
  useDevice,
  Appearance,
  Tools,
  Layout,
  Period,
  Mask,
} from "./Customize";
import {
  ActivityLog,
  Incidents,
  Compare,
  Health,
  Report,
  Evidence,
} from "./Investigate";
import { FolderSearch, ScrollText, Telescope } from "lucide-react";
const pages = [
  "Overview",
  "Live Monitor",
  "Attack Map",
  "Event History",
  "IP Intelligence",
  "Blocklist",
  "Detection Rules",
  "Notifications",
  "Reports",
  "Settings",
  "Incidents",
  "Activity Log",
  "Command Center",
  "Investigation Centre",
  "System Health",
  "IP Tools",
  "Providers",
  "Response Centre",
  "Campaign Intelligence",
];
const icons = [
  LayoutDashboard,
  Radio,
  Globe2,
  History,
  ScanSearch,
  ShieldBan,
  SlidersHorizontal,
  Bell,
  ChartNoAxesCombined,
  Settings,
  FolderSearch,
  ScrollText,
  MonitorPlay,
  FolderSearch,
  Activity,
  Telescope,
  Activity,
  ShieldBan,
  Network,
];
const date = (t) =>
  new Date(t).toLocaleString("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
async function api(path, body) {
  let res = await fetch(
    "./api/" + path,
    body
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Sentinel": "1" },
          body: JSON.stringify(body),
        }
      : {},
  );
  if (res.status === 401) throw Error("Authentication required");
  let json = await res.json();
  if (!res.ok) throw Error(json.error || "Request failed");
  return json;
}
function download(name, data) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
  );
  a.download = "sentinel-" + name + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 500);
}
function Modal({ close, children, panel = false }) {
  const ref = useRef();
  useEffect(() => {
    const d = ref.current;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog
      className={panel ? "panel" : ""}
      ref={ref}
      onCancel={close}
      onClick={(e) => {
        if (e.target === ref.current) close();
      }}
    >
      <article>{children}</article>
    </dialog>
  );
}
function App() {
  const drafts = useRef(new Map());
  const caseMemory = useRef({}),
    guide = useRef({});

  const [p, updateDevice] = useDevice();
  const [wall, setWall] = useState(false);
  const [editing, edit] = useState(false),
    [focus, setFocus] = useState(false);
  const localDay = (n) => {
    const t = new Date(Date.now() - n * day);
    return new Date(t.getTime() - t.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 10);
  };
  const [[a, b], dates] = useState([localDay(6), localDay(0)]);
  const opened = useRef(false);

  const [state, update] = useState(),
    [err, error] = useState(""),
    [page, setPage] = useState(0),
    [range, period] = useState(7),
    [filter, setFilter] = useState({}),
    [selected, choose] = useState(),
    [confirm, ask] = useState(),
    [toast, say] = useState(""),
    [menu, showMenu] = useState(false),
    [mini, collapse] = useState(false),
    [now, tick] = useState(Date.now()),
    [popup, pop] = useState(false);
  const serial = useRef(0),
    revision = useRef("");
  async function refresh() {
    let id = ++serial.current;
    try {
      let s = await api("state?rev=" + revision.current);
      if (id === serial.current) {
        revision.current = s.rev;
        update((old) => (s.all ? s : { ...old, now: s.now }));
        error("");
        tick(Date.now());
      }
    } catch (e) {
      if (id === serial.current) {
        error(e.message);
        if (e.message === "Authentication required") {
          revision.current = "";
          drafts.current.clear();
          caseMemory.current = {};
          update(null);
          setWall(false);
          choose(null);
          ask(null);
          pop(false);
        }
      }
    }
  }
  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 6000),
      clock = setInterval(() => tick(Date.now()), 1000);
    return () => {
      clearInterval(timer);
      clearInterval(clock);
    };
  }, []);
  useEffect(() => {
    let t = setTimeout(() => say(""), 3800);
    return () => clearTimeout(t);
  }, [toast]);
  function go(n, f = {}) {
    setWall(false);
    edit(false);
    showMenu(false);
    pop(false);
    setPage(n);
    setFilter(f);
    choose(null);
    window.scrollTo(0, 0);
    if (n === 13 && !f.bucket && !f.sourceIp && !f.vpn) {
      const scroll = caseMemory.current.scroll || 0;
      requestAnimationFrame(() => window.scrollTo(0, scroll));
    }
  }
  async function action(action, payload = {}) {
    try {
      say("");
      const result = await api("action", { action, ...payload });
      if (
        action === "preview-bans" ||
        action === "preview-tests" ||
        action === "preview-reviews"
      )
        return result;
      if (action === "test-provider") {
        await refresh();
        return result;
      }
      if (action === "settings")
        update((old) => ({ ...old, config: payload.config }));
      await refresh();
      say(
        action === "refresh-feeds"
          ? "Checking due feeds · limits apply"
          : action === "save-reviewed-cache"
            ? "Saved cached verdicts to Investigation Centre"
            : action === "clear-manual-history"
              ? "Cleared saved manual verdicts"
              : action === "archive-test"
                ? "Test archived · Restore in Activity Log"
                : action === "restore-test"
                  ? "Test restored"
                  : action === "import-bans"
                    ? "Ban investigation started"
                    : action === "cancel-import"
                      ? "Ban investigation stopped"
                      : action === "respond"
                        ? "Decision saved"
                        : "Saved · " + action,
      );
      return true;
    } catch (e) {
      say(e.message);
      if (action === "refresh") await refresh();
      return false;
    }
  }
  useEffect(() => {
    if (!state || opened.current) return;
    opened.current = true;
    let url = location.href;
    try {
      if (parent !== window) url = parent.location.href;
    } catch {}
    const match = new URL(url).searchParams
      .get("sentinel")
      ?.match(/^(\d+)-(view|block|dismiss)$/);
    const event = match && state.all.find((e) => e.id === Number(match[1]));
    if (event) {
      choose(event);
      if (match[2] === "block") ask({ action: "block", ip: event.ip });
      if (match[2] === "dismiss")
        ask({ action: "dismissed", ip: event.ip, id: event.id });
    }
  }, [state]);
  if (!state)
    return (
      <main className="loading">
        <img src="./shield.svg" width="52" />
        <h1>HA Sentinel</h1>
        {!err && (
          <div
            className="workSkeleton"
            role="status"
            aria-label="Loading dashboard"
          >
            <i />
            <i />
            <i />
          </div>
        )}
        {err === "Authentication required" ? (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("login", { password: e.target.password.value });
                refresh();
              } catch {
                say("Access denied. Check your credentials or retry later.");
              }
            }}
          >
            <input
              name="password"
              type="password"
              required
              placeholder="Administrator password"
            />
            <button className="primary">Sign in</button>
          </form>
        ) : (
          err || "Connecting to Sentinel…"
        )}
        {toast}
      </main>
    );
  const { all, config, policy, demo, health, audit } = state;
  const replaying = page === 2 && filter.replay;
  const midnight = new Date(state.now).setHours(0, 0, 0, 0);
  const end =
    range === -1
      ? midnight - 1
      : range === -2
        ? new Date(b + "T23:59:59.999").getTime()
        : state.now;
  const start =
    range === 0
      ? midnight
      : range === -1
        ? new Date(
            new Date(midnight).setDate(new Date(midnight).getDate() - 1),
          ).getTime()
        : range === -2
          ? Math.min(new Date(a + "T00:00").getTime(), end - 1)
          : end - range * day;
  const events = all.filter((e) => e.time >= start && e.time <= end);

  const blocked = policy.filter(
    (x) => x.status === "blocked" || x.status === "native",
  );
  const top = all
    .filter(
      (e) =>
        e.time > end - 36e5 &&
        !e.status &&
        !policy.some((p) => p.ip === e.ip && p.status === "trusted"),
    )
    .sort((a, b) => b.score - a.score)[0];
  const current = state.archivedTests?.some((x) => x.id === selected?.id)
    ? null
    : all.find((x) => x.id === selected?.id) || selected;
  const open = (e) => {
    pop(false);
    choose(e);
  };
  const mapProps = {
    periodKey: [range, a, b].join("/"),
    config: { ...config, destination: config.destination && !p.privacy },
    events,
    open,
    start,
    end,
    policy,
    p,
    updateDevice,
    go,
  };
  const tableProps = {
    events: page === 1 ? all.filter((e) => e.time >= end - day) : all,
    open,
    policy,
    filter,
    setFilter,
    now,
  };
  const exportData = (items, kind = "report") => {
    if (p.mask || p.privacy) {
      say("Turn off masking before exporting");
      return;
    }
    download(kind, {
      demo,
      generated: date(end),
      notice: "Approximate network origins. Classifications are inferred.",
      policy,
      events: items,
    });
    action("export", { count: items.length });
  };
  const navClass = (mini ? "mini " : "") + (menu ? "menu " : "");
  return (
    <div
      className={
        (wall ? "onWall " : "") + navClass + (focus ? "shell focus" : "shell")
      }
    >
      {menu && <div className="shade" onClick={() => showMenu(false)} />}
      <aside>
        <div className="logo">
          <img src="./shield.svg" />
          <strong>
            HA <span>Sentinel</span>
          </strong>
          <button className="mobile" onClick={() => showMenu(false)}>
            <X />
          </button>
        </div>
        <nav>
          {[
            0, 12, 1, 2, 3, 10, 17, 18, 13, 4, 15, 5, 6, 7, 8, 11, 14, 16, 9,
          ].map((i) => {
            const p = pages[i];
            let Icon = icons[i];
            return (
              <React.Fragment key={p}>
                {[0, 4, 7].includes(i) && (
                  <label>
                    {{ 0: "Monitoring", 4: "Protection", 7: "System" }[i]}
                  </label>
                )}
                <button
                  title={p}
                  onClick={() => go(i)}
                  className={page === i ? "active" : ""}
                >
                  <Icon />
                  <span>{i === 18 ? "Campaigns" : p}</span>
                  {i === 1 && <i />}
                </button>
              </React.Fragment>
            );
          })}
        </nav>
        <div className="base">
          <button
            className="system"
            title="Connection settings"
            onClick={() => go(9)}
          >
            <House />
            <div>
              Home Assistant
              <small>
                <i className={err || !health.connected ? "offline" : ""} />
                {err
                  ? "Disconnected"
                  : demo
                    ? "Simulated"
                    : health.connected
                      ? "Connected"
                      : "Offline"}
              </small>
            </div>
          </button>
          <button
            className="collapse"
            title="Toggle sidebar"
            onClick={() => collapse(!mini)}
          >
            {mini ? <PanelLeftOpen /> : <PanelLeftClose />}
            <span>Collapse sidebar</span>
          </button>
        </div>
      </aside>
      <EvidenceProvider
        threats={p.mask || p.privacy || wall ? undefined : state.threats}
        signals={p.mask || p.privacy || wall ? undefined : state.manualSignals}
      >
        <div className="toolbar">
          <button
            className="mobile"
            title="Menu"
            onClick={() => showMenu(true)}
          >
            <Menu />
          </button>
          <h1>{pages[page]}</h1>
          {!wall && <Help page={pages[page]} />}
          {demo && (
            <button className="demo" onClick={() => go(9)}>
              <FlaskConical />
              Demo mode
            </button>
          )}
          <div className="spacer" />
          <Tools
            {...{
              p,
              update: updateDevice,
              go,
              editing,
              edit,
              focus,
              setFocus,
              page,
            }}
          />
          {!replaying && [0, 2, 8].includes(page) && (
            <div className="range">
              <CalendarDays />
              <Select
                aria-label="Time period"
                value={range}
                onChange={(e) => period(+e.target.value)}
              >
                {[
                  [0, "Today"],
                  [-1, "Yesterday"],
                  [1, "Last 24 hours"],
                  [-2, "Custom dates"],
                  [7, "Last 7 days"],
                  [30, "Last 30 days"],
                ].map(([v, l]) => (
                  <option value={v} key={v}>
                    {l}
                  </option>
                ))}
              </Select>
            </div>
          )}
          <button
            title="Refresh data"
            className="refresh"
            onClick={async () => {
              await refresh();
              say("Dashboard refreshed");
            }}
          >
            <RefreshCcw />
          </button>
          <button
            className="bell"
            title="Recent alerts"
            onClick={() => pop(!popup)}
          >
            <Bell />
            {top && <i />}
          </button>
          <button
            className="avatar"
            title="Administrator settings"
            onClick={() => go(9)}
          >
            AD
          </button>
          {popup && (
            <section className="card popup">
              <header>
                <h2>Recent alerts</h2>
                <button onClick={() => pop(false)}>
                  <X />
                </button>
              </header>
              {all
                .filter((e) => e.score >= config.threshold && !e.status)
                .slice(0, 5)
                .map((e) => (
                  <button className="event" key={e.id} onClick={() => open(e)}>
                    <Mask>{e.ip}</Mask>
                    <Badge e={e} />
                    <time>{ago(e.time, now)}</time>
                  </button>
                ))}
              {!all.some((e) => e.score >= config.threshold && !e.status) && (
                <Empty>No pending alerts</Empty>
              )}
              <button className="link" onClick={() => go(7)}>
                Notification settings <ArrowRight />
              </button>
            </section>
          )}
        </div>
        {!replaying && range === -2 && [0, 2, 8].includes(page) && (
          <Period a={a} b={b} set={dates} />
        )}
        {err && (
          <p className="warning">
            Connection interrupted · Showing last received activity
          </p>
        )}
        {!demo && !health.connected && (
          <p className="warning">
            Home Assistant stream offline · Check Settings for connection
            status.
          </p>
        )}
        {state.truncated && (
          <p className="warning">
            Showing the latest {num(all.length)} attempts. Older retained events
            are available via Reports.
          </p>
        )}
        {!wall && page !== 14 && <VersionNotice state={state} go={go} />}
        <ThreatToast
          {...{ state, go }}
          hidden={wall || p.mask || p.privacy || demo}
        />
        {page === 18 && (
          <Campaigns
            state={state}
            go={go}
            masked={p.mask || p.privacy || wall}
          />
        )}
        {page === 17 && (
          <ResponseCentre
            {...{ state, go, open, action, ask }}
            masked={p.mask || p.privacy || wall}
          />
        )}
        {page === 16 && <Providers {...{ state, go, action }} />}
        {page === 0 && (
          <>
            <Health state={state} go={go} />
            {!wall && !p.mask && !p.privacy && (
              <Onboarding state={state} go={go} guide={guide} />
            )}
            {!demo &&
              state.bans?.items.some((item) => item.eligible) &&
              !state.bans.items.some((item) => item.review) && (
                <section className="card padded">
                  <h2>Investigate existing Home Assistant bans</h2>
                  <p>
                    Review {state.bans.items.length} banned addresses without
                    waiting for a new login attempt.
                  </p>
                  <button className="btn" onClick={() => go(5)}>
                    Review existing bans
                  </button>
                </section>
              )}
            <Metrics
              {...{
                all,
                events,
                start,
                end,
                blocked,
                go,
                score: top?.score || 0,
              }}
              open={() => (top ? open(top) : go(6))}
            />
            <Layout {...{ p, update: updateDevice, editing }}>
              <World {...mapProps} expand={() => go(2)} />
              <Feed events={all} now={now} open={open} more={() => go(1)} />
              <Timeline {...mapProps} inspect={(a, b) => go(3, { a, b })} />
              <Ranking
                events={events}
                field="country"
                more={(country) => go(3, { country, a: start, b: end })}
              />
              <Table
                {...tableProps}
                events={events}
                preview
                more={() => go(3)}
              />
              <Ranking
                events={events}
                field="method"
                more={(method) => go(3, { method, a: start, b: end })}
              />
            </Layout>
          </>
        )}{" "}
        {page === 2 && (
          <>
            <div className="mapMode" role="group" aria-label="Attack map mode">
              <button aria-pressed={!replaying} onClick={() => go(2)}>
                <Radio />
                Event map
              </button>
              <button
                aria-pressed={!!replaying}
                onClick={() => go(2, { replay: true })}
              >
                <History />
                Historical replay
              </button>
            </div>
            {replaying ? (
              <Replay
                state={state}
                initialCampaign={filter.campaign}
                profiles={state.profiles}
                {...{
                  all,
                  bans: state.bans,
                  mapProps,
                  demo,
                  cases: state.cases,
                }}
              />
            ) : (
              <>
                <World {...mapProps} full />
                <p>
                  Approximate network origins only. Drag to pan, double-click to
                  zoom or select a numbered cluster to inspect its IPs.{" "}
                  {events.filter((e) => e.lat == null).length} attempts have no
                  coordinates.
                </p>
              </>
            )}
          </>
        )}
        {page === 13 && (
          <Centre
            memory={caseMemory}
            initialVPN={!!filter.vpn}
            initialBucket={filter.bucket}
            drafts={drafts}
            initial={filter.sourceIp}
            masked={p.mask || p.privacy}
            {...{ state, action, go, api }}
          />
        )}
        {page === 15 && (
          <IPTools
            key={p.mask || p.privacy ? "masked" : "tools"}
            initial={filter.sourceIp}
            masked={p.mask || p.privacy}
            {...{ state, action, go, api, download }}
          />
        )}
        {page === 14 && (
          <SystemHealth
            state={state}
            action={action}
            go={go}
            masked={p.mask || p.privacy}
          />
        )}
        {page === 12 && (
          <Command
            {...{ state, mapProps, go, open, now, err, wall, setWall }}
          />
        )}
        {page === 10 && <Incidents {...{ state, action, open, go }} />}
        {page === 11 && (
          <>
            {!!state.archivedTests?.length && (
              <section className="card padded">
                <h2>Archived tests</h2>
                <p>
                  Excluded from monitoring and reports until restored. The
                  original retention period still applies.
                </p>
                {state.archivedTests.map((item) => (
                  <div className="line" key={item.id}>
                    <time>{date(item.time)}</time>
                    <Mask>{item.ip}</Mask>
                    <button
                      className="btn"
                      onClick={() =>
                        ask({
                          action: "restore-test",
                          id: item.id,
                          ip: item.ip,
                          time: item.time,
                        })
                      }
                    >
                      Restore test
                    </button>
                  </div>
                ))}
              </section>
            )}
            <ActivityLog {...{ audit, now }} />
          </>
        )}
        {page === 4 && (
          <>
            <Workspace
              {...{ state, open, go, api }}
              initial={filter.sourceIp}
              masked={p.privacy || p.mask}
            />
            <Sandbox config={config} />
            <Compare {...{ all, open, go }} />
          </>
        )}
        {page === 9 && <Appearance p={p} update={updateDevice} />}
        {[1, 3, 4].includes(page) && (
          <Table
            key={page}
            {...tableProps}
            live={page === 1}
            sources={page === 4}
            exportData={exportData}
          />
        )}
        {page === 5 && !demo && (
          <BanReview
            state={state}
            bans={state.bans}
            initialIp={filter.review}
            {...{ config, action, go }}
            ingress={health.session === "Ingress"}
            masked={p.mask || p.privacy}
          />
        )}
        {page === 5 &&
          (demo ||
            !state.bans?.items.length ||
            policy.some((p) => p.status !== "native")) && (
            <section className="card padded">
              <h2>Access policies</h2>
              <p>
                {demo
                  ? "All policy changes are simulated."
                  : health.enforcement
                    ? health.lastProxyCheck
                      ? "Last authenticated proxy request · " +
                        date(health.lastProxyCheck) +
                        ". Policies apply only through a connected proxy."
                      : "No proxy checks received since startup. Verify enforcement before relying on a block."
                    : "Enforcement disabled. Configure the proxy key and protected networks first."}{" "}
                Manage native bans through the HA Sentinel companion.
              </p>
              {policy
                .filter((p) => demo || p.status !== "native")
                .map((p) => (
                  <div className="line" key={p.ip + p.status}>
                    <button
                      className="link"
                      onClick={() => go(3, { ip: p.ip, exact: p.ip })}
                    >
                      <Mask>{p.ip}</Mask>
                    </button>
                    <span>
                      {p.status === "native" ? "Home Assistant ban" : p.status}{" "}
                      · {p.until ? date(p.until) : "Permanent"}
                    </span>
                    {p.status !== "native" && (
                      <button
                        className="btn"
                        onClick={() => ask({ ip: p.ip, action: "remove" })}
                      >
                        {p.status === "blocked" ? "Unblock" : "Remove trust"}
                      </button>
                    )}
                  </div>
                ))}
              {!policy.length && <Empty>No active policies</Empty>}
            </section>
          )}
        {[6, 7, 9].includes(page) && (
          <SettingsForm
            key={page}
            usage={state.usage}
            {...{
              page,
              config,
              health: {
                ...health,
                storage: (state.databaseBytes / 1048576).toFixed(2) + " MiB",
              },
              demo,
              action,
            }}
          />
        )}
        {page === 8 && <Weekly api={api} download={downloadPdf} />}
        {page === 8 && (
          <Briefing
            state={state}
            go={go}
            open={open}
            masked={p.privacy || p.mask}
          />
        )}
        {page === 8 && (
          <section className="card padded">
            <h2>Incident reports</h2>
            <p>
              Monitored records · {num(state.totals.failed_logins)} failures ·{" "}
              {num(state.totals.unique_ips)} unique IPs
            </p>
            <Report items={events} demo={demo} action={action} />
            <h3>Selected period</h3>
            <p>
              {num(events.length)} failures ·{" "}
              {num(new Set(events.map((x) => x.ip)).size)} sources ·{" "}
              {events.filter((x) => x.score >= 80).length} critical attempts
            </p>
            <div className="row">
              <button className="primary" onClick={() => exportData(events)}>
                <Download />
                Selected period
              </button>
              <a className="btn" href="./api/archive" download>
                All monitored events
              </a>
              <button
                className="btn export"
                onClick={() => {
                  download("audit", audit);
                  action("export", { count: audit.length });
                }}
              >
                Export audit
              </button>
            </div>
            <h3>Administrative audit · latest 200 actions</h3>
            {audit.map((a) => (
              <div key={a.id} className="line">
                <time>{date(a.time)}</time>
                <code className="sensitive">{a.actor}</code>
                <span>
                  {a.action} <span className="sensitive">{a.target}</span>
                </span>
              </div>
            ))}
            {!audit.length && <Empty>No actions recorded</Empty>}
          </section>
        )}
      </EvidenceProvider>
      {current && (
        <Investigation
          key={current.id}
          masked={p.mask || p.privacy}
          {...{
            e: current,
            saveBrief: (report) => {
              if (p.mask || p.privacy) {
                say("Turn off masking before exporting");
                return;
              }
              download("investigation", report);
              action("export", { count: report.attempts });
            },
            all,
            policy,
            open,
            config,
            action,
            ask,
            exportData,
            go,
            demo,
            health,
            now,
          }}
        />
      )}
      {confirm && (
        <Modal close={() => ask(null)}>
          <h2>
            Confirm{" "}
            {confirm.action === "archive-test"
              ? "test archive"
              : confirm.action === "restore-test"
                ? "test restoration"
                : confirm.action === "remove"
                  ? "policy removal"
                  : confirm.action}
          </h2>
          <p>
            <Mask>{confirm.ip}</Mask> ·{" "}
            {confirm.action === "archive-test"
              ? date(confirm.time) +
                " · Exclude only this event from the dashboard, sensors and reports. Restore it in Activity Log before retention expires."
              : confirm.action === "restore-test"
                ? date(confirm.time) +
                  " · Include this event in monitoring totals and reports again."
                : demo
                  ? "Simulation only"
                  : confirm.action === "block"
                    ? "This will deny access through the configured proxy. Verify this IP is not yours. Roll back in Blocklist."
                    : confirm.action === "dismissed"
                      ? "Mark this event as a false positive."
                      : "This changes your Sentinel access policy."}
          </p>
          {confirm.action === "block" && (
            <Select
              aria-label="Block duration"
              value={confirm.minutes || 0}
              onChange={(e) => ask({ ...confirm, minutes: +e.target.value })}
            >
              <option value="0">Permanent</option>
              <option value="15">15 minutes</option>
              <option value="60">1 hour</option>
              <option value="1440">24 hours</option>
            </Select>
          )}
          {(p.mask || p.privacy) && !confirm.action.endsWith("-test") && (
            <p>Turn off masking to confirm policy changes.</p>
          )}
          <div className="row confirm">
            <button className="btn" onClick={() => ask(null)}>
              Cancel
            </button>
            <button
              className="primary"
              disabled={
                (p.mask || p.privacy) && !confirm.action.endsWith("-test")
              }
              onClick={async () => {
                if (
                  (await action(confirm.action, {
                    ...confirm,
                    confirmed: true,
                  })) &&
                  confirm.action === "archive-test"
                )
                  choose(null);
                ask(null);
              }}
            >
              Confirm
            </button>
          </div>
        </Modal>
      )}
      {toast && !current && <div className="toast">{toast}</div>}
      {current && toast && <Toast text={toast} />}
    </div>
  );
}
function Toast({ text }) {
  let ref = useRef();
  useEffect(() => {
    ref.current.showPopover();
  }, []);
  return (
    <div popover="manual" ref={ref} className="toast">
      {text}
    </div>
  );
}
createRoot(document.querySelector("#root")).render(<App />);
function Table({
  events,
  open,
  policy,
  filter: f,
  setFilter,
  preview,
  more,
  live,
  sources,
  exportData,
  now,
}) {
  const [history, loadHistory] = useState([]);
  useEffect(() => {
    let active = true;
    if (f.exact)
      api("source?ip=" + encodeURIComponent(f.exact))
        .then((rows) => {
          if (active) loadHistory(rows);
        })
        .catch(() => {
          if (active) loadHistory([]);
        });
    return () => {
      active = false;
    };
  }, [f.exact, events]);
  if (f.exact && history.length) events = history;
  const [sort, order] = useState(["time", -1]),
    [offset, move] = useState(0);
  const change = (k, v) => {
    move(0);
    setFilter({ ...f, [k]: v, exact: k === "ip" ? undefined : f.exact });
  };
  const status = (e) => policy.find((x) => x.ip === e.ip)?.status || "Allowed";
  const items = events.filter(
    (e) =>
      (!f.a || e.time >= f.a) &&
      (!f.b || e.time < f.b) &&
      (!f.ip || e.ip.includes(f.ip.trim().toLowerCase())) &&
      (!f.q ||
        [e.ip, e.country, e.city, e.type, e.org, e.user, e.method, e.endpoint]
          .join(" ")
          .toLowerCase()
          .includes(f.q.toLowerCase())) &&
      (!f.level || severity(e.score) === f.level) &&
      (!f.status || [e.status, status(e)].includes(f.status)) &&
      ["country", "method", "type"].every(
        (k) => !f[k] || f[k] === (e[k] || "Unknown"),
      ),
  );
  const groups = new Map();
  if (sources)
    for (const e of items) {
      if (!groups.has(e.ip)) groups.set(e.ip, { ...e, total: 0 });
      groups.get(e.ip).total++;
    }
  const data = sources ? [...groups.values()] : items;
  const val = (e) => (sort[0] === "block" ? status(e) : (e[sort[0]] ?? ""));
  data.sort(
    (a, b) =>
      sort[1] *
      (typeof val(a) === "number"
        ? val(a) - val(b)
        : String(val(a)).localeCompare(val(b))),
  );
  const size = preview ? 5 : 25;
  const columns = preview
    ? { time: "Time", ip: "Source IP", country: "Country", score: "Severity" }
    : {
        time: "Date & time",
        ip: "Source IP",
        country: "Origin",
        score: "Severity",
        type: "Classification",
        ...(sources ? { total: "Total" } : { count: "In 10m" }),
        block: "Policy",
        status: "Review",
        user: "Username",
        method: "Method",
        org: "Network",
      };
  return (
    <section className="card table">
      <header>
        <h2>
          <History />
          {preview
            ? "Recent Events"
            : sources
              ? "Source profiles"
              : live
                ? "Last 24 hours"
                : "Security events"}{" "}
          {!preview && <time>{num(data.length)}</time>}
        </h2>
        {preview ? (
          <button className="link" onClick={more}>
            View all <ArrowRight />
          </button>
        ) : (
          <button className="link" onClick={() => exportData(items)}>
            <Download /> Export
          </button>
        )}
      </header>
      {!preview && (
        <div className="filters">
          <input
            type="search"
            placeholder="Search events…"
            value={f.q || ""}
            onChange={(e) => change("q", e.target.value)}
          />
          <input
            placeholder="Source IP"
            value={f.ip || ""}
            onChange={(e) => change("ip", e.target.value)}
          />
          {["a", "b"].map((k) => (
            <label key={k}>
              {k === "a" ? "From" : "Until"}
              <input
                type="datetime-local"
                value={
                  f[k]
                    ? new Date(
                        f[k] - new Date(f[k]).getTimezoneOffset() * 60000,
                      )
                        .toISOString()
                        .slice(0, 16)
                    : ""
                }
                onChange={(e) => change(k, Date.parse(e.target.value))}
              />
            </label>
          ))}
          {Object.entries({
            country: "Country",
            level: "Severity",
            type: "Attack type",
            status: "Status",
            method: "Method",
          }).map(([k, l]) => (
            <Select
              key={k}
              aria-label={l}
              value={f[k] || ""}
              onChange={(e) => change(k, e.target.value)}
            >
              <option value="">{l}</option>
              {(k === "level"
                ? levels
                : k === "status"
                  ? [
                      "blocked",
                      "trusted",
                      "native",
                      "Allowed",
                      "reviewed",
                      "dismissed",
                    ]
                  : [...new Set(events.map((e) => e[k] || "Unknown"))].sort()
              ).map((x) => (
                <option key={x}>{x}</option>
              ))}
            </Select>
          ))}
          <button
            className="link"
            onClick={() => {
              move(0);
              setFilter({});
            }}
          >
            Clear filters
          </button>
        </div>
      )}
      <div className="scroll">
        <table>
          <thead>
            <tr>
              {Object.entries(columns).map(([k, label]) => (
                <th key={k}>
                  <button
                    onClick={() => order([k, sort[0] === k ? -sort[1] : 1])}
                  >
                    {label}
                    {!preview &&
                      (sort[0] === k ? (
                        sort[1] === 1 ? (
                          " ↑"
                        ) : (
                          " ↓"
                        )
                      ) : (
                        <ArrowUpDown />
                      ))}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data.slice(offset, offset + size).map((e) => (
              <tr
                key={e.id}
                tabIndex="0"
                onKeyDown={(ev) => ev.key === "Enter" && open(e)}
                onClick={() => open(e)}
              >
                {Object.keys(columns).map((k) => (
                  <td key={k} className={k === "user" ? "sensitive" : ""}>
                    {{
                      time: preview ? ago(e.time, now) : date(e.time),
                      ip: <Mask>{e.ip}</Mask>,
                      country: (
                        <>
                          <Flag cc={e.cc} />
                          {e.country || "Unknown"}
                          {!preview && e.city ? " · " + e.city : ""}
                        </>
                      ),
                      score: <Badge e={e} />,
                      block: status(e),
                    }[k] ||
                      e[k] ||
                      "—"}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!data.length && <Empty>No matching events</Empty>}
      {!preview && (
        <footer>
          {offset + Math.min(1, data.length)}–
          {Math.min(offset + size, data.length)} of {num(data.length)}
          <div className="row">
            <button
              title="Previous page"
              disabled={!offset}
              onClick={() => move(offset - size)}
            >
              <ChevronLeft />
            </button>
            <button
              title="Next page"
              disabled={offset + size >= data.length}
              onClick={() => move(offset + size)}
            >
              <ChevronRight />
            </button>
          </div>
        </footer>
      )}
    </section>
  );
}
function Investigation({
  e,
  masked,
  saveBrief,
  all,
  policy,
  config,
  action,
  ask,
  exportData,
  open,
  go,
  demo,
  health,
  now,
}) {
  const [note, edit] = useState(""),
    [related, load] = useState(null);
  useEffect(() => {
    api("source?ip=" + encodeURIComponent(e.ip))
      .then(load)
      .catch(() => load(null));
  }, [e.ip, all.length]);
  const rows = related || all.filter((x) => x.ip === e.ip),
    latest = rows[0],
    first = rows.at(-1);
  const pol = policy.find((p) => p.ip === e.ip);
  const fields = (obj) => (
    <dl>
      {Object.entries(obj).map(([k, v]) => (
        <React.Fragment key={k}>
          <dt>{k}</dt>
          <dd>
            {v == null || v === ""
              ? "Unavailable"
              : typeof v === "boolean"
                ? v
                  ? "Reported"
                  : "No"
                : v}
          </dd>
        </React.Fragment>
      ))}
    </dl>
  );
  return (
    <Modal panel close={() => open(null)}>
      <header>
        <h2>
          <ScanSearch />
          Investigation
        </h2>
        <button title="Close" onClick={() => open(null)}>
          <X />
        </button>
      </header>
      <div className="padded">
        <div className="row">
          <Flag cc={e.cc} />
          <h2>
            <Mask>{e.ip}</Mask>
          </h2>
          <Badge e={e} />
        </div>
        <p>
          {date(e.time)} · {demo ? "Simulated" : e.source} ·{" "}
          {e.status || "Unreviewed"}
        </p>
        <div className="row actions">
          {!masked && (
            <button className="btn" onClick={() => go(4, { sourceIp: e.ip })}>
              IP workspace
            </button>
          )}
          {pol ? (
            <button
              className="btn"
              onClick={() =>
                pol.status === "native"
                  ? go(5)
                  : ask({ action: "remove", ip: e.ip })
              }
            >
              {pol.status === "native"
                ? "Review HA ban"
                : pol.status === "blocked"
                  ? "Unblock"
                  : "Remove trust"}
            </button>
          ) : (
            <>
              <button
                disabled={!demo && !health.enforcement}
                className="danger btn"
                onClick={() => ask({ action: "block", ip: e.ip })}
              >
                <ShieldBan />
                Block IP
              </button>
              <button
                className="btn"
                onClick={() => ask({ action: "trust", ip: e.ip })}
              >
                Trust IP
              </button>
            </>
          )}
          <button
            className="btn"
            onClick={() => action("reviewed", { id: e.id })}
          >
            <Check />
            {e.status === "reviewed" ? "Reviewed" : "Review"}
          </button>
          <button
            className="btn"
            title="Dismiss false positive"
            onClick={() => action("dismissed", { id: e.id })}
          >
            Dismiss
          </button>
          {e.addressKind === "documentation" && (
            <button
              className="btn"
              onClick={() =>
                ask({
                  action: "archive-test",
                  ip: e.ip,
                  id: e.id,
                  time: e.time,
                })
              }
            >
              <FlaskConical /> Archive test
            </button>
          )}
          <button
            className="btn"
            title="Export incident"
            onClick={() =>
              exportData([e, ...rows.filter((r) => r.id !== e.id)], "incident")
            }
          >
            <Download />
          </button>
        </div>
        {!health.enforcement && !demo && (
          <p>Proxy enforcement is offline. Blocking is disabled.</p>
        )}
        <Diagnostics event={e} config={config} action={action} demo={demo} />
        <Brief event={e} rows={rows} simulated={demo} save={saveBrief} />
        <h3>Incident summary · inferred</h3>
        <p>
          {e.count} authentication failure{e.count === 1 ? "" : "s"} in 10
          minutes from this address.{" "}
          {e.type === "Invalid login"
            ? "No detection threshold was crossed."
            : "Possible " + e.type.toLowerCase() + "."}{" "}
          {e.score >= 60
            ? "Check successful sessions and review exposed services. Consider a temporary block after verifying the source."
            : "Check for a misconfigured client and enable multi-factor authentication."}
        </p>
        <h3>Threat score · {e.score}/100</h3>
        <div className="line">
          Invalid authentication <b>+10</b>
        </div>
        {e.hits.map((h) => (
          <div className="line" key={h.name}>
            {h.name} · {h.value} ≥ {h.limit} {h.detail}
            <b>+{h.points}</b>
          </div>
        ))}
        <p>Scores are capped at 100.</p>
        <h3>Approximate network origin</h3>
        {!demo && e.addressKind === "documentation" && (
          <p>
            This address is reserved for documentation and tests. It has no
            public location. Sentinel skipped provider lookups.
          </p>
        )}
        {!demo && e.addressKind === "non-public" && (
          <p>
            Local or reserved address. Sentinel skips provider lookups for
            non-public addresses.
          </p>
        )}
        {!demo && e.addressKind === "public" && !e.country && (
          <p>
            {!config.providers.length
              ? "IP lookups are off. Enable a location provider in Settings to locate future public addresses."
              : "No location recorded. Check provider availability and coverage in Settings."}
          </p>
        )}
        <World
          key={[e.lat, e.lon].join(",")}
          events={[e]}
          small
          config={config}
          open={open}
          start={e.time - 1}
          end={e.time}
        />
        <p>
          Network location does not establish a person’s identity or physical
          location.
        </p>
        {fields({
          "IP version": e.ip.includes(":") ? "IPv6" : "IPv4",
          Country: e.country,
          Region: e.region,
          City: e.city,
          "Accuracy radius": e.accuracyKm ? e.accuracyKm + " km" : undefined,
          Coordinates: e.lat != null ? e.lat + ", " + e.lon : null,
          Timezone: e.zone,
        })}
        <h3>Observed activity</h3>
        {fields({
          "First seen": date(first.time),
          "Last seen": date(latest.time),
          "Retained attempts": rows.length,
          "Past hour": rows.filter((x) => x.time > now - 36e5).length,
          Usernames: [...new Set(rows.map((x) => x.user).filter(Boolean))].join(
            ", ",
          ),
          "Requested path": e.endpoint,
          "User agent family": e.agent,
          "Auth method (inferred)": e.method,
        })}
        <h3>
          Network intelligence · {demo ? "simulated" : "provider reports"}
        </h3>
        {fields({
          "Network type": e.networkType,
          Sources: e.providers?.join(", "),
          ISP: e.isp,
          Organization: e.org,
          ASN: e.asn,
          "Reverse DNS": e.host,
          Ownership: e.owner,
          "Hosting provider": e.hosting,
          "Abuse confidence": e.abuse == null ? null : e.abuse + "%",
          Reports: e.reports,
          "Malicious engines": e.malicious,
          "Reported activity": e.activity,
          VPN: e.vpn,
          Proxy: e.proxy,
          "Tor exit": e.tor,
          Datacenter: e.cloud,
          Residential: e.residential,
          Botnet: e.botnet,
        })}
        {e.networkType && (
          <p>
            Inferred from provider network type ·{" "}
            {/hosting|data center/i.test(e.networkType)
              ? "Likely datacenter"
              : /fixed line|residential/i.test(e.networkType)
                ? "Possibly residential"
                : "Insufficient evidence to classify"}
          </p>
        )}
        {!masked && (
          <>
            <SourceEvidence detail record={e} />
            {e.assessment && <p>At detection · {e.assessment.summary}</p>}
            <button className="btn" onClick={() => go(15, { sourceIp: e.ip })}>
              Open IP Tools
            </button>
          </>
        )}
        <Evidence {...{ e, demo, action, config }} />
        <h3>Investigation notes</h3>
        {e.notes?.map((x, i) => (
          <p className="sensitive" key={i}>
            {date(x.time)} · {x.text}
          </p>
        ))}
        <textarea
          placeholder="Add a note without credentials"
          maxLength={600}
          value={note}
          onChange={(ev) => edit(ev.target.value)}
        />
        <button
          className="primary"
          disabled={!note.trim()}
          onClick={async () => {
            if (await action("note", { id: e.id, note })) edit("");
          }}
        >
          Save note
        </button>
        <h3>Related events</h3>
        {rows
          .filter((r) => r.id !== e.id)
          .slice(0, 6)
          .map((r) => (
            <button className="line" key={r.id} onClick={() => open(r)}>
              {date(r.time)}
              <Badge e={r} />
            </button>
          ))}
        <button
          className="link"
          onClick={() => go(3, { ip: e.ip, exact: e.ip })}
        >
          View activity <ArrowRight />
        </button>
      </div>
    </Modal>
  );
}
function SettingsForm({ page, config, health, demo, action, usage }) {
  const [draft, set] = useState(null),
    [saving, busy] = useState(false);
  const c = draft ?? config;
  const change = (k, v) => set({ ...c, [k]: v });
  const field = (k, label, type = "number", min = 0, max = 100) => (
    <label>
      {label}
      <input
        type={type}
        value={c[k]}
        checked={type === "checkbox" ? !!c[k] : undefined}
        required={type === "number"}
        min={min}
        max={max}
        step={type === "number" ? "any" : undefined}
        onChange={(e) =>
          change(
            k,
            type === "checkbox"
              ? e.target.checked
              : type === "number"
                ? +e.target.value
                : e.target.value,
          )
        }
      />
    </label>
  );
  return (
    <form
      className="card padded settings"
      onSubmit={(e) => {
        e.preventDefault();
        if (
          c.retention >= config.retention ||
          window.confirm(
            "Permanently delete events, case files, reviews and audit entries older than " +
              c.retention +
              " days? Saved manual verdicts remain until cleared in IP Tools.",
          )
        ) {
          busy(true);
          if (
            c.autoBlock &&
            !window.confirm(
              "Allow temporary proxy blocks on repeated new Home Assistant failures with strong AbuseIPDB evidence? Verify protected networks and administrator access first.",
            )
          ) {
            busy(false);
            return;
          }
          action("settings", { config: c, confirmed: c.autoBlock }).then(
            (saved) => {
              if (saved) set(null);
              busy(false);
            },
          );
        }
      }}
    >
      {page === 6 ? (
        <>
          <h2>Response rules</h2>
          <section className="revInset">
            <p>
              Only new Home Assistant log events qualify. Requires an active
              proxy check within five minutes, protected networks and active
              AbuseIPDB confidence of at least 90%. Registered devices, trusted
              sources and cases marked legitimate or resolved are protected. No
              changes to Home Assistant bans.
            </p>
            {health.enforcement || c.autoBlock ? (
              field(
                "autoBlock",
                "Allow automatic temporary proxy blocks",
                "checkbox",
              )
            ) : (
              <small>
                Configure the proxy key and protected networks before enabling
                automatic blocks.
              </small>
            )}
            {c.autoBlock && (
              <>
                {field(
                  "autoFailures",
                  "Failures in ten minutes",
                  "number",
                  3,
                  100,
                )}
                {field(
                  "autoScore",
                  "Minimum response score",
                  "number",
                  80,
                  100,
                )}
                <label>
                  Temporary block duration
                  <select
                    value={c.autoMinutes}
                    onChange={(e) => change("autoMinutes", +e.target.value)}
                  >
                    <option value="15">15 minutes</option>
                    <option value="60">1 hour</option>
                  </select>
                </label>
              </>
            )}
          </section>
          <h2>Detection thresholds</h2>
          <p>
            Each failure starts at 10. Enabled rules add points up to 100.
            Changes apply to future events. Blocking is always manual.
          </p>
          {rules.map(([name, desc], i) => {
            const r = c.rules[i],
              update = (k, v) =>
                change(
                  "rules",
                  c.rules.map((x, j) => (i === j ? { ...r, [k]: v } : x)),
                );
            return (
              <div className="line" key={name}>
                <input
                  type="checkbox"
                  aria-label={name}
                  checked={r.enabled}
                  onChange={(e) => update("enabled", e.target.checked)}
                />
                <div className="spacer">
                  {name}
                  <small>{desc}</small>
                </div>
                {![4, 6].includes(i) && (
                  <label>
                    Threshold
                    <input
                      type="number"
                      min="1"
                      max={i === 5 ? 100 : 10000}
                      required
                      value={r.threshold}
                      onChange={(e) => update("threshold", +e.target.value)}
                    />
                  </label>
                )}
                <label>
                  Points
                  <input
                    type="number"
                    min="0"
                    max="100"
                    value={r.weight}
                    onChange={(e) => update("weight", +e.target.value)}
                    required
                  />
                </label>
              </div>
            );
          })}
        </>
      ) : page === 7 ? (
        <>
          <h2>Home Assistant alerts</h2>
          <p>
            {demo
              ? "Demo mode never contacts Home Assistant."
              : "Alerts are grouped per IP for five minutes. Trusted sources do not trigger alerts."}
          </p>
          {field("notify", "Persistent notifications", "checkbox")}
          {field("mobile", "Mobile notify service (mobile_app_…)", "text")}
          {field("threshold", "Minimum threat score")}
          {field("redactMobile", "Hide addresses on mobile alerts", "checkbox")}
          {field(
            "firstCountry",
            "Alert on first country in retained events",
            "checkbox",
          )}
          {field(
            "firstNetwork",
            "Alert on first ASN in retained events",
            "checkbox",
          )}
          {field("watchAlerts", "Alert on watchlist matches", "checkbox")}
          {field(
            "reputationAlerts",
            "Alert when retained reputation worsens",
            "checkbox",
          )}
          {field(
            "consolidate",
            "Group nonurgent alerts for about a minute",
            "checkbox",
          )}
          {field(
            "briefingChart",
            "Add activity chart to daily and weekly summaries",
            "checkbox",
          )}
          <p>
            Mobile preview ·{" "}
            {c.consolidate
              ? "3 grouped security alerts"
              : c.redactMobile
                ? "Failed authentication · 65/100"
                : "Failed authentication from 192.0.2.1 · Invalid login (inferred) · 65/100"}
          </p>
          <button
            type="button"
            className="btn"
            disabled={demo || !!draft || !(c.mobile || c.notify)}
            onClick={() =>
              window.confirm(
                "Send a generic test to the saved Home Assistant notification destinations now?",
              ) && action("test-notification", { confirmed: true })
            }
          >
            Send delivery test
          </button>
          <small>
            Save destinations first. Tests bypass quiet hours and never create a
            failure.
          </small>
          {field("trigger", "Fire ha_sentinel_alert events", "checkbox")}
          {field("companion", "HACS companion snapshots", "checkbox")}
          {!c.companion &&
            field("publish", "Publish Sentinel sensors", "checkbox")}
          {field("dashboard", "Admin dashboard URL for mobile actions", "text")}
          {field(
            "escalation",
            "Escalate critical alerts during cooldown and quiet hours",
            "checkbox",
          )}
          {field(
            "verifyReconnect",
            "Verify forwarding after reconnect · diagnostic warning every 15 minutes at most",
            "checkbox",
          )}
          {field("serviceAlerts", "Connection interruption alerts", "checkbox")}
          {field("expiryAlerts", "Temporary block expiry alerts", "checkbox")}
          {field("daily", "Daily summary", "checkbox")}
          {field("weekly", "Weekly report", "checkbox")}
          {field("quiet", "Quiet hours (server time)", "checkbox")}
          {c.quiet && (
            <>
              {field("quietStart", "Start hour", "number", 0, 23)}
              {field("quietEnd", "End hour", "number", 0, 23)}
            </>
          )}
        </>
      ) : (
        <>
          <h2>
            {demo ? "Demo mode · isolated simulation" : "Live monitoring"}
          </h2>
          <p>
            {demo
              ? "Simulated data is discarded when the server stops. External lookups, alerts and enforcement are disabled."
              : "Only public source IPs are eligible for external lookups. Configure keys on the server. Changes apply to new activity."}
          </p>
          <LocalData {...{ health, demo, action }} />
          {Object.entries(health)
            .filter(
              ([k]) =>
                ![
                  "GeoLite2 City",
                  "GeoLite2 ASN",
                  "Database updates",
                  "Last database check",
                  "City update",
                  "ASN update",
                ].includes(k),
            )
            .map(([k, v]) => (
              <div className="line" key={k}>
                {k}
                <code>
                  {[
                    "lastBackup",
                    "lastProxyCheck",
                    "lastDelivery",
                    "companionSeen",
                  ].includes(k)
                    ? date(v)
                    : String(v)}
                </code>
              </div>
            ))}
          <button
            type="button"
            className="btn"
            disabled={demo || health.backups === "Disabled"}
            onClick={() => action("backup")}
          >
            Create encrypted backup
          </button>
          <p>
            Configure a separate backup key on the server for automatic daily
            backups.
          </p>
          <h3>Historical Tor checks</h3>
          {field(
            "archiveAuto",
            "Automatically check retained sources against Tor archives",
            "checkbox",
          )}
          <p>
            Downloads public month files only, within CollecTor limits. Compares
            eligible events and reviewed bans locally from two UTC days ago or
            earlier. Uses up to six months and never sends case addresses to
            ExoneraTor.
          </p>
          <h3>Approximate destination</h3>
          {field("radius", "Privacy grid (km)", "number", 0, 500)}
          {field(
            "destination",
            "Show home marker and incoming arcs",
            "checkbox",
          )}
          <div className="row">
            {field("lat", "Latitude", "number", -85, 85)}
            {field("lon", "Longitude", "number", -180, 180)}
          </div>
          <h3>Storage</h3>
          {field(
            "retention",
            "Retention in days (lowering deletes older records)",
            "number",
            1,
            3650,
          )}
          <FeedSettings config={c} change={change} demo={demo} />
          <ReviewSettings config={c} change={change} demo={demo} />
          <h3>Intelligence providers</h3>
          <ProviderTests action={action} disabled={demo || !!draft || saving} />
          {field(
            "staleHours",
            "Warn when evidence is older than (hours)",
            "number",
            1,
            8760,
          )}
          {field(
            "ipinfoPlus",
            "Use IPinfo Plus lookup API (requires an eligible token)",
            "checkbox",
          )}
          <small>
            Choose Plus only with a compatible account. The two IPinfo modes
            share request limits. A mode change requires a matching cache entry.
            For offline privacy signals, install an optional MaxMind Anonymous
            IP or Anonymous Plus file and enable GeoLite2.
          </small>
          <label>
            Investigation mode{" "}
            <select
              value={c.osintMode}
              disabled={demo}
              onChange={(e) => change("osintMode", e.target.value)}
            >
              <option value="passive">Passive · local evidence</option>
              <option value="active">
                Active OSINT · automatic provider checks
              </option>
            </select>
          </label>
          <p>
            Passive uses local files, saved checks and cache. Active OSINT
            automatically checks new public event sources with enabled services
            and allows confirmed manual checks and schedules. Neither mode
            connects directly to the source. Database updates have separate
            controls.
          </p>
          <p>
            GeoLite2 works offline. Tor and X4BNet download shared lists without
            sending source IPs. ExoneraTor receives one public IP and UTC date
            only on a confirmed history check or provider test. ProxyCheck and
            ipapi.is receive each public IP checked. Other enabled services can
            receive the source address, including DNS resolvers for reverse DNS.
            Enable only services you trust.
          </p>
          <p>
            Enable a provider and save before testing. Tests use{" "}
            {providerTestIP} for IP lookups and share the saved limits and
            cache. They never create events or send alerts.
          </p>
          {[...providerNames, "MaxMind"].map((name) => (
            <ProviderRow
              key={name}
              {...{ name, action, demo, health }}
              dirty={!!draft || saving}
              passive={c.osintMode === "passive"}
              paused={usage?.[name]?.disabled}
              enabled={c.providers.includes(name)}
              onToggle={(checked) =>
                change(
                  "providers",
                  checked
                    ? [...c.providers, name]
                    : c.providers.filter((p) => p !== name),
                )
              }
            />
          ))}
          <label className="line">
            <input
              type="checkbox"
              disabled={demo}
              checked={!!c.allowReporting}
              onChange={(e) => change("allowReporting", e.target.checked)}
            />
            Allow manual AbuseIPDB reporting
          </label>
          <small>
            Each public submission requires recent local web login evidence and
            a separate preview and approval. No automatic reports.
          </small>
          <label className="line">
            <input
              type="checkbox"
              disabled={demo}
              checked={!!c.correlateSessions}
              onChange={(e) => change("correlateSessions", e.target.checked)}
            />
            Correlate successful sign-ins from a trusted forwarder
          </label>
          <small>
            Requires an authenticated forwarder. Retains only the IP and latest
            receipt time locally until retention expires. No session tokens.
          </small>
          <RateSettings
            config={c}
            hours={c.cacheHours}
            limits={c.quotas}
            {...{ usage, change, demo }}
          />
        </>
      )}
      <button className="primary" disabled={saving}>
        {saving ? "Saving…" : "Save changes"}
      </button>{" "}
      {page === 9 && health.session === "Administrator" && (
        <button
          type="button"
          className="btn"
          onClick={async () => {
            await api("logout", {});
            location.reload();
          }}
        >
          Sign out
        </button>
      )}
    </form>
  );
}
