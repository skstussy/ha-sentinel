<p align="center"><img src="custom_components/ha_sentinel/brand/icon@2x.png" width="108" alt="Sentinel shield"></p>

# HA Sentinel

<p align="center">
  <strong>☕ Tip Me</strong> · <a href="https://ko-fi.com/skstussy43571">Ko-fi</a> · <a href="https://www.paypal.com/donate/?hosted_button_id=G2PU9CH6A53HU">PayPal</a>
</p>

Investigate invalid Home Assistant authentication requests, group recurring failures and review the evidence behind each score. The Home Assistant app runs the monitor and dashboard. Its optional HACS companion adds 18 registered entities and seven Lovelace cards.

[Add the app repository](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fskstussy%2Fha-sentinel) · [Add to HACS](https://my.home-assistant.io/redirect/hacs_repository/?owner=skstussy&repository=ha-sentinel&category=integration) · [Installation and recovery](sentinel/DOCS.md) · [Releases](https://github.com/skstussy/ha-sentinel/releases) · [Security](SECURITY.md)

![Overview with simulated events and the default light appearance](docs/overview.png)

All screenshots use isolated simulated data. [Mobile](docs/mobile.png) · [Interactive globe](docs/globe.png)

## Install

1. Add this repository to **Settings → Apps → App store → Repositories**. Install **HA Sentinel**, start it and open the sidebar as an administrator. The app builds locally on AMD64 and ARM64. For a manual install, extract the Add-on release archive under /addons.
2. Explore the simulation. Open **Settings → Appearance** to switch the default Home Assistant palette to **Midnight Sentinel**, Carbon, OLED Black or Light. The app reads the host palette on same-origin Ingress pages where available and falls back to the device's colour scheme. Preferences stay in browser storage.
3. [Enable log forwarding](#enable-log-forwarding) before switching to live monitoring. External lookups, alerts and automatic enforcement are disabled by default.
4. Optionally add this URL as a HACS custom repository of type **Integration**. Download HA Sentinel, restart Home Assistant and add **HA Sentinel** under Devices & services. In the app's Notifications page enable **HACS companion snapshots**. See [cards and entity names](sentinel/DOCS.md#hacs-companion).

![Midnight Sentinel with a local map and simulated alerts](docs/midnight.png)

## Upgrading to 2.2.0

- Open **Investigation Centre → Intelligence** to compare DNS names, forward verification, registry ownership, abuse contacts and client evidence. The timeline separates today's network data from older activity. Nothing is sent when opening a case.
- Enable **Reverse DNS** and **RDAP** in Settings for new public sources. Select each separately under **Scheduled ban reviews** for ongoing checks. Upgrading preserves your existing provider selections. DNS verification adds up to eight forward queries per uncached address.
- **Manual AbuseIPDB reporting** is off by default. Review the [eligibility, privacy and approval steps](sentinel/DOCS.md#investigation-dossier-and-abuse-reporting) before enabling it. Imported bans alone never qualify. No report is sent automatically.

Back up Sentinel first. In Home Assistant, update **HA Sentinel** under **Settings → Apps** and update the companion separately in HACS. Restart Home Assistant after the HACS change. Open **System Health** in Sentinel to check both versions. Companion snapshots must be enabled for the version check. Recent version mismatches appear across the dashboard. Stale signals stay unconfirmed.

- **[Campaigns](sentinel/DOCS.md#campaign-intelligence)** links failures and reviewed bans across days by network or organisation. Select a graph node to inspect an address or choose **Replay group** for its dated activity.
- **Investigation Centre → VPN history** compares 7, 30 or 90 days. A possible private tunnel requires multiple current provider signals and hosting. Repeated readings from the same source cannot settle a disagreement. The optional on-device summary uses counts and flags only.
- **Settings → Request limits** supports shorter per-provider cache lifetimes. Under **Scheduled ban reviews**, adaptive timing is optional. Existing budgets remain in force. **Blocklist → Estimate requests** previews an import without sending addresses. Pending ban imports and IP Tools batches can resume after a restart. Cancel unwanted batches before restarting.
- **[Response Centre](sentinel/DOCS.md#response-centre)** groups pending failures by source. Investigate an event, flag a false positive or record a legitimate device without changing access. Automatic temporary proxy blocks are optional under **Detection Rules**. Read the [safeguards](sentinel/DOCS.md#optional-temporary-proxy-blocks) before enabling them.
- **Investigation Centre → Network relationships** links cases across time by network and shows changes in recorded attribution. VPN evidence explains freshness, shared lists and remaining uncertainty.
- **Reports → Weekly security intelligence** compares new and recurring sources, provider activity, cache reuse and changes in reputation. Download a redacted PDF from the same screen.
- **Settings → Historical Tor checks** can fetch monthly public indexes for local comparison. **Notifications** can verify log delivery after a reconnection. Both options start off. GeoLite2 keeps its daily deadline across restarts.
- **Providers** shows seven days of outcomes, quota usage, cache reuse and recovery guidance. Repeated service failures activate a persistent pause. Existing budgets and settings carry over.
- **ExoneraTor** uses Tor’s public historical example for testing and allows up to 12 seconds. For an optional [local comparison](sentinel/DOCS.md#historical-tor-archives), open **Investigation Centre → Historical Tor exit archive**. Only the month is sent when downloading. Missing records are inconclusive.
- **Case files → Organize cases** lets you pin, tag and set reminders in bulk. Compare historical and current observations and check possible device connections. Drafts stay in this tab until reload.
- **Command Center → Investigation brief** shows severity counts, changes and possible campaigns. Select a group to replay it. The map adds **Activity heat** and **Globe tour**.
- **System Health → Verify forwarding** tests event delivery without a failed login. After enabling log forwarding, confirm one diagnostic warning and wait up to 15 seconds for the result. Your log automations may respond. System Health also shows database space and retention controls.

- **Overview → Setup guide** offers Basic and Advanced checklists. Open **Help** on any page for searchable explanations. The default Home Assistant theme and optional Midnight Sentinel theme both support reduced motion.
- **Investigation Centre** adds a local assessment, evidence explanations and a device checklist. Search by IP, country, ASN, operator or status. Sort by risk or compare two cases. Provider disagreement alone never raises the abuse score.
- **System Health → Investigation activity** shows due checks, eligibility, recent batch outcomes and cache reuse. Pause or resume scheduled reviews here. **Review now** previews the work before confirmation and uses the existing schedule budget.
- **Settings → Intelligence providers → Test all enabled providers** previews estimated cache hits and requests. Tests use a fixed public example. Bulk checks in **IP Tools** also show an estimate before you submit them. [Read the investigation guide](sentinel/DOCS.md#investigation-workspace).
- **Reputation timeline** now includes checks saved with older ban reviews. Opening a case reads local evidence and uses no provider quota. No reimport is needed.
- **Country conflict** shows when providers recorded different countries for the same review or event. In **Investigation Centre**, select **Country conflicts** to narrow the list. In historical replay, choose **Explore & compare → Country evidence → Country conflict**.
- **Investigation Centre** keeps the original evidence, decision history and notes for each source. Add known devices, network labels or IP and ASN watches. A device match never unblocks or trusts a source.
- **Attack Map → Historical replay → Explore & compare** compares periods, filters the calendar and saves annotated replay positions on the current device.
- **Notifications** offers a generic delivery test, mobile address masking, grouped alerts and optional first-seen and reputation alerts. External checks require explicit provider setup. [Privacy and operating details](sentinel/DOCS.md#investigation-centre)

## In-app help

Choose **Help** beside the page title to search explanations or browse the topics. **Explain VPN results** compares provider answers with range misses. In **System Health**, the cache summary counts successful checks since startup. The scheduling panel explains when the next automatic review can run. Help searches stay in the browser. Close the panel with the close button or Escape to resume your work.

## VPN evidence and scheduled reviews

- **Command Center → VPN disputes** opens cases where current provider answers disagree. **What’s changed** links to sources with new or removed listings, changed abuse scores or changed network evidence. These controls appear when there are results to review.
- **Investigation Centre → Play checks** replays saved observations in time order. The radar counts current positive checks. Select a branch under **Network relationships** to compare sources. Device clues and recommendations leave access decisions to you.
- In **Settings → Local threat feeds**, select **Commercial VPN server lists** to match ten public operator lists locally without keys. In **System Health**, check coverage and the next permitted refresh. Earlier ban dates may have no snapshot. A listed server alone cannot establish that a login used a VPN.
- **Settings → Scheduled ban reviews** is optional. Enable only the services you want, choose Active mode for automated checks, set your intervals and daily address budget, then save. The default is 12 addresses per rolling 24 hours. Checks share existing caches, rate limits and cooldowns. [Review intervals, evidence and privacy](sentinel/DOCS.md#vpn-evidence-and-scheduled-reviews)
- The interface follows Home Assistant by default. Choose **Midnight Sentinel**, reduced motion or low resource mode in Appearance.

## Local threat feeds

In live monitoring, open **Settings → Local threat feeds**. Enable any of **OpenFilters**, **MISP Warning Lists**, **IPsum** and **Spamhaus DROP**, then save. All four start off, work without API keys and support Passive mode. The app downloads shared files and matches public IPs locally. Each file has a persistent 24–168 hour refresh interval. DROP downloads are at least an hour apart.

- Open **System Health → Local threat intelligence** for coverage, validation times, request counts and refresh controls.
- Filter **Investigation Centre** by feed matches or changes since the previous file. Open **IP Tools** to inspect any public IP from the cache.
- Toggle **Current intelligence overlays** on the map to show scanner, VPN, proxy and high-risk network signals. During replay, today's matches remain separate from event-time evidence.

Feed matches never change a ban or a login statistic. [Setup, limits and interpretation](sentinel/DOCS.md#local-threat-feeds)

## Free VPN, proxy and Tor checks

New providers start disabled. Existing settings and reviews survive the upgrade. Open **Settings → Intelligence providers**, choose **Active OSINT**, select only the services you want and save. **Test Provider** uses a fixed public test address. Repeat a successful check to verify the cache.

- **X4BNet** downloads shared VPN ranges on demand. Matching happens locally. No key or per-address disclosure is required.
- **[ProxyCheck](https://proxycheck.io/api/)** works without a key for up to 100 queries a day. A free account supports up to 1,000. Sentinel starts at 100.
- **[ipapi.is](https://ipapi.is/developers.html)** requires a free lookup key for privacy flags. Sentinel starts at 100 daily queries with a ceiling of 1,000.
- **[ExoneraTor](https://metrics.torproject.org/exonerator.html)** checks historical Tor relay records. Open **IP Tools → Run local tools → Historical Tor check**, choose a retained event or ban date and confirm. Results cover the UTC date plus or minus one day. A service outage leaves the result unknown.

Enter optional `proxycheck` and `ipapi_is` keys under **Settings → Apps → HA Sentinel → Configuration**, save and restart Sentinel. Each enabled online lookup sends the public IP to that service. ExoneraTor also receives the chosen date and runs only on request. **Settings → Request limits** controls rolling quotas and cache lifetimes. See [network privacy](sentinel/DOCS.md#network-privacy) for details.

Open a source in **Command Center**, **Investigation Centre** or **Historical replay** and expand its anonymity summary to compare provider votes. IP Tools checks appear separately from the original evidence. A flag describes an address and cannot identify the person who used it. These flags alone cannot trigger a block.

## IP Tools

Enter an IPv4 or IPv6 address in **IP Tools**, or open a source in Command Center, Investigation Centre or IP Intelligence and choose **Open IP Tools**. Run a local review to compare ASN, network type, reputation history, forwarded HA logs and related sources. **Re-evaluate locally** never sends the IP to an external provider. **Redacted report** exports a summary without addresses, locations, times or personal labels.

Choose **Settings → Intelligence providers → Investigation mode**. New installations start in **Passive** mode. **Active OSINT** automatically checks public sources from new failures using enabled services. Upgrades preserve existing provider choices and automatic lookups. Active OSINT can disclose addresses to those services. Neither mode probes remote hosts.

**Saved manual checks.** After you confirm a provider check, **IP Tools** and **Investigation Centre → Reputation timeline** share the saved verdict. This includes checks on IPs without a login event. The local record survives restarts, cache expiry and routine event cleanup until you clear it under **IP Tools → Manage saved verdicts**. Reusing an observation keeps its original time and counts once.

When upgrading from 2.0.2, open **IP Tools → Save cached verdicts for reviewed bans** while the results are still cached. This optional recovery uses no provider requests. Expired or overwritten cache entries cannot be reconstructed.

Adjust the request cache lifetime under **Settings → Request limits**. [Read about caching, background checks and privacy](sentinel/DOCS.md#ip-tools).

**Bulk investigation.** In Active OSINT, select up to 24 retained public sources and the providers to use. Review the addresses and confirm. Sentinel reuses cached results, waits for provider budgets and lets you stop the batch. **Compare two addresses** reads local evidence and offers a redacted comparison report.

**VPN and proxy evidence.** For local detection, supply an optional licensed `GeoIP2-Anonymous-IP.mmdb` or `GeoIP-Anonymous-Plus.mmdb` in `/share` and enable GeoLite2. Alternatively, enable IPinfo and **Use IPinfo Plus lookup API** with an eligible token. GeoLite2 City and ASN alone do not supply VPN verdicts. [Setup and interpretation](sentinel/DOCS.md#network-privacy).

## Command Center

Open **Command Center** for live threat indicators, the rotating globe, recent sources and an hourly chart. Switch to **Flat map** for a worldwide view. **Auto** shows dated, reviewed bans when the last 24 hours contain no failures. The ban layer keeps the original ban times separate from recorded login attempts.

![Command Center in Midnight Sentinel with simulated sources](docs/command.png)

- Choose **Reviewed bans** and **Show all** in Recent ban reviews. Select a row to inspect its evidence alongside the map. The map and the review count can differ when an IP has no coordinates.
- Select a country to filter the map, source list and network groups. Use **Arrange widgets** to drag, hide or resize cards in each saved layout. **Monitoring wall** is a layout preset. Use **Wall display** for a masked presentation.
- Select **Wall display** to rotate through the map, trends and briefing with IPs and the home marker hidden.
- Open **Reports > Daily briefing** to review a local calendar day. Choose **IP Intelligence** for saved reputation history, network groups and device comparison.
- **Home Assistant** remains the default theme. Choose **Midnight Sentinel** or **Reduce motion** in **Settings > Appearance**.

[Command Center and investigation guide](sentinel/DOCS.md#command-center)

## Enable log forwarding

Sentinel listens for new failed authentication warnings on Home Assistant’s local event bus. A green connection indicator confirms the connection. To deliver warnings, Home Assistant also needs [System Log event forwarding](https://www.home-assistant.io/integrations/system_log/), which is off by default.

1. Back up `configuration.yaml`. Add the following top-level block. If `system_log:` already exists, set `fire_event: true` inside that block or its included file. Keep the existing HTTP and IP ban settings.

   ```yaml
   system_log:
     fire_event: true
   ```

2. Save the file. Open **Settings → Tools → YAML** (called **Developer tools → YAML** in some versions) and select **Check configuration**. Fix any errors and repeat the check before continuing.
3. After validation passes, select **Restart → Restart Home Assistant** and confirm. This briefly interrupts automations and scripts. A quick YAML reload is insufficient.
4. Once Home Assistant is back, open **Settings → Apps → HA Sentinel → Configuration**. If **demo** is on, turn it off, save and restart the Sentinel app. Open its web UI and check that the event stream connects. For the optional HACS dashboard, enable **Notifications → HACS companion snapshots**, save and allow about 45 seconds for an update.
5. When the next invalid authentication warning appears in Home Assistant’s logs, check **Recent events** in Sentinel for the same time and source. Earlier warnings are not imported. Avoid deliberately failing logins, which can trigger a ban. If a warning is missing, review the [HTTP logging and capture checklist](sentinel/DOCS.md#home-assistant-os).

**Privacy** — Forwarding makes all system warnings and errors available to local event listeners. These can include IP addresses and URLs. Keep raw logs and configuration files private.

## Offline location and ASN

Start with **GeoLite2** to look up a public address locally. City gives an approximate area and an accuracy radius when available. ASN identifies the network operator. An IP address cannot establish a person's identity or exact location.

1. Get the binary City and ASN databases from [MaxMind](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/). Place the extracted `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` files in Home Assistant's `/share` folder. You can also use [managed downloads](sentinel/DOCS.md#automatic-database-updates).
2. In the live Sentinel app, select **Settings → Check databases**. Verify both build dates, enable **GeoLite2** under **Intelligence providers**, then save. External providers are optional and disabled by default.
3. Open a retained public source in **Event History** and select **Investigate IP**. Expand **Lookup diagnostics** to see which checks ran. **Download report** saves a private JSON summary of that source.

**Test without adding a failed login.** Open **IP Intelligence → Isolated test mode**, pick a scenario and run it. The simulation stays in the browser. To remove a previously recorded test from the totals, open its event and choose **Archive test**. Only documentation addresses are eligible. [Restore and retention details](sentinel/DOCS.md#exclude-a-test-from-monitoring)

## Investigate existing bans

On first use in live mode, choose **Review existing bans** on Overview or open **Blocklist** at any time. Enable your preferred providers in Settings first. Select any external services you want to use for this import, then choose **Import and investigate**. Expand an IP to see the ban time, current network details and provider results. Missing times stay unknown. Bans do not become simulated failed logins.

To unblock a verified device, correct its saved password first. For a proxy block, choose **Blocklist → Unblock → Confirm**. For a Home Assistant ban, update the HACS companion to 1.7.0 or later and restart Home Assistant to load it. Go to **Settings → Devices & services → HA Sentinel → Configure**, select the IP and confirm. Restart Home Assistant to apply the change. [Ban investigations and recovery](sentinel/DOCS.md#review-and-remove-bans)

## Replay the attack map

Open **Attack Map > Historical replay** or **Blocklist > Replay on attack map**. Choose a date range, select login attempts, reviewed bans or both, and press **Play**. Drag the slider or step back to inspect a record. For a large selection, choose **~1 min** to see the sequence in batches.

Select a histogram bar to jump to activity. Diamonds flag incident starts in the selection. Save a position with **Bookmark**. For automatic camera tracking choose **Globe > Follow replay**. Turn on **Country heatmap** for animated location intensity.

**Explore clusters.** Each number counts distinct IPs in that group. Select it to pause playback, zoom in and search by IP, place, ASN or network. The list keeps every member accessible even when several IPs share one location. Choose **View ban** or the latest login attempt for details. The clock icon returns to that source on the timeline.

Purple diamonds mark when Home Assistant banned an IP. Circles mark recorded login attempts. The map uses saved evidence and leaves provider quotas, login counts and bans untouched. [Coverage and controls](sentinel/DOCS.md#historical-attack-map)

## Test a provider

Open the live app and go to **Settings → Intelligence providers**. Enable the provider you want to use, save changes, then select **Test Provider** on its row. For services that need a key, enter it in the HA app configuration and restart Sentinel first. For external tests select **Active OSINT** first. This also allows enabled providers to check future public event sources.

For AbuseIPDB, look for **Checked** and the response time. Select **Test Provider** again to see **Cached** without spending another request. A first result of **Cached** means the lookup was already available. Tests use a fixed public IP or a service-specific check. They leave events, alerts, incident counts and dashboard statistics untouched. [Test results and privacy](sentinel/DOCS.md#test-a-provider)

## Request limits

Open **Settings → Request limits** in the Sentinel app, expand a provider, set its minute, 24-hour, 7-day and 31-day limits, and save. Use zero in any window to pause that provider. Budgets apply to background activity and manual lookups together. Counters and provider cooldowns survive restarts. Leave room for other tools that use the same account. [Default budgets and provider policies](sentinel/DOCS.md#provider-request-budgets)

## How to use it

- Choose a period, select a map marker, inspect the underlying scores and review related events. Click the sliders above Overview to reorder, hide or resize widgets. The fullscreen button hides the sidebar. Use Ctrl/Cmd+K to search.
- Use **Incidents** to assign a group, record findings, resolve failures or mark false positives. Compare IPs and provider reports in **IP Intelligence**. GeoIP estimates network origins only. Failed requests may be caused by expired tokens or misconfigured clients.
- Select **Activity Log** for administrator and monitoring diagnostics. **Reports** includes print, JSON and full NDJSON archive options. Enable screenshot privacy before sharing a view, then verify the result manually. Never share live exports publicly.
- Blocking is a manual, confirmed decision for a connected reverse proxy. The app reads native bans. Only the separate companion configuration flow can remove a selected HA ban. Keep a separate direct recovery route. No active probing or retaliation is performed.

## Review the demo

With Node.js 24 or newer, run these commands in this folder.

```sh
cd sentinel
npm ci
npm run build
npm run demo
```

Open [127.0.0.1:8099](http://127.0.0.1:8099). Without an admin password, the demo accepts only local loopback connections. It uses an in-memory database, documentation IP ranges and simulated network information. It never reads live data, sends lookups or changes Home Assistant. Restarting resets the simulation.

Select a map marker or event, inspect the scoring evidence, add a note and try a temporary block. Replay the period with **Playback**. Use **Reports** to download data.

## Deploy and test

See [Installation and operations](sentinel/DOCS.md) for Home Assistant Ingress, standalone deployment, restrictions and verification. Back up live data before changing versions or retention.

From the `sentinel` directory, run `npm test` for backend tests and `npm run build`, `npx playwright install chromium`, then `npm run ui` for browser tests. Set `BROWSER_CHANNEL=chrome` to use installed Chrome instead of Playwright Chromium. The browser suite starts its own isolated server on port 18099. The Home Assistant test uses a local simulator.

## Layout

| Path | Purpose |
| --- | --- |
| `sentinel/src/` | React dashboard, charts and geographic layers |
| `sentinel/server.mjs`, `security.mjs` | Admin sessions, access checks, log parsing and API |
| `sentinel/store.mjs`, `shared.mjs` | SQLite storage, scores, retention and policies |
| `sentinel/home.mjs`, `intel.mjs`, `geo.mjs` | Home Assistant transport, optional providers and local database updates |
| `sentinel/demo.mjs` | Isolated demonstration data |
| `sentinel/config.yaml`, `Dockerfile` | Local app package |
| `compose.yaml`, `.env.example` | Standalone installation |

The map uses Natural Earth data via world-atlas, with local flag-icons, Lucide, Inter and JetBrains Mono assets. See [third-party notices](sentinel/public/NOTICES.txt).

<p align="center">
  <strong>☕ Tip Me</strong> · <a href="https://ko-fi.com/skstussy43571">Ko-fi</a> · <a href="https://www.paypal.com/donate/?hosted_button_id=G2PU9CH6A53HU">PayPal</a>
</p>
