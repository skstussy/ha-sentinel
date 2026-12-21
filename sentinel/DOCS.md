# Installation and operations

## Investigation dossier and abuse reporting

Open **Investigation Centre**, select a case and choose **Intelligence**. The case reads local records only. Switch back to **Case overview** for notes, known device and network labels, evidence conflicts and the VPN timeline. Screenshot privacy hides the dossier. Keep private backups and case evidence off public issue trackers.

### Network checks

1. In **Settings**, choose **Active OSINT**, then enable **RDAP** and **Reverse DNS** and save. This applies to new public failure sources. Passive mode and existing provider selections survive an upgrade.
2. For old bans, use **Blocklist**, select both providers and choose **Estimate requests** before starting the import. To repeat checks, separately opt into each service under **Scheduled ban reviews**. Pauses, cooldowns, the daily address budget and rolling service limits still apply.
3. Expand the timeline to compare observation dates. Registrations and hostnames describe the network at lookup time. Hosting labels, conflicting VPN signals and DNS mismatches cannot identify a user or establish their intent.

RDAP uses IANA bootstrap data and HTTPS registry queries. The dossier retains available allocation and parent handles, registered range, organisation, country on file, dates, registry domain and designated abuse mailbox. A registry can omit fields. Sentinel never emails a registry contact. Registry failures stay unknown.

Reverse DNS sends a PTR query to the configured resolver. Sentinel checks up to eight distinct, valid hostnames using the source address family (A for IPv4 or AAAA for IPv6). Every resolver operation consumes quota. DNS operators may see these queries. No connection is made to the returned hosts. A confirmed name resolves back to the original address. Deferred means the query budget ran out. Missing PTR records and partial verification results are cached for up to an hour. Timeouts are distinct from missing records. Old cached results can lack verification until refreshed.

Sentinel stores up to 50 saved observations per address per network provider, subject to event retention. Expired cache entries can remain in the dated history. Provider tests do not create history entries. No raw registry response, unfiltered user-agent header or session token is stored by these features.

### Client context and successful sign-ins

HA warnings can contain a client string. Sentinel retains only recognised app, browser and OS families. These are clues that a client can misrepresent. The optional **Correlate successful sign-ins from a trusted forwarder** setting accepts a separate authenticated POST to `/ingest` with `X-Sentinel-Key` and a JSON body such as `{"ip":"192.0.2.5","success":true}`. Use a trusted service that has confirmed authentication. This uses the existing standalone INGEST_KEY configuration and does not access Home Assistant authentication storage. Standard HA failed-login forwarding does not provide success events. Only the latest receipt time per address is stored. Success records expire under retention and do not count as failures or cause provider requests.

### Manual AbuseIPDB reporting

Reporting is off by default. An administrator must configure an AbuseIPDB key, enable the provider in Active OSINT and save **Allow manual AbuseIPDB reporting**. Review the [AbuseIPDB reporting API](https://docs.abuseipdb.com/api/v2) before use. Reports may be public.

1. Review the evidence in **Investigation Centre → Intelligence**. Sentinel requires at least three new, non-dismissed HA web login failures from the last 24 hours. Imported bans, API errors, simulations, reputation scores and trusted forwarder metadata cannot substitute. Known devices or networks, trusted or protected addresses, recorded successful sign-ins and legitimate or resolved cases are excluded.
2. Independently verify repeated password guessing. Choose whether to include the count and start time, then select **Prepare abuse report**. Only the public source IP, category 18, latest UTC observation time and the displayed generated comment are included. Structured edits prevent pasting credentials or raw log lines. Cancel if the category or facts are uncertain.
3. To submit, review the exact payload, tick the approval box and click **Send to AbuseIPDB**. Approval expires after five minutes and cannot be reused. Changed evidence or permissions require a new preview. Submissions use the shared AbuseIPDB quota and require at least 15 minutes between attempts for the same IP.
4. Check **Report history**. Rejected, throttled and uncertain deliveries consume that evidence to avoid duplicate submissions. There is no automatic retry. If delivery is unknown, verify in your AbuseIPDB account. History follows data retention and stores the source, time, evidence boundary, count and outcome. Reports never change bans or login statistics.

## Campaign intelligence

Open **Campaigns** in the sidebar or **Command Center → Explore campaigns**. Choose 7, 30 or 90 days, or **All loaded** to include reviewed bans with missing times. Enter an IP, ASN, prefix or organisation to narrow the groups. On a phone, swipe the list to change groups.

- A group needs at least two addresses with the same network number, organisation, IPv4 /24 or IPv6 /48. Matching groups using the same records are combined. Network and location data can be incomplete. Current attribution can fill a missing network field. A shared provider alone cannot establish coordination.
- Expand **How are these linked?** to see shared clients, methods and fresh threat listings. A timing overlap is a pair of consecutive dated records from different sources within ten minutes. A ban and an attempt can describe the same incident. Bans never increase the failure count.
- Each numbered node represents a source. An exclamation mark marks a VPN dispute. Use **Next** for groups larger than ten. Open a source to compare its evidence, or choose **Replay group** to see dated activity for those addresses over the group's interval. Replay can include other events for those sources. Undated records stay outside playback.
- **Response Centre → Investigation brief** provides a local interpretation before a decision. **Investigation Centre → VPN history** shows provider counts and dated readings from the loaded history, including up to 500 retained reputation records. A provider and timestamp count once even if a cache result appears in several places. The comparison needs fresh agreement from the providers in conflict before reporting convergence. A source dropping out cannot settle the disagreement.
- The optional on-device summary runs only when requested and when the browser reports a ready [Prompt API](https://developer.chrome.com/docs/ai/prompt-api) model. Support varies by browser and iframe permissions. The input includes a failure count, positive and negative VPN counts, disagreement and device-label flags. It excludes addresses, notes, client strings and provider text. Generated text may be inaccurate. It cannot call tools or change policy. The local rules work without a model.

## Investigation workspace

1. In live monitoring, open **Overview → Setup guide**. Choose Basic for local monitoring or Advanced for optional external services and schedules. The guide reads existing settings and never enables a service. Dismiss it to keep a small shortcut. Open **Help** or an information button to look up individual terms.
2. Open **Investigation Centre** and search for an IP, country, status, network operator or ASN. Filter for high risk, disputed VPN evidence, hosting, residential or mobile networks, known devices or geography conflicts. Each page holds 25 sources. Filters and the open case survive page navigation during the current dashboard session. Filtering keeps an open note in place. Save it before switching cases or leaving the page.
3. Use **Compare with another source** for two sets of local evidence. Pending means new or unfiled, unresolved includes investigating and suspicious, and reviewed includes legitimate and resolved. The high-risk filter includes a loaded failure scoring at least 60 or a high scheduled review priority. These are separate from VPN classification.
4. Read **Local assessment → Why am I seeing this?** and switch to **Advanced evidence** for client counts. The summary uses local rules. A matching client in a forwarded log within 15 minutes of a recorded ban, a previously labelled address on the same ASN, or repeated token failures are clues. A shared IP or signature cannot prove ownership. Verify the device separately. The unban checklist is temporary and has no effect on access.
5. In the evidence replay, **Changes only** removes repeated provider results. VPN changes use the observations available up to each check and the current age threshold. Local listings start when Sentinel observes a match for a reviewed public ban. A removal requires a usable fresh file. Missing history cannot establish earlier status. The latest 500 retained listing changes per source are available.
6. In **Attack Map → Historical replay**, switch between **Saved evidence** and **Current review** for the network signal and risk filters. The latter takes a snapshot when replay opens. Dates and locations stay historical. Current map overlays have their own control. Choose a country or highlight the current ASN to follow associated sources. Country counts cover all loaded history before filters.

### Review controls and provider health

- In **Settings**, save provider changes before using **Test all enabled providers**. A preview reads local cache metadata without reserving requests. Run the tests to use the existing per-provider diagnostics, including a fixed example date for historical Tor. A MaxMind credential test can include a storage redirect. Passive mode excludes per-IP external tests. Tests never create authentication attempts.
- Use **System Health → Investigation activity** for scheduled work. **Review now** requests eligible reviewed public bans only after confirmation. It uses cached results first. The rolling address budget, service quotas, retry delays and provider cooldowns still apply. Requests expire after 24 hours. Pausing clears outstanding immediate requests and stops new scheduled lookups. An in-flight lookup can finish. Pausing persists through restart. Resuming restores the configured cadence.
- The panel shows the next 200 provider checks and up to 50 recent manual batches. Single-address jobs stop on restart. IP Tools batches resume remaining providers for retained, eligible public sources after rechecking settings. Disabled, trusted and protected sources are skipped on resume. Pending work is stored in the local database and can be included in backups. Cancel unwanted work before making a backup. A request in flight during a crash can be retried subject to the cache, quotas and cooldowns. Interrupted scheduled attempts retry after at least an hour when eligible. Older overdue checks gain priority after a day. A missed deadline stays due even if the original evidence ages.
- Provider gauges show rolling use. Persistent lookup totals begin with this release. Cache share uses successful fresh and cached results. Average response time covers fresh successful lookups. One shared file can serve many lookups, so avoided lookups and HTTP requests differ. Expiry, network failures, redirects and concurrent use of a shared account can affect estimates. Keep configured limits within your account allowance.
- Local feed cards include the last eight download outcomes per file, retained for up to 90 days or the shorter retention setting. Batch and listing history follow local retention. Aggregate lookup counters and batch history contain no IPs. Per-address history stays in the local database and its backups. Keep these private.

## Home Assistant OS

1. Copy the contents of the `sentinel` directory into `/addons/ha_sentinel/` on the Home Assistant host. Include the Dockerfile, lockfile, config, source and public assets. Exclude node_modules, dist, local data and secrets. The local installation builds its image, so it needs internet access during installation.
2. In **Settings → Apps** (formerly Add-ons), open the store, check for updates and install **HA Sentinel** from the local apps section. Start it and enable the sidebar. Supported architectures are amd64 and aarch64.
3. Open the app as an administrator and verify **Demo mode**. Review the synthetic activity. This mode uses memory only, regardless of the contents of /data.
4. To enable live capture, merge the following into your existing Home Assistant configuration. Avoid duplicate YAML keys. Check the configuration before restarting Home Assistant.

```yaml
system_log:
  fire_event: true
http:
  ip_ban_enabled: true
  login_attempts_threshold: -1
```

The example leaves Home Assistant automatic bans disabled. Preserve an existing intentional threshold if appropriate. The HTTP ban middleware generates invalid-authentication warnings. The system log integration must publish them on the event bus. Do not raise the logger threshold for `homeassistant.components.http.ban` above WARNING. Other consumers of the HA event bus can see raw log events, including URLs, so limit access to the bus and Home Assistant logs.

5. Set the app option `demo` to false and restart the app. The live database resides in `/data/sentinel.db`. Returning to demo leaves the live database untouched. The app uses Supervisor credentials, keeps the Ingress port private and requires the Supervisor source address and administrator group header. Older Supervisor releases without the group header will fail closed.
6. Check **Settings → stream**. A subscription confirms transport only. On a controlled local installation, confirm one known invalid authentication warning appears in the Home Assistant log and one matching event appears in Sentinel. Check the remote IP before enabling any enforcement. If your existing HA login threshold is low, use an existing warning from a newly occurring failure and avoid creating additional failures.
7. Set an approximate destination under **Settings** to enable the home marker and incoming arcs. Choose a regional center. Coordinates are local and are never needed for provider queries.

The app reads `/homeassistant/ip_bans.yaml` and optional databases in `/share` through read-only mounts. Those mounts grant filesystem visibility into the corresponding directories. The app does not edit HA configuration, restart Home Assistant or remove native bans. HA API access through Supervisor is privileged. Install only code you trust and restrict access to backups.

## Exclude a test from monitoring

Open the test in **Event History**. Check its timestamp and investigation notes before choosing **Archive test → Confirm**. Only addresses reserved for documentation in the three IPv4 TEST-NET ranges or IPv6 `2001:db8::/32` are eligible. Check the source before archiving because an address alone cannot prove that a request was simulated.

The selected event leaves the live feed, counters, exports, incident totals and future detection windows. Allow about 45 seconds for the next Home Assistant snapshot. Previously recorded Home Assistant history and scores on other events stay unchanged. **Dismiss** keeps an event in the totals.

Use **Activity Log → Archived tests → Restore test** to return an event and its notes before normal retention expires. Both actions are audited. Neither action changes IP bans, trust policies or provider settings.

## Standalone Docker

Copy `.env.example` to `.env` alongside compose.yaml. Set a unique random `ADMIN_PASSWORD` of at least 16 characters, including for the container demo. Protect the file with local permissions. Start with `docker compose up -d --build` and open [the dashboard](http://127.0.0.1:8099). Compose binds only to loopback and runs as the node user. An empty named volume inherits /data ownership from the image. For an existing bind mount ensure write access for the container user.

For live operation set `DEMO=false`, `HA_URL` to the Home Assistant base URL without /api, and `HA_TOKEN` to a dedicated long-lived access token with permission to subscribe and perform your selected actions. Recreate the service with `docker compose up -d`. Use HTTPS for traffic outside a trusted local network. The WebSocket endpoint derives from HA_URL. Avoid putting credentials in URLs. Never expose the dashboard port directly to the internet. Terminate TLS at a trusted reverse proxy and enable `COOKIE_SECURE=true` when using HTTPS. Admin sessions reside in memory for eight hours. Sign out under Settings. Six failed attempts per client within five minutes suspend further sign-in attempts for that window.

For standalone native-ban visibility, mount the HA config directory read-only and provide the absolute container path in `HA_BAN_FILE`. Omit the mount if it is unnecessary. Offline standalone operation can also use a trusted metadata forwarder without HA credentials. Run without Docker using `npm ci`, `npm run build` and `node --env-file=../.env server.mjs` from the sentinel directory. Local node defaults to ./data. Store sensitive data outside any synchronized folder by setting `DATA_DIR` to a private path. Keep demo and live servers on separate ports if running simultaneously.

## What Home Assistant actually supplies

Sentinel subscribes to `system_log_event` over WebSocket. It accepts the HTTP ban logger's invalid authentication warning, including both mobile and browser clients when that logger records the request. It does not infer a successful compromise. Stale tokens or broken clients can also generate these warnings. There is no backlog import. Failures during downtime or a stream interruption may be missed. A reconnect is attempted after 15 seconds. The logger text may change with Home Assistant versions.

Only the validated network address, a recognized endpoint family and a recognized user agent family are extracted. The authentication method is inferred from the endpoint. Query strings, raw paths, passwords, headers, credentials and original messages are discarded. Home Assistant's standard warning does not supply the attempted user or confirm that a requested endpoint is invalid. Those fields stay unavailable unless a trusted metadata source supplies them.

An optional standalone forwarder can POST a JSON object to `/ingest` with an `X-Sentinel-Key` matching a separate random `INGEST_KEY` of at least 32 characters. Only send failed authentication metadata. Accepted fields are `ip` (required), `user` (short account identifier), `method` (Web login, WebSocket, Token exchange, Authorization, REST API, HTTP or Unknown), and `invalid` (boolean indicating a confirmed invalid path). Additional fields are rejected. Do not forward passwords, tokens or raw logs. Keep this route on a secured internal network. Do not feed the same event through both paths. Sentinel timestamps events when received.

## Proxy enforcement and rollback

Home Assistant resolves forwarded IPs before writing its log. Configure HA's `http.use_x_forwarded_for` and `http.trusted_proxies` only for actual reverse proxies and have the outermost proxy overwrite client-supplied forwarding headers. Sentinel cannot repair a spoofed source already written by HA. For the standalone dashboard set `TRUSTED_PROXIES` to a comma-separated list of the exact proxy IPs or CIDRs. Forwarded hops are accepted only from trusted peers, from right to left. The Ingress gateway is separate. Never trust all networks.

Home Assistant loads its native bans at startup. The app uses a read-only mount. The optional companion provides an administrator confirmation flow for individual removals. Sentinel policies operate through a reverse proxy's authorization subrequest. Direct HA traffic bypasses these policies. They do not disconnect existing sessions. Automatic temporary proxy blocking is off by default.

1. Preserve a direct local recovery connection outside the proxied entry point. Configure `PROTECTED_NETWORKS` with all administrator public egress addresses, trusted recovery networks and proxy addresses. Include IPv6 as applicable. Update dynamic addresses before blocking. Configure a random `PROXY_KEY` of at least 32 characters. The app options use the same names in lowercase. Restart Sentinel. Private, reserved, trusted proxy, current visible client and protected addresses cannot be blocked. Ingress may hide the administrator's public IP, so explicitly protect it.
2. Configure your reverse proxy to send a private GET subrequest to `/check` for each **new** request. Supply `X-Sentinel-Key` and overwrite `X-Sentinel-IP` with the verified client address. Use the Sentinel service address reachable from that proxy, never a public URL. The add-on's internal hostname depends on the repository prefix. Keep the proxy key in a private configuration file. Example for an NGINX instance on the same host as standalone Compose follows. Merge the directive into the existing HA location without changing its WebSocket support.

```nginx
location = /_sentinel {
    internal;
    proxy_pass http://127.0.0.1:8099/check;
    proxy_method GET;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Sentinel-Key "REPLACE_WITH_PRIVATE_PROXY_KEY";
    proxy_set_header X-Sentinel-IP $remote_addr;
}

# In the existing protected Home Assistant location
# auth_request /_sentinel;
```

3. Verify a 204 response for a permitted source before activating the directive. A 403 denies blocked or invalid sources. A missing or incorrect key returns 401. NGINX auth_request may deny access if Sentinel goes offline. Exclude the recovery path and confirm local access first. Check the last authenticated proxy request in Blocklist. This shows contact only and cannot prove every traffic path is protected.
4. Investigate a source, select **Block IP**, choose a duration and confirm. Test from a separate authorized client. **Blocklist → Unblock → Confirm** reverses the policy. Temporary decisions expire on the next check even before periodic cleanup. To recover from a broken proxy configuration, remove the auth_request directive through the alternate management path, validate NGINX configuration and reload. Trust entries suppress Sentinel alerts and exclude that IP from the current score. They do not bypass HA authentication or native bans.

## Automatic database updates

The app reads binary MaxMind files locally. It needs no API key for manual files. Use your own licensed GeoLite2 City and ASN downloads and keep them current. The two editions work independently. Files and credentials are excluded from the release.

For managed updates, open **Settings → Apps → HA Sentinel → Configuration**. Enter your MaxMind account ID and license key in `maxmind_account_id` and `maxmind_license_key`, turn on `geolite_auto_update`, save and restart the app. Standalone deployments use `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` and `GEOLITE_AUTO_UPDATE=true`. Protect the configuration and backups. Never put secrets in a repository, report or issue.

In live mode the updater checks both editions at startup, daily and on **Check databases**. It uses the [MaxMind download service](https://dev.maxmind.com/geoip/updating-databases/) and its HTTPS storage redirect. Account credentials go only to MaxMind. The download request contains no monitored IPs. Files in `/share` stay read-only. Managed downloads go to `/data/geolite` or the standalone data directory. The updater validates the edition before replacing a managed file and keeps the working copy if a download fails. The newer valid edition takes priority.

Check build dates and failures under **Settings → Offline location and network**. If you replace a manual file, press **Check databases** to reload it. Enable **GeoLite2** separately and save. Turning off automatic downloads stops future checks against MaxMind. Maintain or remove old files according to the [GeoLite terms](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/).

## IP Tools

1. Open **IP Tools** from the sidebar or a source inspection. Enter one IPv4 or IPv6 address. **Run local tools** reads the installed GeoLite2 files if enabled, saved observations and the request cache. **Re-evaluate locally** repeats this without sending the IP to a provider.
2. Review the latest available observation from each provider. Check its origin, observation time and cache expiry. Providers may have collected their evidence at different times. Confidence describes provider agreement. A hosting label cannot establish VPN use.
3. Check device labels, retained failures, forwarded HA logs, client families and the 15 minutes either side of a recorded ban. **Related infrastructure** groups up to 50 addresses by shared ASN, IPv4 /24, IPv6 /48 or provider name across current reviews and the latest 25,000 failures. A cross-address device clue requires the same client family in a forwarded HA failure and a shared ASN or subnet with a registered device. Mobile addresses rotate and may be shared. Verify the session independently before changing a ban.
4. **Redacted report** downloads JSON containing counts, provider agreement, network flags and up to 50 recent verdicts. The report excludes IPs, times, countries, coordinates, ASNs, hostnames and labels. Check before sharing. Screenshot privacy hides IP Tools.
5. For a retained public source, expand **Watch this IP and schedule rechecks** to confirm a daily or weekly watch. A standalone manual lookup creates no login event, case or block.

### Network privacy

### Optional free providers in 2.0.4

All four start off, including on upgrades. Keep the Home Assistant theme or select Midnight Sentinel under Appearance. In the app configuration, save any credentials and restart Sentinel. Then open Sentinel **Settings → Intelligence providers**, choose **Active OSINT**, enable only the services you trust and save. Select **Test Provider** twice to check caching. Confirm usage in **System Health**.

- **[X4BNet](https://github.com/X4BNet/lists_vpn)** needs no key. Sentinel downloads the MIT-licensed VPN-only list for the requested IP family from GitHub and matches CIDRs locally. IPv4 and IPv6 share one budget. Each list is cached separately across restarts and refreshed on the next active lookup after 24 hours. A passive lookup can use an unexpired list. An absent or invalid list gives no verdict. An unlisted network could still be a VPN. No lists are bundled with the app.
- **[ProxyCheck v3](https://proxycheck.io/api/)** receives each uncached public IP. Optional server key `proxycheck` or `PROXYCHECK_KEY`. Use a private server key only. The API requires it in the outbound HTTPS query, so keep outbound URL logs private. The free ceilings are 100 per day without a key and 1,000 with a key. Sentinel enforces the lower cap if you remove the key. The anonymous cache accepts 1–15 minutes and defaults to 15. The clean cache accepts 10–60 minutes and defaults to 60.
- **[ipapi.is](https://ipapi.is/developers.html)** receives each uncached public IP. Use a free lookup-only key in `ipapi_is` or `IPAPI_IS_KEY`. Sentinel sends the key in the authorization header. Keyless results lack the required privacy flags, so Sentinel skips requests without a key. The free account ceiling is 1,000 per day. Keep enriched logs and reports private and follow the [data terms](https://ipapi.is/terms.html).
- **[ExoneraTor](https://metrics.torproject.org/exonerator.html)** needs no key. In **IP Tools** run a local inspection, then choose a retained event or native ban date at least two UTC calendar days old under **Historical Tor check**. Confirm to send the public address and UTC date to Tor Metrics if uncached. Missing dates stay unknown. ExoneraTor never receives automatic, scheduled or bulk case requests. The provider test uses Tor’s public relay example 86.59.21.38 on 2010-01-01 UTC. A result covers the requested date ±1 day and distinguishes relay membership from permission to exit. A missing result, service failure or unrecognized response stays unavailable. Current Tor list results are independent.

The local defaults for X4BNet and ExoneraTor are conservative app limits. Reserve quota for other clients. ipapi.is and ExoneraTor use the general 1–24 hour cache. ExoneraTor cache entries include the date. Refresh respects valid entries for all four services. Changes to quotas never reset usage. No provider connects Sentinel to the address being investigated.

**Interpretation.** Expand the anonymity summary on an inspection, case or replay frame. Votes count distinct providers with explicit answers for each flag. One positive is **Suspected**, at least two unanimous positives are **Confirmed**, opposing votes are **Conflicting**, only negatives give **No signal**, and no usable votes give **Unknown**. These labels describe agreement. They cannot estimate the probability of VPN use. IP Tools lists current saved checks separately from the original evidence. Historical Tor matches appear on the matching UTC day. Operator names appear when supplied with a positive flag. No verdict grants access or automatically bans a source.


**Offline.** Supply a licensed [GeoIP Anonymous IP](https://dev.maxmind.com/geoip/docs/databases/anonymous-ip/binary/) or [GeoIP Anonymous Plus](https://dev.maxmind.com/geoip/docs/databases/anonymous-plus/binary/) binary database. Place the extracted `GeoIP2-Anonymous-IP.mmdb` or `GeoIP-Anonymous-Plus.mmdb` in the app's read-only `/share` folder. For standalone use, mount the file read-only and set `GEOIP_ANONYMOUS_IP` or `GEOIP_ANONYMOUS_PLUS` to its container path. Enable GeoLite2 in Sentinel and save. Use **Check databases** to reload after replacing files. Check **System Health → Network privacy** for the loaded edition and date. The newest valid edition wins, with Plus preferred for equal dates. Keep these optional files current yourself. The automatic GeoLite2 updater only downloads City and ASN.

**Online.** With an eligible [IPinfo Plus](https://ipinfo.io/developers/plus-api) token in the app's existing `ipinfo` option, choose Active OSINT, enable IPinfo and **Use IPinfo Plus lookup API**, then save and use **Test Provider**. This sends public addresses to IPinfo. The legacy endpoint remains the default. Both modes share IPinfo's configured budgets. Changing modes requires a matching cached response or another check. A successful test alone does not guarantee your subscription includes every privacy field.

**Read the findings.** IP Tools separates VPN, proxy, residential proxy, relay, hosting and Tor signals. It shows provider details, age and, when supplied, VPN confidence, service name and last-seen date. Disputed means providers returned opposing answers. Missing flags stay unknown. A reported VPN describes the network at observation time and cannot identify the person or establish that a particular login used it.

### Bulk checks and comparison

1. In **IP Tools → Bulk investigation**, select up to 24 retained public sources. **Select reviewed bans** selects the first 24 eligible reviews. Filter and adjust the list before submitting. Choose enabled providers and confirm the selection. The batch shares the 24 active queue slots with individual jobs.
2. A cached response costs no request. A provider at its rolling limit or in a cooldown waits until its next eligible time. Other providers and cached jobs can continue. **Stop batch** cancels remaining work. An in-flight request may still count against quota. Restarting the app clears pending jobs. Already saved verdicts and unexpired results survive.
3. Open **Compare two addresses** for a local side-by-side review. **Redacted comparison report** exports two summaries in selection order. Check all reports before sharing.
4. Reputation charts show up to 30 AbuseIPDB observations in order, spaced by check. The change compares the latest two available values. Under **Settings → Intelligence providers**, choose a stale evidence threshold from 1 to 8,760 hours. The default is 72 hours. Age warnings neither renew the cache nor trigger a lookup.

### Passive and Active OSINT

Select the investigation mode under **Settings → Intelligence providers**. A fresh install starts in **Passive**. Upgrades with existing remote providers keep automatic lookups enabled through **Active OSINT**. Selecting Passive stops new external IP requests and suspends scheduled checks. Local files and saved evidence remain available. Database downloads, backups and HA notifications have separate controls.

**Active OSINT** checks new public failure sources automatically through enabled services. It also enables confirmed external manual checks, external provider tests, ban imports and scheduled rechecks. RDAP and reverse DNS can disclose the public IP to a registry or resolver. Tor and X4BNet use shared lists. ExoneraTor runs only on an explicit dated check or provider test. Neither mode connects to the source host for probing or tracing.

For a manual external check, choose enabled services for one public IP and confirm **Queue selected checks**. The server processes one manual job at a time, allows up to 24 outstanding jobs and rejects duplicate active targets. Leaving the page keeps work running. **Stop remaining checks** prevents later checks. An in-flight request may finish and consume quota. Recent jobs remain visible for up to ten minutes, subject to a 64-job limit. Restarting clears the queue. Manual checks respect cooldowns and never retry automatically.

### Persistent provider cache

SQLite stores up to 8,000 provider and address pairs including selected fields and times. The cache excludes credentials and raw responses. Successful lookups survive restarts for 24 hours by default. Choose 1–24 hours under **Settings → Request limits**. Expand **Shorter cache lifetimes by provider** to set a lower ceiling per service. Leave blank to inherit the global setting. This control excludes local GeoLite2 and the special Tor, X4BNet and ProxyCheck schedules. Tor results expire after one hour. Expired results stop being used immediately and are pruned periodically. Earlier memory-only entries cannot be recovered. Saved event and ban evidence follows its own retention policy.

Manual IP Tools checks update provider usage and the cache without changing incidents, policies or alerts. All lookup paths share rolling budgets and upstream cooldowns. Reserve headroom for other applications using the same account.

### Saved manual verdicts

Confirmed manual checks with a reputation verdict appear in **IP Tools** and **Investigation Centre → Reputation timeline**. Look for **IP Tools · Saved**. A saved verdict also makes a source available for case notes without creating a login event. Local reads, diagnostics, lookup errors, cancelled work without a completed result and location-only lookups add no permanent entry. **Stop remaining checks** keeps any results already saved.

The local SQLite database keeps the address, provider, original observation time, origin and supported numeric or true/false verdicts plus the requested UTC date for ExoneraTor until explicitly cleared. These include abuse confidence, report counts, malicious detections, scanner, Tor, VPN and proxy signals when supplied. No raw provider responses, credentials, hostnames or locations are copied into this history. This history is independent of the request cache and event retention. Repeated observations from the same provider at the same time count once. Manual history does not set the baseline for automated reputation alerts.

**Recover older checks.** Version 2.0.2 did not record which lookup produced a cache entry. If newer unexpired verdicts exist for reviewed bans, **Save cached verdicts for reviewed bans** offers to keep them together. Check the count before confirming. The app labels these entries **Recovered cache**. This skips the test address, previously stored verdicts and entries older than the review. No external request is made. Expired or overwritten cache entries cannot be recovered this way.

**Remove saved verdicts.** In **IP Tools**, open the IP and choose **Manage saved verdicts → Clear saved verdicts for this IP**. Confirm to remove its manual and recovered records permanently. Active cache entries, independent event or ban evidence, notes and existing backups are unaffected. A cached observation may still be visible in IP Tools until expiry. Backups include saved verdicts, so protect them as you would the live database.

## Investigations and simulations

**Investigate IP** uses the selected retained event. Only public addresses are eligible. Local GeoLite2 has priority for location and ASN. Other enabled providers can fill gaps. The action reuses cached results and never attempts to connect to the source. **Refresh latest source intelligence** requests a fresh check for the newest event from that address. Providers can charge for requests.

**Lookup diagnostics** shows the last recorded check for the event. Missing keys, denied access, expired quotas, absent databases, timeouts and empty results are distinct from disabled providers. Review observation times when a check fails. A completely unsuccessful refresh preserves the previous evidence.

The investigation report is generated locally from the source's retained events. It includes the time range, peak risk, triggered rules, evidence and suggested checks. Confidence compares country, city, ASN and network flags from the selected event. A single source or unrelated fields cannot establish agreement. Any conflicting comparable field takes precedence over agreement. This describes consistency, not accuracy. Downloaded reports contain source IPs. Keep them private.

Use **IP Intelligence → Isolated test mode** to preview single, repeated or conflicting results. Simulated map positions and provider data are synthetic. Clear the simulation or leave the page to discard it. No credentials are sent, and the preview cannot trigger alerts, change blocks or affect Home Assistant statistics. For repository tests, set `TEST_MMDB_DIR` to the folder holding the four public MaxMind test fixtures pinned in the validation workflow. The tests use controlled responses for external APIs.

## VPN evidence and scheduled reviews

**Read the assessment.** The Investigation Centre uses the latest observation per provider. The stale threshold defaults to 72 hours. X4BNet ranges age out after one day at most. A range miss is neutral, even in older saved reviews. Explicit positive and negative checks together show **VPN disputed**. Stale and undated results remain visible without deciding the current label.

- **Known VPN exit** requires a current ipapi.is exit observation with a recent last-seen time. A dated observation still cannot prove who used the address or which connection used a VPN.
- **VPN provider infrastructure** covers listed ranges, commercial servers and ipapi.is server attribution. Overlapping infrastructure listings count as one supporting type. Other positive checks can produce **Suspected VPN**. **Insufficient evidence** means there is no current positive signal.
- [ipapi.is](https://ipapi.is/developers.html) exit and server details appear when provided. [ProxyCheck](https://proxycheck.io/api/) detection dates describe general detection activity. Operator services do not prove that every address offers those services. The typed timeline can retain the detection type and observation dates. Older observations with missing fields stay incomplete.
- **Play checks** follows the original observation times, including the recorded ban or latest failure when available. The assessment above the replay stays current. **Network relationships** groups sources by shared ASN, IPv4 /24 or IPv6 /48, country, VPN service, feed, login method or client family. Device guidance compares registered addresses and client families with forwarded failures within 15 minutes of a ban. Verify ownership independently before unbanning.

**Optional server lists.** Choose **Commercial VPN server lists** under Local threat feeds for [ten public operator lists](https://github.com/Joe12387/open-source-vpn-ip-lists). GitHub sees the download request. No investigated IP or ban date is submitted. The same refresh interval, conditional caching and host cooldowns apply in either mode. Each operator uses one file. No copy of the lists ships with Sentinel. Membership history starts on the first validated download. Sentinel uses the last successful snapshot at or before a ban, or the latest failure for a source without a dated ban, within one configured refresh interval. Coverage is limited to the shorter of 90 days and event retention. Data gaps and dates before installation remain unknown. Turning this off stops matching and downloads. Local file caches remain available for reuse.

**Scheduled ban reviews** and **change notifications** start off separately. Select enabled providers under Settings, choose Active mode, select the services again under Scheduled ban reviews, set the daily address budget and save. This authorizes ongoing checks of previously reviewed public addresses still in the HA ban file. Trusted sources and protected networks are skipped. AbuseIPDB, ProxyCheck, ipapi.is and RDAP receive public addresses on a cache miss. Reverse DNS uses the configured resolver. Tor and X4BNet use shared lists. No probes are sent to the source.

1. The scheduler considers one address per monitoring cycle, normally every 45 seconds. High risk defaults to 24 hours for a recent AbuseIPDB score of 75 or higher, a fresh DROP match or IPsum count of at least three. Current VPN disputes default to 48 hours and routine reviews to seven days. Change each interval from 24 to 720 hours. Optional adaptive timing shortens the high and disputed intervals to the evidence freshness threshold when earlier, with a minimum of 24 hours. Routine timing stays unchanged. Existing pinned deadlines still apply.
2. The rolling daily budget defaults to 12 addresses and accepts 1–100. Attempts reserve a slot across restarts. Checks use existing cache entries first and respect per-provider limits and retry windows. A paused provider cannot run. Review times show eligibility and may move when evidence, settings or budgets change. System Health shows due checks, recent outcomes, cache hits and quota use.
3. Automatic observations follow event retention. They never add failed logins, change bans or overwrite original case evidence. Manual verdicts keep their separate retention rules. The Command Center compares the last two available observations per provider and successive feed versions, showing up to 200 differences. Optional change alerts for reviewed bans use the existing channels and quiet hours, omit addresses and are limited to one per five minutes. A first baseline is silent.

## Local threat feeds

1. In live monitoring, open **Settings → Local threat feeds**. Choose the feeds you want and select **Save changes**. All four are optional and disabled on installation and upgrade. They need no credentials. The Home Assistant theme remains the default and Midnight Sentinel is available under Appearance.
2. Automatic refresh checks for due files on startup, after saving settings and about every 45 seconds. Only due files trigger a request. To control downloads yourself, turn off **Automatically refresh selected feeds**, save and use **System Health → Local threat intelligence → Refresh due feeds**. This control respects the same limits. Simulation never downloads feeds.
3. Check each file's status in **System Health**. The default interval is 24 hours. Set a whole number from 24 to 168 hours. Each attempt, including a failed or interrupted request, starts the file's cooldown. Repeated clicks, disabling and re-enabling a feed, and restarts preserve these limits. The app honours Retry-After and exhausted quota headers across files on the same feed host. Separate installations have separate limits.
4. Open **Investigation Centre** and filter **Local feed evidence**. Choose **Feed matches** or **Changed since previous file**. Select a source to see the latest result, dates and changes from the previous distinct file. No ban reimport is needed. In **IP Tools**, run local tools to inspect another public IP.

| Feed | What a match tells you |
| --- | --- |
| [OpenFilters](https://github.com/OpenFilters/internet-scanners) | The address falls in a published internet scanner range. A generic match does not identify an operator. |
| [MISP Warning Lists](https://github.com/MISP/misp-warninglists) | The Censys and Shodan lists add operator names when the address matches. Scanning can be legitimate research. |
| [IPsum](https://github.com/stamparm/ipsum) | The number of contributing lists that include the address. Sentinel marks three or more as elevated. Lists can overlap. |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | The Spamhaus Project lists the network as high risk. Sentinel preserves the publication date and copyright with each file. IPv4 and IPv6 downloads are staggered by at least one hour. In manual mode, return when the second file is eligible. |

**Privacy and caching.** Downloads go to fixed HTTPS paths on GitHub's raw content host and The Spamhaus Project. These hosts see your connection's public IP. Sentinel sends no monitored address, event, home location or API key for a feed download. Feed updates are independent of Active OSINT. Passive mode still permits selected shared file downloads. Turn off all feed selections to stop matching and downloads. Previously saved files and cooldowns remain in the local database. No feed data is bundled.

Each file has a timeout and size limit. Valid files are indexed locally and revalidated with an ETag where available. Empty, malformed or unexpectedly small replacements leave the last valid file in place. A failed refresh or an overdue file marks matches stale. Stale matches do not increase confidence or light up the feed overlays. Matching stops 48 hours after the refresh interval elapses until a valid update arrives. The date shown for a match is the last successful validation time. A change compares the last two distinct files and does not establish exactly when the reputation changed.

**Interpreting results.** Confidence describes the strongest current network label. A named operator or DROP match gives high confidence, a generic scanner range or at least three IPsum listings gives moderate confidence, and fewer IPsum listings give low confidence. Missing or stale evidence leaves confidence unknown. OpenFilters and MISP count as one scanner family. IPsum and DROP count as one risk family. Counts never add up to a probability of abuse. Three or more loaded failures receive a repeated-failure label. A possible device error requires a registered address and a matching client in a forwarded Home Assistant log. Clients can be spoofed and networks shared. Verify the device independently before changing a ban.

**Current intelligence overlays** mark scanner ranges, reported VPNs and proxies, and DROP networks. Clusters show the combined signals from member addresses. Select a marker to inspect the sources. Overlays use current feed matches and available network observations, including saved IP Tools results. During historical replay, these clues do not rewrite the original evidence. Privacy mode hides the overlays. Reduced motion and low resource settings stop their animation. Feed results never create login attempts, issue alerts or change policy.

**Reading the counters.** Local comparisons count applicable usable files per unique public address in the loaded dashboard. Refreshing the page does not accumulate comparisons. Each comparison uses zero per-address requests. File requests persist across restarts. Provider request budgets track actual outbound attempts over rolling windows. The counters since startup show successful fresh checks, cache hits, waits, failures, skipped checks and shared concurrent calls separately. Cache share divides hits by fresh successes plus hits. One check may require multiple outbound requests.

## Intelligence and privacy

Open **Settings → API keys and free plans** in Sentinel for signup and token links. The Home Assistant app configuration shows friendly names for the same option keys. The reverse proxy enforcement key (`proxy_key`) is a locally generated secret for an optional reverse proxy integration. Leave it blank unless setting up that integration. ProxyCheck uses `proxycheck`. The backup passphrase uses `backup_key`.

External lookups are off by default. In Settings enable only providers whose disclosure rules, quotas and licenses you accept. Home Assistant app credential names are shown in parentheses. Enter secrets in app options or server environment only. Restart after changing credentials. No attempted user, endpoint, home coordinates or HA credential is sent to intelligence providers.

| Provider | Configuration and available evidence |
| --- | --- |
| GeoLite2 | Mount licensed GeoLite2-City.mmdb and/or GeoLite2-ASN.mmdb in /share or set GEOLITE_CITY and GEOLITE_ASN. Lookups stay local. See [automatic updates](#automatic-database-updates). |
| AbuseIPDB | ABUSEIPDB_KEY (abuseipdb). Confidence, report count, ISP, usage type and Tor signal. |
| IPinfo | IPINFO_TOKEN (ipinfo). Uses the authenticated legacy JSON endpoint or the optional Plus lookup API. Location, ASN and privacy fields depend on plan access. |
| VirusTotal | VIRUSTOTAL_KEY (virustotal). Malicious engine count, tags and ASN when present. |
| GreyNoise | GREYNOISE_KEY (greynoise). Community classification and network name. |
| X4BNet | Shared IPv4 and IPv6 VPN lists. Local matching. |
| ProxyCheck | Optional PROXYCHECK_KEY (proxycheck). VPN, proxy, Tor, hosting and operator where available. |
| ipapi.is | IPAPI_IS_KEY (ipapi_is). VPN, proxy, Tor, hosting, mobile and operator where available. |
| ExoneraTor | Confirmed public IP and UTC date lookup. Historical relay and exit evidence. |
| Tor | Downloads a bulk exit list from the Tor Project without transmitting individual source addresses. |
| RDAP | Uses IANA bootstrap data and HTTPS registry queries for network registration names. |
| Reverse DNS | Asks the system-configured resolver for PTR records and verifies up to eight names. |

Only public unicast addresses qualify for lookups. Remote queries disclose the address to the selected service except for the Tor and X4BNet lists. No active remote probing or application telemetry is used. Remote results use the [persistent provider cache](#persistent-provider-cache). Local GeoLite2 searches use the active files. Disabling a provider stops new lookups and keeps retained evidence. Location describes an approximate network origin. A provider tag does not prove identity or wrongdoing.

## Review and remove bans

**First import.** In live mode, choose **Review existing bans** on Overview or open **Blocklist**. The app reads the current Home Assistant ban file about every 45 seconds. It accepts only valid IPs. The optional banned_at value records the time Home Assistant banned that address, in UTC unless an offset is specified. Sentinel shows local time and leaves absent or invalid dates unknown. The file cannot reconstruct individual failures, users, counts or successful logins.

1. Enable providers under Settings and save. Choose Active OSINT for external services. **GeoLite2** works offline. Select any additional services for this import explicitly. They receive public IPs, except Tor and X4BNet which download shared lists. Private and reserved entries are skipped.
2. Choose **Import and investigate**. Expand a row to see the latest available evidence, provider status and observation time. Current ownership and reputation can differ from conditions at the time of the ban. Results are stored separately, subject to the configured retention period, and shown only for matching entries in the current file. Repeating a check updates the same record.
3. Use **Stop investigation** to stop new work. An in-flight request can finish and count against its quota. The queue waits for exhausted provider budgets. Use **Estimate requests** before starting for an offline upper estimate and cache counts. A different ban list cancels pending work. With the same list, outstanding checks resume after restart if still eligible. Entries with missing keys or paused providers can be checked again after updating Settings. Imports create no login events or abuse reports. A changed, previously recorded verdict can trigger an optional reputation notification.

**Remove one native ban.** Verify the affected device and repair its stored credentials. Consider whether other people share the IP. Keep a working admin connection and a current backup. On the Blocklist expand the IP and choose **Unban in Home Assistant**. Check both review steps and choose **Record review**. This saves an audit entry and reveals the integration link under Ingress. It cannot change the file. In Home Assistant open **Settings → Devices & services → HA Sentinel → Configure** with companion 1.7.0 or later, select the exact IP, then explicitly confirm the address. The companion checks that the file still matches the version you reviewed before replacing it. It refuses unsupported structures or changed files. Avoid concurrent file edits. It never clears the whole list in one action.

[Restart Home Assistant to apply a native ban removal](https://www.home-assistant.io/integrations/http/#ip-filtering-and-banning). The displayed list follows the file and may change before the ban is released from memory. Without the companion, manually remove only the selected entry and restart Home Assistant. Any separate Sentinel proxy block needs **Blocklist → Unblock → Confirm**. Unbanning does not trust an IP, change detection thresholds or remove incident history.

## Investigation Centre

Inbox counts overlap. A high-priority case can also have conflicting geography or VPN evidence. **Review** excludes legitimate and resolved cases. Select **Organize cases**, choose up to 100 matching sources and apply a pin, tag or reminder. Tags are searchable and limited to 12 per case. Reminders appear in **Due** while the case is retained. Bulk edits update the case history and retention clock. If a selected case changed, the entire edit is rejected. Review the updated cases and select them again.

Unsaved text and status changes stay in memory for up to 100 cases in this dashboard tab. Switching cases or pages restores the draft. Reloading, signing out or closing the tab discards it. Reattach files after navigating away. Save a case to keep its notes. The redacted report excludes notes, tags and attachments.

**Evidence comparison** uses only retained observations at or before the event or ban for its first column. Previous observations are per provider or listing and may have different times. A dash means insufficient data. VPN observations, feed changes, current commercial VPN assessments and historical Tor evidence have different scopes. A matching client or network among other registered devices in loaded logs is a clue only. Confirm the device and fix any outdated password independently before changing a ban.

Choose a retained source or follow **Open case file** from IP Intelligence. **Save case** captures the original retained ban and latest failure evidence available at that moment. Each save appends a timestamped decision. **Legitimate** and **Resolved** require a reason. A conflicting revision is rejected. Refresh before retrying. The related-source view uses shared ASNs or address ranges and cannot establish identity.

A case supports 200 revisions and one plain-text attachment per revision (4 KiB, 600 characters per line, no angle brackets). Never include raw credentials or tokens. **Redacted PDF** downloads a summary containing status, counts, dates and recent decision stages. It omits identifiers, free text, attachments and browser URLs. Review dates and counts before sharing. Case evidence is local to the administrator database, included in encrypted backups and purged after the configured retention period without a case update. Saving a case can preserve its initial snapshot beyond the lifetime of the original event. Registry entries remain until removed.

### Response Centre

Use **Pending** to review failures in descending score order. **High priority** uses the notification threshold. **Group by IP** shows one representative event per source. Turn it off to inspect each attempt or swipe the event panel on a phone. The queue uses the most recent 25,000 monitoring events. The full retained history is available through the case. A failed request alone cannot establish a successful sign-in.

**Investigate** opens the local case. Compare the timestamp and client with your devices and session history. Save a short reason without credentials. **Reviewed** marks the event reviewed and the case investigating. **False positive** resolves the case and dismisses this event. **Legitimate device** marks the case legitimate and dismisses this event. None of these decisions grants access, creates a device entry, changes native bans or deletes a failure. Recent actions use the latest 200 audit records. Open the case for its decision history.

#### Optional temporary proxy blocks

Leave this off unless the reverse proxy already enforces the Sentinel check and you have tested an independent local recovery route. Explicitly protect administrator and proxy addresses including IPv6. The app can see a proxy address in place of your public IP. Validate trusted proxy handling before enabling this feature.

1. Complete the reverse proxy setup in this guide. Enable **Active OSINT** and **AbuseIPDB** in Settings. Confirm that the proxy is checking requests.
2. From a protected administrator network, open **Detection Rules → Response rules** and enable temporary proxy blocks. Save and confirm. Defaults require five distinct failure times in ten minutes, a score of 90 or higher and an AbuseIPDB confidence of at least 90%. The minimum configurable count is three and the minimum event score is 80. Choose 15 minutes or one hour.
3. Only new forwarded Home Assistant failures after activation count. The stream must be connected and the proxy must have checked in within five minutes. The AbuseIPDB result must be younger than the configured cache lifetime, capped at 24 hours. This rule uses existing enrichment and never requests an extra lookup. A VPN flag or feed listing alone cannot trigger it.
4. The rule skips non-public addresses, protected networks, known devices and networks, trusted sources, existing policies, known native bans, resolved or legitimate cases, and recently reviewed failures. Sentinel keeps a digest of visible public administrator addresses for 24 hours when proxy enforcement is configured. The same address cannot receive a second automatic block within 24 hours. The audit log records temporary blocks. Use **Blocklist** to remove one early. Turning off the rule prevents new blocks. Existing blocks expire on schedule.

### Weekly intelligence and connection history

**Reports → Weekly security intelligence** compares rolling seven-day periods. First seen means no earlier retained failure. A recurring address may represent many users. Verdict changes compare the last comparable observations for each address and provider across adjacent weeks. Usage counts provider attempts, including failures. Cache reuse is measured hourly from this release onward. The weekly PDF contains only dates, counts and aggregate categories. It lists up to four leading entries per category. Review even these aggregates before sharing.

Open **System Health → Log forwarding** for subscription uptime since the current start and the latest 12 connection changes. This measures stream connectivity, not completeness of log delivery. **Notifications → Verify forwarding after reconnect** sends a diagnostic warning after recovery, at most once every 15 minutes. Other automations may react to this warning. It does not simulate a failed login. GeoLite2 loads available local files on restart and preserves the daily automatic update deadline. Explicit database checks continue to use provider budgets.

**Investigation Centre → Network relationships** groups loaded sources by IPv4 /24, IPv6 /48, ASN or operator. Client, method and timing provide extra context. Use the numbered nodes or the full selector to inspect a related source. Dated ASN and operator observations follow event retention, including observations from manual checks. Historical changes compare observations from the same provider. Current data is never backdated to a ban. A common network does not identify a common attacker.

The VPN evidence breakdown gives recent observed exits four points, ordinary provider verdicts two and overlapping infrastructure lists one in total. Signals in the older half of the configured freshness window get half weight. Range misses and stale records carry no vote. A two-point lead can indicate a direction while keeping a conflict visible. A possible private tunnel requires hosting and two distinct fresh positive providers outside the inventory family. A named operator, commercial listing, negative vote, proxy, mobile, Tor, relay or corroborated scanner evidence prevents this label. Providers may share underlying data. An unlisted commercial service can resemble a private endpoint. Only your own connection records can corroborate actual use. An explicit residential proxy flag or a named VPN network describes the provider data only.

### Additional network evidence

ProxyCheck context can include provider confidence, address and subnet device estimates, operator services, withdrawal dates and reported login or registration activity. Confidence is provider-specific. The counters describe provider observations and never alter HA failure totals. The saved manual timeline keeps only typed values and an operator-presence flag. An active service listing cannot establish past use. Optional change alerts include changes in recorded ASN or organisation from the same provider. Ownership labels can change because of database corrections.

With X4BNet enabled, the case view compares a reviewed ban or latest failure against an existing snapshot observed at or before the event, less than 24 hours old at that time. Sentinel retains up to 30 previous compressed lists per address family, limited to 90 days or shorter configured retention. Snapshots accumulate on normal list refreshes. Missing historical coverage stays unknown. Opening a case never triggers a list download.

### Historical Tor archives

1. Select a case with a public address and a reviewed ban or retained event at least two UTC days old. Expand **Historical Tor exit archive** and select the UTC date. Reading an existing index stays local.
2. Confirm **Download** to request the corresponding monthly file from [Tor CollecTor](https://collector.torproject.org/archive/exit-lists/). The server sees the month and the connection from your installation. Sentinel sends no investigated IP, exact day or case notes. Like local feeds, this on-demand download is available in Passive mode. To disable downloads, set any CollecTor limit to zero. Background archive downloads are off by default. No automatic fallback to ExoneraTor runs.
3. After indexing, check coverage. A match means the address was observed as an exit on the selected UTC day. A missing match or missing day cannot rule out Tor. The archive cannot identify who connected or establish that a specific request used Tor. [ExoneraTor](https://metrics.torproject.org/exonerator.html) checks relay records within one day either side of the selected date.

Enable **Settings → Historical Tor checks** to process up to six eligible months automatically. High-priority and disputed months take precedence, then recent months. The date selector distinguishes observed exits, no observed match, pending coverage and unavailable history. **Response Centre** shows coverage and up to 100 matching source-days. The scheduler considers reviewed bans and up to 25,000 recent event source-days. It reuses the same month across all dates and sources, including in Passive mode. Failed downloads impose a 24-hour retry delay, with longer provider cooldowns respected. You can still compare an existing index while downloads are paused.

One archive can run at a time. The compressed limit is 32 MiB. Parsing runs in a worker with time, size and record limits. No archive paths are extracted. Sentinel retains up to six monthly indexes for the shorter of event retention or 180 days. An index downloaded during the covered month can be refreshed after one day. Other months can be refreshed after 30 days, subject to retention. Failed downloads leave the prior index intact.

### Devices and watchlists

Use **Add entry** to record a device IP and optional client family, a network CIDR, a watched IP or a watched ASN. Client family matches use the last seven days of loaded failures. Three token or WebSocket failures in that interval prompt a credential check. Compare independent session times under IP Intelligence before acting. Neither a matching address nor geography proves who was using a shared connection.

A watch starts locally with rechecks off. For a previously observed public IP, explicitly select one enabled provider and confirm daily or weekly rechecks. The first run is due after one interval. Rechecks use the same cache, rolling limits and upstream cooldowns as event checks. The queue processes one due entry per sync cycle. Disabled providers and missing evidence pause future requests. Remove the entry to cancel future checks. An in-flight request may complete. ASN watches only match recorded activity. No network scanning occurs.

## Command Center

Update the **HA Sentinel app** through Home Assistant Apps. The companion release keeps the versions aligned. The new views run in the app. Existing HA and Midnight theme choices remain in effect. The Home Assistant theme is the default on new devices.

- **Map and latest sources.** Auto shows attempts over the last 24 hours. With no recent attempts it shows dated public ban reviews when available. Use the source selector to pin either layer. Live counters remain independent. The threat score covers the last hour of unresolved activity. Open incidents and current blocks can predate the selected period.
- **Arrange widgets.** Choose Desktop, Tablet, Mobile or Monitoring wall. Drag a row or use the arrows, choose full width or normal width and hide cards as needed. Each layout is saved on the current device. The wall preset alone does not mask identifiers. Switch on **Wall display** for a public screen. Low resource mode starts Command Center on a flat map and disables rotation and animation.
- **Threat radar.** Up to 80 failures from the past hour are plotted clockwise by age. Higher scores are closer to the centre. The timeline compares the selected rolling period with its predecessor. The feed combines recent events and audit actions.
- **Globe.** Stop the rotation or drag to set the viewing angle. Only the visible hemisphere contributes to its pin count. Flat map includes all geolocated sources. Arcs illustrate approximate origin and the optional configured destination. They do not reconstruct network routes. Ban markers have no attack arcs. Heat intensity reflects record volume. Reduce motion disables rotation, animated zoom and pulses. Replay can still step between records.
- **Recent ban reviews.** Select **Reviewed bans** to see the seven newest distinct IPs by ban time. When more are available, choose **Show all** to expand the list or **Show fewer** to collapse it. Select an IP to open its saved evidence. Wall display keeps the compact, masked list.
- **Wall display.** Cycle between the map, trends and the briefing at 10, 20, 30 or 60 seconds per view. Pause or use the arrows to take control. Exit with Escape or **Exit display**. If the host blocks browser fullscreen, the display fills the app area. Wall display hides source addresses and the home marker, but geography, network labels and counts remain visible. Keep the admin session on a trusted screen.
- **Daily briefing.** Command Center and Reports show failures, new sources, current unresolved alerts, bans and recommended checks. Today runs from local midnight to now. The preceding day comparison covers a complete local day. The selector includes the last six days. First seen means absent from earlier loaded history. The dashboard limit and retention can hide prior activity. The briefing is generated locally when viewed and sends no messages.

### IP investigation workspace

Open **IP Intelligence**, choose a source, or select **Compare device activity** under a reviewed ban. Network intelligence groups the loaded attempts and current reviewed bans by ASN, provider or IPv4 /24 and IPv6 /48 range. Expand a group to choose a source. The ranges are browsing shortcuts and can contain many unrelated subscribers.

**Reputation history.** Open **Investigation Centre**, choose a source and expand **Reputation timeline**. The timeline and **IP Intelligence** use saved checks from the history table, retained attempts and the current ban review. The case timeline also includes any original evidence preserved in that case. Older imports work without a new investigation. A timestamp represents a provider observation or, for older records missing an observation time, the recorded check time. A ban date never substitutes for a check time. A location lookup alone adds no reputation verdict.

**Stored checks.** The history request returns up to 500 recent stored checks per IP. Views also include observations attached to retained events and the current review. Automatic history follows configured retention. [Saved manual verdicts](#saved-manual-verdicts) remain until cleared. Provider tests and opening this view do not create new history.

**Network evidence.** Open a source in Command Center, Investigation Centre, IP Intelligence, Blocklist or historical replay to see the network type and any VPN, proxy, hosting or Tor exit findings stored for that record. Each provider has its own row. **Reported** means the provider flagged the address. **No signal** means it returned an explicit negative. **Unknown in saved evidence** means there was no usable verdict. The findings describe a public address at lookup time. A data center classification or country disagreement cannot establish that someone used a VPN. Viewing these labels makes no provider requests.

**Country conflict.** Select **Country conflicts** in **Investigation Centre** to show sources with conflicting country codes in the current review or latest loaded failure. Open a source to compare provider names, countries and codes. The filter keeps your current case open so you can finish a note. **Attack Map → Historical replay → Explore & compare → Country evidence** filters individual records. **No known conflict** includes records with too little evidence to compare.

Sentinel compares the saved country codes within a single review or event. Providers can update their records at different times. A conflict does not change a score, move a map pin, add a login attempt or trigger a lookup. Ban pins still use GeoLite2 coordinates when available, then IPinfo. A reported country is an estimate of network location and cannot prove who used an IP.

**Device comparison.** Sentinel shows matching Home Assistant warning counts, recognized client names, nearby failures within 15 minutes on either side of the selected event or ban, and prior false-positive cases when available. Compare the address with a session you recognize in **Profile > Security**. Enter its last-used IP and optionally its local timestamp. These inputs stay in the open view and clear on navigation. A matching address and time are clues only. Client names can be generic or spoofed, IPs can be shared, and a last-used time may be much newer than the ban. Sentinel never trusts or unbans an address from a match.

## Historical attack map

Open **Command Center → Investigation brief** to filter recent failures by severity, inspect changes or replay a possible campaign. Groups require at least two different addresses, a shared ASN or prefix, and a similar method, client or current list match in an overlapping hour window. Only dated activity participates. Shared infrastructure can explain these overlaps. No campaign changes trust or enforcement.

In replay, **Activity heat** scales halos by volume and highlights recent activity relative to the selected frame. **Globe tour** starts playback from the first frame with heat and ASN highlighting. Use **Review this source** to open a case. **All history** clears the group filter. Motion follows the browser and device preferences.

Open **Attack Map > Historical replay**. The replay starts with all loaded dates, independent of the Overview period. Choose **Login attempts only** or **HA bans only** to isolate one source. **From** and **Through** include both dates in the browser's local time. **All history** resets both filters.

- Press **Play** to advance in chronological order, skipping idle time. Pause, drag the slider, step one record at a time or restart. Speeds from 0.5x to 8x show each record. **~1 min** groups longer histories into batches for a quick overview. Step through individual records to inspect them.
- The map accumulates locations up to the selected time. A highlighted circle shows the current login attempt and its severity. A purple diamond marks a reviewed Home Assistant ban at its recorded ban time. Select an individual pin or country to jump back to its latest displayed record. **View event** and **View ban** open the underlying details.
- A ban does not establish the time or number of earlier login attempts. Location, network and reputation reflect the saved lookups and may have changed since the ban. Locations are approximate. A public IP alone cannot identify a device.
- The snapshot includes up to the latest 25,000 loaded attempts plus dated reviews for public IPs still on the HA ban list. Review bans under **Blocklist** first. Undated reviews are counted separately. Records without coordinates stay on the timeline without a pin. Saved GeoLite2 coordinates take precedence over saved IPinfo coordinates.
- Incoming records do not move the timeline. Switch to **Event map** and reopen **Historical replay** to reload the snapshot. Playback makes no provider requests and changes no bans, alerts or dashboard counts.

### Explore and compare

Choose **Explore & compare** to filter by country, ASN, network operator or event risk. Bans have a separate unscored category. The left map covers the equally long preceding period. Both maps use the loaded snapshot, so an empty selection may reflect retention or a monitoring gap. Select an active calendar day to narrow playback. **All history** resets dates and filters. **Cinema view** uses browser fullscreen where available, with an in-app fallback.

The last 20 saved replay sessions keep annotations, filters and timestamps in local browser storage. Keep private details out of annotations on shared devices. Removing a session leaves the evidence unchanged. An expired record may no longer be available. Demo and live sessions use separate lists.

### Navigate the timeline

The histogram groups activity by equal time intervals. Bar height uses a square-root scale to keep quieter intervals visible. A diamond marks the first visible record of a loaded incident within the selection. Choose a bar to jump to the first such incident or the first record in the interval. In Globe mode, **Follow replay** centers each located record. Dragging the globe releases the camera.

**Bookmark** stores up to 80 local positions in this browser, separately for demo and live data. Each stores a timestamp and event ID or a same-time ban position. No IPs or provider responses are saved in bookmarks. Only positions matching the selected history appear. Remove a bookmark with the star or clear the app's browser data to remove all local preferences. Recheck the selected source when multiple bans share a timestamp and the underlying list changes.

### Inspect a map cluster

A numbered marker counts distinct IPs within a cluster. Repeated attempts from one IP increase the record count only. The ring shows the most recent visible record for each IP, colored by severity or purple for a ban. The mapped IP total counts each address once across the map. The same IP may have different saved locations over time.

1. Select a number on Overview, Event map or Historical replay. Keyboard users can focus a marker and press Enter or Space. Playback pauses while the map zooms. The list keeps the original group together as pins separate.
2. Search for an address, city, country, network name or ASN. Hover or focus a row to highlight its pin. IPs with the same coordinates remain together, including at maximum zoom.
3. Open an IP's latest displayed login attempt or its saved ban review. In historical replay, **Show on timeline** returns to that IP's last displayed record. Masking hides addresses and disables detail buttons.
4. Close the list to return to the previous view. **Recenter map** returns to the world view. **Reduce motion** in Settings or the device's reduced motion preference disables the zoom animation.

## Test a provider

Choose Active OSINT for external provider tests.

1. In live mode, configure any required key in **Settings → Apps → HA Sentinel → Configuration** and restart the app. For example, create a key on the [AbuseIPDB API keys page](https://www.abuseipdb.com/account/api/keys) and enter it in the `abuseipdb` field. Keep credentials out of screenshots, chat and repository files.
2. Open **Sentinel → Settings → Intelligence providers**. Check the provider and save. Only enable services you want to use for future event lookups. Save any limit changes before testing. A paused service cannot make requests.
3. Select **Test Provider** beside the service. The result appears on its row with elapsed server time. Check **Request limits** for actual usage. Tests use the same saved budgets, caches and server cooldowns as event lookups.

| Service | What the test does |
| --- | --- |
| GeoLite2 | Reads City and ASN separately on this device. A readable file can have no matching record. |
| IPinfo, AbuseIPDB, VirusTotal, GreyNoise, ProxyCheck, ipapi.is | Requests information about the fixed public resolver address `8.8.8.8`. AbuseIPDB uses the check endpoint only. |
| Reverse DNS | Asks for PTR records and verifies up to eight names using the configured resolver. |
| RDAP | Uses the same address. The initial registry discovery and lookup each count as a request. |
| X4BNet | Checks the test address against the shared IPv4 VPN list. |
| ExoneraTor | Checks Tor’s public relay example 86.59.21.38 on 2010-01-01 UTC. An unexpected negative is flagged. |
| Tor | Checks the address against the exit list, downloading the list only when needed. |
| MaxMind | Requires configured daily updates. Checks access to the City download with a HEAD request. It does not download or replace files. Use **Check databases** for updates. |

**Checked** means a lookup returned usable data. Repeat a successful remote lookup to verify **Cached**. A cache hit does not contact the service or revalidate credentials. Cached lookups last up to 24 hours (one hour for Tor) and survive restarts. The MaxMind access check uses a request each time. **Access denied** means the service refused access. Check the key and plan. **No match** means there was no usable record. **Rate limited** shows when to retry if known. A failed request can still count toward the provider budget.

Tests do not use saved event addresses, submit reports, create or update events, trigger alerts, change blocking rules or affect monitoring statistics and Home Assistant snapshots. Only service health, request accounting, caches and operational diagnostics can change. Demo mode makes no provider calls.

## Provider request budgets

Under **Settings → Request limits**, choose each provider and save limits at or below the displayed ceilings. Use **Reset** and save to return to defaults. Resetting settings never erases usage. Any zero pauses new requests for that service. All enabled providers share the same controls for automatic events, investigations and forced refreshes. A manual refresh can bypass a cached result but cannot bypass a limit. Counters include failures. Cached reads and local GeoLite2 lookups make no new requests.

| Service | Minute | 24 hours | 7 days | 31 days |
| --- | ---: | ---: | ---: | ---: |
| IPinfo | 10 | 100 | 500 | 1,000 |
| AbuseIPDB | 10 | 1,000 | 7,000 | 31,000 |
| VirusTotal | 4 | 500 | 3,500 | 15,500 |
| GreyNoise | 1 | 5 | 30 | 120 |
| ProxyCheck | 5 | 100 | 700 | 3,100 |
| ipapi.is | 5 | 100 | 700 | 3,100 |
| X4BNet | 2 | 4 | 28 | 124 |
| ExoneraTor | 1 | 24 | 168 | 744 |
| CollecTor archives | 1 | 3 | 9 | 18 |
| Tor exit list | 1 | 24 | 168 | 744 |
| RDAP | 5 | 500 | 3,500 | 15,500 |
| Reverse DNS | 20 | 1,000 | 7,000 | 31,000 |
| MaxMind updates | 4 | 8 | 40 | 160 |

These are Sentinel defaults for one installation. Set lower values as appropriate for your plan and any usage from other applications. Check the [VirusTotal public API](https://docs.virustotal.com/reference/public-vs-premium-api), [AbuseIPDB check endpoint](https://docs.abuseipdb.com/api/v2), [GreyNoise Community API](https://docs.greynoise.io/docs/using-the-greynoise-community-api), [IPinfo plan](https://ipinfo.io/developers) and [MaxMind download policy](https://support.maxmind.com/knowledge-base/articles/download-and-update-maxmind-databases) before enabling them. Some services bill overages or restrict commercial use. GreyNoise shares usage with its web interface. RDAP counts the IANA bootstrap request and the registry query separately. MaxMind counts a file check or download with its storage redirect as one operation. A full City and ASN update needs four operations.

Windows roll continuously. The first exhausted budget stops new requests, with no deferred burst. The status shows the next eligible time. Sentinel honors Retry-After dates or seconds, and exhausted quota headers with reset times. A 429 or an ipapi.is 403 without a usable reset pauses the service for 24 hours, or seven days for GreyNoise. Only service names, request times and cooldowns are saved for rate accounting. Other clients' usage cannot be detected in advance.

## Detection, sensors and alerts

Each failed request is one event. The 10-minute count includes that attempt. Rules add points to a base of 10 and cap the total at 100. The highest-weight matching rule supplies the displayed classification. The malicious IP rule accepts either the configured abuse confidence level or at least two malicious engine verdicts. Password spraying needs distinct supplied usernames. Invalid endpoint detection requires explicit forwarder evidence. Rule names are hypotheses. Scores of 30, 60 and 80 start medium, high and critical. The current score is the highest unreviewed, undismissed, untrusted score in the past hour.

Open **Notifications** to enable persistent notifications, a mobile service such as `mobile_app_your_phone` without the notify prefix, event publishing or state updates. Alerts share a five-minute per-source cooldown. An automation can listen for this trigger and inspect `trigger.event.data.ip`, `score`, `classification` and `event_id`.

```yaml
triggers:
  - trigger: event
    event_type: ha_sentinel_alert
```

Every 45 seconds, when enabled, Sentinel writes these states through the REST API.

| Entity | Meaning |
| --- | --- |
| sensor.ha_sentinel_failed_logins | Retained attempt count |
| sensor.ha_sentinel_unique_ips | Retained unique addresses |
| sensor.ha_sentinel_threat_score | Highest active score |
| sensor.ha_sentinel_blocked_ips | Unique native and Sentinel policies marked blocked |
| sensor.ha_sentinel_last_attack | Timestamp of the most recent failure |
| binary_sensor.ha_sentinel_active_attack | Active score meets the alert threshold |

These are REST state-machine entries. They are republished after HA restarts while Sentinel is active. They have no entity-registry configuration or automatic availability tracking and may become stale when publishing stops. Check Settings for delivery errors and confirm the six values in Developer Tools.

## Retention and audit

The dashboard refreshes every six seconds. The selected period affects attempts, unique sources, map, timeline and rankings. Daily counts use a rolling 24 hours. Blocked IPs show current policies. The feed shows the latest record per source. The dashboard and searchable history load the latest 25,000 records. A warning appears if this limit is reached. The affected charts and period comparisons then describe that subset. The Reports retained totals, sensor counts, full archive and per-source drill-down use the database. Event map playback uses the selected interval and recorded attempts. [Historical replay](#historical-attack-map) has its own date filters and includes reviewed bans.

Retention defaults to 90 days. Lowering it permanently removes older events, notes and audit entries. Policies survive event expiration. Reports shows the latest 200 administrative audit entries. JSON exports and the full NDJSON archive may contain sensitive network information. Protect them accordingly. Do not put credentials in notes. The database is local SQLite with WAL. Use encrypted host storage and protected backups. For a cold backup stop the service and copy the entire data directory including any journal files. Restore into an empty data directory with correct ownership and restart. Audit records are local and are not tamper-proof against a host administrator.

## Interface references

The adapter follows the [HA HTTP ban implementation](https://github.com/home-assistant/core/blob/dev/homeassistant/components/http/ban.py), [System Log event documentation](https://www.home-assistant.io/integrations/system_log/), [Supervisor Ingress checks](https://github.com/home-assistant/supervisor/blob/main/supervisor/api/ingress.py), [app communication](https://developers.home-assistant.io/docs/apps/communication/), [WebSocket API](https://developers.home-assistant.io/docs/api/websocket/) and [REST API](https://developers.home-assistant.io/docs/api/rest/). Recheck these interfaces when upgrading HA. Validate against your installed versions in a controlled environment before relying on monitoring or enforcement.

## HACS companion

Add https://github.com/skstussy/ha-sentinel as an Integration in HACS, download it, restart Core and add HA Sentinel from Devices & services. Alternatively extract the Companion archive into the HA configuration directory. The integration automatically registers its JavaScript resource. Reload any open dashboard after installation. The companion receives aggregate `ha_sentinel_snapshot` events only in live mode with the **HACS companion snapshots** toggle enabled. Enabling it supersedes legacy REST sensor publishing. If upgrading from REST-only publishing, switch it off, restart HA and then set up the integration to avoid duplicate entity IDs.

The six base entities above are joined by eight sensors with the `sensor.ha_sentinel_` prefix and four indicators with the `binary_sensor.ha_sentinel_` prefix.

| Sensors | Meaning |
| --- | --- |
| security_health | Configuration checks and recent successful operations, independent of threat level |
| attacks_today, attacks_this_week | Since server midnight and rolling seven days |
| top_country, last_attack_country | Leading reported country over seven days and latest country |
| active_incidents | Open or investigating groups |
| repeat_offenders, monitored_sources | Sources with three or more events and all distinct sources in seven days |

The indicators are `brute_force_detected`, `new_country_detected`, `monitoring_online` and `critical_threat`. The first two cover unreviewed, untrusted-source alerts in the last hour. The last is on for scores of 80 or higher. After 120 seconds without a snapshot, the next 30-second check sets monitoring offline and marks the remaining entities unavailable. A server that cannot reach Home Assistant cannot deliver its own offline alert. Automate on monitoring_online turning off for independent detection.

Add a manual Lovelace card using the following YAML. The other available types end in map, threat, events, countries, health and incidents. Existing dashboards must keep the default sensor IDs or set a matching prefix on the card. Aggregate cards contain no usernames, IPs, incident notes or home coordinates. The map displays coarse country averages from the ten leading networks by country. Locations and event summaries may be visible to HA users with access to these entities.

```yaml
type: custom:ha-sentinel-overview
title: Home security
```

## Incidents, profiles and activity

Sentinel groups failures by IP with a maximum gap of 30 minutes. Three failures or a score of at least 60 qualify a group. The list displays the latest 1,000 qualifying groups. A resolved or false-positive group marks its events reviewed or dismissed. A new failure after closure starts a separate group. Reopening does not undo the individual reviews. The last 100 status updates are kept while the group has retained events. The assignee is a free-text label and grants no permission. IP comparisons use the latest record per source. Manual intelligence refresh rechecks enabled providers for the latest source event and may consume quota. Cache statistics reset on restart. Request budgets survive restarts. Upstream billing and quota resets must be checked with the provider.

The health score awards 30 for a connected stream, 20 for observed HA delivery since startup, 10 each for enabled rules, alert routing, protected networks, a recent encrypted backup and a recent proxy check. This checklist cannot verify coverage of the entire house. Click the score for current recommendations. The Activity Log combines selected operational transitions with the last 200 administrative audit entries.

## Notification actions and schedules

Enter the path to the authenticated Sentinel dashboard or its HTTPS URL under Notifications to add Investigate, Dismiss and Request block buttons. The path must support query parameters on the same-origin parent page or app. Verify links on the receiving device. The URI includes only a local event ID and requested operation. Each action opens the app. Dismiss and block require administrator confirmation. Mobile alerts hide the IP by default. Disabling redaction can expose addresses on lock screens. HA persistent notifications and automation event payloads can still contain addresses.

Quiet hours use the server clock and can span midnight. Escalation lets a critical alert supersede a lower alert during cooldown and bypass quiet hours. Automation events are independent of mobile quiet hours. Daily and weekly summaries are sent on the first eligible check and then at 24-hour or seven-day intervals. Connection loss and block expiry notifications are optional. Dashboard privacy settings affect screen rendering only. They do not redact stored records, notifications or downloaded files.

New alert options are off by default. Watch matches and first-seen countries or ASNs in retained history can notify below the regular score threshold. Grouped nonurgent deliveries combine alerts over roughly one to two minutes. Automation events remain individual. Reputation alerts compare successive stored verdicts and have a five-minute cooldown per provider. A generic **Send delivery test** requires confirmation, uses saved destinations, bypasses quiet hours and creates no login events. The summary chart uses 12 equal intervals.

## System health

**Providers** shows successful and failed checks in hourly buckets grouped into seven 24-hour periods. Empty bars mean no recorded checks. Saved cache hits are separate. The dashboard shows usage, error guidance and the most recent success where available. Provider-level failure counters persist across restarts. Three successive failed checks start a 15-minute pause. Further failures double it up to six hours. A successful lookup resets the streak. Longer quota and provider waits still apply. Missing credentials, passive lookups and cache hits do not trigger outage protection.

ExoneraTor has a 12-second timeout. A Tor database problem, inconclusive result, timeout or unexpected page format stays unknown. Verify the service with the public provider test after the cooldown. A valid result is cached by IP and date. Tor can still be unavailable upstream.

**Verify forwarding** writes one uniquely labelled diagnostic warning through Home Assistant and listens for that marker for 15 seconds. It requires a subscribed stream and is limited to once per minute. It may trigger your log automations. No failed login or ban is generated. If it times out, check `system_log.fire_event` and filters on the diagnostic logger. A marker verifies delivery of that warning only.

**Run maintenance** requires confirmation. Back up first. It applies existing retention rules and SQLite optimization. Reusable pages may remain allocated. It preserves saved manual verdicts. The storage estimate excludes backups and temporary logs.

Check the monitoring app version and the companion's most recent version signal. The companion responds to a valid snapshot with a local version event. After two minutes without a response the version is unconfirmed. Stream status and last forwarded failure since startup are separate. Silence alone cannot verify forwarding. Provider remaining budgets are local estimates. The 31-day projection uses the last seven days of calls and cannot measure another application's usage of the same key.

## Encrypted backup and recovery

Supply a separate, randomly generated `BACKUP_KEY` (app option `backup_key`) of at least 24 characters. Keep an independent offline copy of the key. Live mode creates a local encrypted SQLite snapshot at startup and every 24 hours, keeping seven snapshots under data/backups. Manual backups count towards this limit. Protect the data folder. The original database remains unencrypted and the temporary SQLite snapshot exists briefly on local disk during backup. Copy encrypted files off the server for disaster recovery.

To recover, stop the service and preserve a copy of the existing data folder. On a trusted machine running Node 24, supply BACKUP_KEY to the process through the environment, then run `node vault.mjs path/to/file.sentinel restored.db` from the sentinel directory. The tool verifies AES-256-GCM authentication before creating a new file, refuses to overwrite an existing file and checks SQLite integrity. Use the resulting file as sentinel.db in an empty data directory. Do not reuse old WAL files. Verify ownership, retention, protected networks, providers and policies before reconnecting the proxy. A backup contains the policies and configuration from its creation date.

## Upgrades and rollback

Stop the app and back up the full data directory before upgrading. Version 1.5 adds incident and scheduling tables on first live startup. Verify the Activity Log, stream status, HA sensor updates and an independently known source before enabling enforcement. To roll back, stop Sentinel, restore the previous image or code and its matching database backup, then recheck network policies. Do not install old code over a migrated database without a matching backup.
