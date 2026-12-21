# 2.2.0

- Investigation Centre adds an Intelligence tab with network registration, a DNS and event timeline, client families and a local report review.
- Reverse DNS verifies up to eight PTR names and caches missing records. RDAP reads public organisation details and designated abuse contacts. Both providers are optional in scheduled reviews. Existing provider limits and selections are preserved.
- Optional successful sign-in correlation uses an authenticated forwarder. Optional AbuseIPDB reporting requires local evidence, preview and individual approval. Both features start off.
- Back up first. Update the monitoring app and HACS companion separately. Restart Home Assistant after updating the companion.

# 2.1.0

- Explore Campaign Intelligence from the sidebar or Command Center. Compare related networks across days, select sources in the interactive graph and replay dated activity. Phone layouts support swiping. Privacy mode hides group details.
- Compare VPN observations over 7, 30 or 90 days. Private tunnel candidates need multiple current signals. Provider disagreement stays visible. Review additional ProxyCheck context, ownership changes and historical X4BNet coverage as snapshots accumulate.
- Read an investigation brief before acting. Optional browser summaries use only counts and flags with a ready local model. Home Assistant remains the default theme and Midnight Sentinel remains selectable.
- Estimate ban imports locally, set shorter provider cache lifetimes and optionally adapt review intervals to freshness. Pending IP Tools batches and ban reviews resume after restart when eligible. Historical Tor checks prioritise high-risk and disputed months. Existing quotas, cooldowns and service selections remain in effect.

Back up first. Update the monitoring app under Settings → Apps and the companion separately in HACS. Restart Home Assistant after the companion update. Verify both versions under System Health.

# 2.0.9

- Review new failures in Response Centre. Group by address, investigate individual events and record decisions without granting access. Optional temporary proxy blocks require explicit confirmation, protected networks and repeated failures with strong current evidence.
- Explore linked sources and dated network changes in Investigation Centre. VPN assessments weigh freshness, detection method and overlapping infrastructure lists. Conflicts remain visible.
- Compare weekly intelligence and download a redacted PDF. Command Center adds a threat gauge, and the map, timelines and provider views add motion with reduced-motion support. Home Assistant remains the default theme. Midnight Sentinel remains selectable.
- Read both Tor archive filename formats. Optional background downloads share monthly indexes, quotas and cooldowns. ExoneraTor remains manual. GeoLite2 keeps its daily schedule across restarts.
- Inspect stream uptime and reconnect history in System Health. Optionally verify forwarding on recovery.

Back up first. Update the app under Settings → Apps and the companion in HACS. Restart Home Assistant for the companion. Confirm both versions in System Health. New automation is off by default.

# 2.0.8

- ExoneraTor tests a public relay example with a 12-second timeout. Database errors, incomplete answers and timeouts stay unknown. Optional Tor CollecTor monthly archives enable local exit comparisons without sending the investigated address.
- Providers shows seven days of outcomes, cache reuse, quotas, response times and recovery guidance. Repeated service failures pause requests across restarts. Scheduled reviews show recent outcomes and overlapping VPN disputes.
- Organize cases with pins, tags, reminders and bulk selection. Compare historical and recent evidence, review possible device connections and keep draft text when moving between cases in the same tab.
- Explore severity, recent changes and possible campaigns in Command Center. Historical replay adds activity heat, globe tours and direct case links. Home Assistant remains the default theme, with Midnight Sentinel selectable and reduced motion supported.
- System Health adds a forwarding diagnostic without a failed login, storage details and confirmed retention maintenance. Recent app and companion version mismatches appear across the dashboard.

Back up first. Update the monitoring app under Settings → Apps and the companion separately in HACS. Restart Home Assistant for the companion and confirm both versions in System Health. No new credentials are required. Archive downloads require confirmation.

# 2.0.7

- Follow a Basic or Advanced setup guide, search contextual help and open plain-language explanations. The dashboard adds responsive case cards, progress indicators and motion that respects reduced motion and low-resource settings.
- Search and page through case files, sort by risk, compare two sources and review local evidence for possible device matches. The checklist never grants access or changes bans.
- Compare saved evidence with current review signals on the historical map. Highlight a shared ASN, select a country and replay changes to provider assessments and local listings. Listing history starts when observed.
- Preview cache reuse and estimated requests before bulk investigations, scheduled reviews and provider tests. Test enabled providers without adding login events. Check quota gauges, timing, cache reuse, file download history and recent batch outcomes in System Health.
- Pause, resume or request scheduled reviews within existing limits. Overdue jobs gain priority, and expired evidence no longer pushes an existing deadline further away. Interrupted manual batches remain visible after restart.

Back up before updating. Update the app in Settings → Apps and the companion in HACS. Restart Home Assistant for the companion and check both versions in System Health. Home Assistant remains the default theme with Midnight Sentinel selectable. Existing provider settings remain in place.

# 2.0.6

- Compare recent VPN exits, server infrastructure, suspected VPNs and disputed results separately from abuse confidence. A missing X4BNet range now counts as unknown. See ipapi.is detection types and ProxyCheck activity dates when supplied.
- Add optional local matching against ten commercial VPN server lists. Historical comparisons use validated snapshots from before the recorded ban or latest failure, with gaps shown explicitly.
- Open VPN disputes and changed observations from Command Center. Replay provider checks, explore shared network and client attributes, and review device evidence before lifting a ban. The dashboard adds an animated evidence radar, globe trails, hourly activity and quota gauges.
- Schedule optional reviews of previously investigated HA bans with configurable intervals, a rolling daily address budget, cache reuse, provider cooldowns and quiet-hour-aware change notifications. These features never change access or login statistics.

Back up before updating. Update the monitoring app under Settings → Apps and the companion in HACS, then restart Home Assistant for the companion. Verify both versions in System Health. New downloads, scheduling and change alerts start off. Home Assistant remains the default theme and Midnight Sentinel stays selectable.

# 2.0.5

- Add four optional keyless feeds for local matching. OpenFilters and MISP identify scanner ranges, IPsum shows list counts and Spamhaus DROP flags high-risk networks.
- Check coverage, file updates, cache use and request limits in System Health. Persistent cooldowns cover automatic and manual downloads, failures and restarts.
- Compare current and previous files in Investigation Centre and IP Tools. Review scanner names, confidence, repeated failures and possible device errors without changing bans, scores or event history.
- Toggle animated scanner, VPN, proxy and high-risk indicators on the map and in replay. Privacy, low resource and reduced motion settings are respected.
- Find friendly app configuration labels, credential help and free plan links in Settings. Provider cache statistics now separate successful checks, waits and failures.

Back up Sentinel, update the app and HACS companion separately and restart Home Assistant for the companion. All new feeds start off. In live monitoring open **Settings → Local threat feeds**. DROP downloads are at least one hour apart. [Setup, privacy and limits](https://github.com/skstussy/ha-sentinel/blob/v2.0.5/sentinel/DOCS.md#local-threat-feeds). No new Home Assistant permissions are required.

# 2.0.4

- Check IPv4 and IPv6 addresses locally against shared X4BNet VPN ranges. Optionally add ProxyCheck and ipapi.is for VPN, proxy, Tor and service names.
- Expand anonymity summaries in Command Center, Investigation Centre and historical replay. Compare explicit provider votes and inspect saved IP Tools checks separately from the original evidence.
- Use ExoneraTor in IP Tools for a retained event or ban date. Confirm each historical lookup. Historical relay and exit permission results stay separate from the current Tor list.
- Adjust rolling budgets and cache lifetimes in Settings. Test Provider and manual, automatic and queued checks share quotas, caches and upstream cooldowns.

Back up Sentinel first. Update the app and HACS companion separately, restart Home Assistant for the companion and verify System Health. All four providers start disabled. See the [setup and privacy guide](https://github.com/skstussy/ha-sentinel/blob/v2.0.4/sentinel/DOCS.md#network-privacy). No new Home Assistant permissions are needed.

# 2.0.3

- Confirmed manual reputation checks now appear in IP Tools and Investigation Centre, including for addresses without retained login events. Local verdicts survive cache expiry, restarts and routine retention until cleared per address.
- Save still-cached verdicts for previously reviewed bans without another lookup. The timeline identifies recovered observations separately and counts repeated cache hits once.
- Compare VPN, proxy, residential proxy, hosting, relay and Tor evidence in **IP Tools → Network privacy**. Optional local MaxMind Anonymous IP and Anonymous Plus files and an opt-in IPinfo Plus mode extend coverage. Missing signals remain unknown.
- Queue up to 24 retained public sources, reuse the shared request cache and wait for provider budgets automatically. Cancel remaining work from the queue.
- Inspect reputation trends, configurable stale evidence warnings, shared infrastructure and mobile device clues. Compare two sources locally and export a redacted report.

Back up Sentinel. Update the app in **Settings → Apps** and the companion in HACS, then restart Home Assistant. Verify both versions in **System Health**. Use **IP Tools → Save cached verdicts for reviewed bans** before older cached results expire. Optional privacy databases require separate access. No new Home Assistant permissions are required.

# 2.0.2

- Open **IP Tools** for IPv4 and IPv6 classification, ASN and subnet relationships, saved provider evidence, HA log correlation, device labels, reputation timelines and a redacted JSON report.
- Choose **Passive** for local evidence or **Active OSINT** for automatic provider checks on new public events. New installations start in Passive. Existing remote provider selections retain automatic checks. Neither mode probes source hosts.
- Queue and cancel confirmed manual checks without creating incidents. Daily and weekly watches, tests and lookups share provider budgets and cooldowns. The cache survives restarts and supports a configurable 1–24 hour lifetime. Tor uses one hour.
- Review VPN, proxy, hosting and Tor signals alongside country conflicts. Filter historical replay by network signal. Missing verdicts remain unknown.

Back up Sentinel before updating. Update the app under **Settings → Apps**, update the companion in HACS and restart Home Assistant. Review **Settings → Intelligence providers** and verify both versions in **System Health**. No new permissions are required.

# 2.0.1

- Fixed empty reputation timelines for previously investigated bans. Case files combine saved reviews, retained events, original case evidence and stored checks. A cached result counts once per provider and observation time, including zero scores.
- Added **Country conflict** indicators and provider comparisons to Command Center, Investigation Centre, IP Intelligence, ban reviews and historical replay. Filter cases or replay records to find disagreements.
- Opening these views uses existing local evidence. No reimport, provider refresh or new permissions are needed. Map positions, scores and failure counts stay unchanged.

Back up Sentinel, update the app under **Settings → Apps**, then update the companion in HACS and restart Home Assistant. Check both versions in **System Health** after the next snapshot.

# 2.0.0

- Expand **Recent ban reviews** to see every dated, reviewed source. Inspect a source beside the map, filter by country, compare time windows and save a Command Center layout for each screen.
- Open **Investigation Centre** for case files, device and network labels, watchlists, text attachments, decision history and redacted PDF summaries. A guided review leaves native unban confirmation with the HA administrator.
- Explore historical activity with calendar intensity, side-by-side maps, network and risk filters, annotated sessions and cinema playback.
- Check app and companion compatibility, local database freshness, stream delivery, backup status, cache use and rolling request budgets under **System Health**.
- Mobile alerts hide IP addresses by default. First-seen, watchlist and reputation alerts, grouped notifications and scheduled provider checks are opt-in. Home Assistant remains the default theme. Midnight Sentinel remains selectable.

Back up Sentinel before updating. Update the app in **Settings → Apps** and the companion in HACS. Restart Home Assistant after updating the integration. With companion snapshots enabled, allow two minutes for the version signal. Older companions cannot report their version. No new credentials or permissions are required.

# 1.9.0

- Monitor the live command center, switch to a rotating wall display and review local daily briefings. Home Assistant remains the default theme, with Midnight Sentinel selectable.
- Count distinct IPs per cluster, zoom into the group and inspect separate addresses even when coordinates coincide.
- Follow historical records on the rotating globe, explore heat intensity, select incident markers and bookmark timeline positions.
- Examine retained provider verdicts, group activity by network and compare HA failure evidence with known session details. Matches never authorize an unblock.
- Update the app for these features. No new credentials, provider requests or companion permissions are required.

# 1.8.0

- Replay recorded login attempts and dated Home Assistant ban reviews on the attack map. Purple diamonds mark bans at their original ban times.
- Filter by date or source, step through records, adjust playback speed or watch a one-minute overview. Open the selected event or ban to review the saved evidence.
- Replay uses the existing local data without spending provider quota or changing statistics. Update the Sentinel app to use it. The companion has no functional changes.

# 1.7.0

- Investigate existing Home Assistant bans with optional external checks and separate evidence, including the ban timestamp when available.
- Remove a single verified native ban through the companion configuration flow. Restart Home Assistant to apply it.

- Test each enabled intelligence provider from Settings without a failed login or changes to incident statistics.
- See response time, cache hits, access failures and retry times. Tests share existing request limits and cooldowns.
- Check local City and ASN reads separately and verify managed MaxMind access without replacing files.

# 1.6.0

- Configure per-service limits, see usage and respect server cooldowns across restarts.
- Check GeoLite2 City and ASN files independently and opt into daily MaxMind updates.
- Investigate retained public addresses and see provider diagnostics, conflicting evidence and location accuracy.
- Generate local investigation reports with suggested checks and download a private JSON summary.
- Preview geographic test scenarios in the browser without affecting statistics or alerts.
- Include the test archive and restore controls from 1.5.1. No external providers or automatic downloads are enabled by an upgrade.

# 1.5.1

- Archive an individual test from a documentation IP and restore it from Activity Log. Archived tests no longer count toward monitoring totals, snapshots or reports.
- Explain why Sentinel skips IP lookups for non-public addresses. Test addresses no longer satisfy the real warning health check.

# 1.5.0

- Follow Home Assistant appearance by default and remember Midnight, Carbon, OLED or Light per device.
- Add a customizable dashboard, global search, fullscreen monitoring, activity log and redesigned icon.
- Investigate grouped incidents, compare sources, check provider freshness and print reports.
- Explore an interactive globe, country drill-downs, heat, day and night, labels and playback speed.
- Add the HACS companion, 18 entities, seven cards and actionable notification links.
- Add privacy controls, protected networks, health checks and encrypted backups.

# 1.0.0

Initial release with an isolated preview, Home Assistant log subscription, offline maps, manual proxy policies, per-event scoring and export.
