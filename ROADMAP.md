# Roadmap

DimControl tracks the AppControl tier structure, but everything is free and
open source.

## Phase 1 — Monitoring (v1, this release)

- [x] Live CPU / memory / disks / network monitoring
- [x] Process table with connections + end task
- [x] GPU telemetry (NVML + PDH fallback)
- [x] Temperatures (WMI thermal zones / NVML)
- [x] Battery & power
- [x] 30-day history (SQLite, minute aggregates)
- [x] Alerts + toast notifications
- [x] Tray monitors, pause mode, autostart, close-to-tray

## Phase 2 — App controls (AppControl "Pro" parity)

- [x] **App Firewall** — per-app internet blocking using **user-mode Windows
      Filtering Platform** (persistent block filters on the four ALE layers,
      keyed by `FWPM_CONDITION_ALE_APP_ID`, simplewall's approach). Applied
      through a small elevated helper (`dimcontrol-firewall-helper.exe`,
      one UAC prompt per apply); the app itself stays non-elevated and
      Run-key autostart keeps working. Blocks survive reboots without a
      background service.
- [x] **CPU priority controls** — set the priority class per process from the
      Processes page (read + write via `GetPriorityClass`/`SetPriorityClass`);
      "priority pinning" rules re-apply automatically every 2 s by polling
      (no admin-only process-start watcher needed), so new launches of a
      pinned executable get the pinned class within seconds.
- [x] **Startup whitelist** — new autostart items alert as "Unknown startup
      item" unless the executable is on the user-managed whitelist
      (Settings → Startup whitelist, with a "trust all current items"
      seeder; Events page offers a one-click Whitelist button). Whitelisted
      additions stay Info-level.
- [x] **Execution whitelist** — alert when an executable not seen before
      starts running. The baseline (persisted `seen_apps` table) is seeded
      silently from everything running on first launch, so only genuinely
      new executables alert; alerts are Info-level "First run detected"
      with a per-tick flood cap. Toggle: Settings → Alerts → First runs.
- [x] Per-process network throughput via ETW (`Microsoft-Windows-Kernel-Network`)
      — the elevated helper runs a real-time ETW session (ferrisetw consumer)
      aggregating exact sent/received bytes per pid and per remote host into a
      snapshot the app polls. Usage page: Start/Stop (one UAC prompt per
      session), per-app totals with host breakdown; the Processes Net column
      shows authoritative ↓/↑ rates while the session is active and
      IO-counter estimates otherwise.
- [x] IPv6 connection tables (TCP + UDP owner tables, `[::]:port` formatting).
- [ ] Full CPU package temperatures — requires a signed kernel driver; planned
      as an **opt-in** component (downloaded separately, not bundled) to keep
      the core AV-clean.

## Phase 3 — Pro+ parity

- [ ] **DimControl Connect** — headless `dc-agent` binary exposing the same
      collectors over an authenticated protocol; monitor up to N machines from
      one dashboard, online/offline notifications.
- [ ] **MCP server** — expose monitoring data to AI assistants via an MCP
      server (`rmcp` crate): "what spiked my CPU yesterday?" becomes answerable.
- [ ] Widgets for external screens.
- [ ] Browser-extension alerts.

## GlassWire parity (one-month push, docs/glasswire-parity.md)

GlassWire PREMIUM 4.x was walked end-to-end on the reference machine and a
complete feature catalog + gap matrix lives in `docs/glasswire-parity.md`.
What DimControl already covers: persistent per-app firewall (WFP), day-grouped
events, first-network-activity + new-device + first-run alerts, Things with
auto-scan, bandwidth hog/quota alerts. The ordered parity plan:

- [x] **Week 1 — per-app traffic history** (persist ETW/IO-counter bytes over
      time; Traffic page: graph, per-app filter, top-apps table) and the
      **firewall event feed** (WFP blocked connections in Events — shipped as
      blocked-attempt detection via SYN_SENT rows + rule-change events).
      The Traffic **WAN/LAN split** shipped with week 2: while the elevated
      ETW session runs, a poller diffs its per-pid/per-host snapshot every
      15 s, classifies each remote host (RFC1918/link-local/loopback/ULA →
      LAN, routed → WAN), and persists exact `lan`/`wan` scope rows — the
      Traffic page's Estimate/Exact switch draws the two curves and keeps
      the split after the session ends.
- [x] **Week 2 — security monitors**: application version-change alert
      (persisted exe→version baseline, so updates installed while closed
      alert on the next sweep), proxy settings monitor (WinINET registry),
      DNS settings monitor (per-adapter servers via GetAdaptersAddresses),
      RDP detection (established local-port-3389 sessions, deduped per
      remote host), ARP spoofing detection (gateway IP→MAC diff between
      Things scans, critical severity), and the while-you-were-away digest
      (Events-page banner counting events since the last visit). All
      toggleable in Settings; the sweep runs on its own thread so a hung
      FFI call can never stall the sampler loop.
- [x] **Week 3 — enrichment**: VirusTotal hash reputation (opt-in key,
      hash-only; rate-limited auto lookups of network-active executables,
      cached verdicts + reputation column and flagged-file events),
      mDNS/SSDP device fingerprinting for Things (friendly names like
      "Tower"/"Living Room TV", multicast probes of the local net only),
      firewall rule cleanup (uninstalled detection + one-UAC cleanup) +
      per-app 60-minute traffic sparklines + live in/out connection counts
      (firewall profiles deferred to week 4 — needs a default-deny posture
      design), and the machine-wide Data Plan quota (Day/Week/Month period,
      optional exclude-LAN via the ETW session's exact split).
- [x] **Week 4 — ship**: installer (NSIS via `npm run tauri build`) +
      GitHub release, notification snooze (tray 1h/8h/24h — desktop toasts
      only, events keep flowing), alert shields on the History graph
      (severity-colored markers at event times), Windows Event Log export
      (Application log "DimControl" source; message-formatting entry
      registered through one UAC prompt via the helper), firewall
      profiles (named blocked-set snapshots, apply = replace + one-UAC
      reconcile), and **firewall ask-mode** (post-release): a brand-new
      executable using the network raises an Allow/Block prompt (live
      in-app cards + Events-page buttons); "Allow" persists an allow-list
      entry, "Block" applies a WFP rule (one UAC); off restores the
      default allow posture. Includes the durable first-run baseline fix
      (restarts no longer re-alert the running population).

## Earlier GlassWire-inspired work (done)

- [x] **Per-app bandwidth** — two tiers: an always-on IO-counter estimate
      (combined directions, no admin) and exact per-direction accounting via
      the elevated ETW session (`Microsoft-Windows-Kernel-Network`) when the
      user starts it from the Usage page.
- [x] **Usage table** — GlassWire's app × host data-usage matrix, backed by
      the same ETW session (session-lifetime totals; persistent usage history
      is the Week 1 item above).
- [x] **Things** — LAN device inventory: periodic ARP-table scans (passive
      reads plus a UDP-triggered sweep of the adapter's /24 — the kernel ARPs
      for on-link hosts even though nothing listens on the probe port, so no
      traffic is sent to the hosts and no admin is needed), reverse-DNS
      hostnames, MAC-vendor names via the IEEE OUI registry (opt-in ~2 MB
      download) with a small built-in fallback, "new device joined" alerts
      (first scan adopts silently), and This PC / Router / new badges.
- [x] **Bandwidth-hog alerts** — per-app sustained-rate and daily-quota
      thresholds in the alert engine, fed by the always-on IO-counter
      estimate (combined directions). Hog: one Warning when an app stays
      above the rate threshold for the sustained window, re-arming when the
      rate drops; quota: once per app per UTC day, resetting at midnight.
      Both configurable in Settings → Alerts (rate MB/s, window seconds,
      quota GB, 0 disables). Estimator caveat: traffic that Windows handles
      via kernel-mode TLS (schannel TLS 1.3 offload) can land in another
      process's IO counters — the exact per-app numbers from the ETW
      session remain the authoritative source.
- [ ] **Firewall event feed** — blocked connections surface in the Events
      stream (WFP filter observations), not just manual block/unblock.
      (Folded into the Week 1 parity item above.)

## Non-goals

- Bundling a vulnerable/unsigned kernel driver in the default build.
- Any cloud component, account system, or telemetry.
- Platforms other than Windows (the core crates are portable, but there are no
  Linux/macOS backends planned right now).
