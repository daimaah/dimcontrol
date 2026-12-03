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
- [ ] Per-process network throughput via ETW (`Microsoft-Windows-Kernel-Network`)
      — an IO-counter-based per-app *estimate* already ships (see the
      GlassWire-inspired section); ETW adds exact per-direction accounting.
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

## GlassWire-inspired additions

GlassWire overlaps DimControl in several places (per-app firewall = App
Firewall, new-host alerts = connection alerts, remote monitoring = the planned
DimControl Connect); its distinctive extras are network *accounting* and LAN
*inventory*:

- [x] **Per-app bandwidth** — estimated network bytes/sec per process via
      `IO_COUNTERS` "Other bytes" deltas (no admin rights, no driver). It
      cannot split upload/download or exclude non-network device I/O; precise
      per-app, per-direction accounting stays planned via an elevated ETW
      session (`Microsoft-Windows-Kernel-Network`).
- [ ] **Usage table** — GlassWire's app × host data-usage matrix, backed by
      the same ETW session (per-connection byte counters).
- [ ] **Things** — LAN device inventory: periodic ARP sweep + reverse DNS +
      MAC-vendor (OUI) lookup, "new device joined" alerts, offline detection.
- [ ] **Bandwidth-hog alerts** — per-app sustained-rate and daily-quota
      thresholds in the alert engine.
- [ ] **Firewall event feed** — blocked connections surface in the Events
      stream (WFP filter observations), not just manual block/unblock.

## Non-goals

- Bundling a vulnerable/unsigned kernel driver in the default build.
- Any cloud component, account system, or telemetry.
- Platforms other than Windows (the core crates are portable, but there are no
  Linux/macOS backends planned right now).
