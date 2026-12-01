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

- [ ] **App Firewall** — per-app allow/block rules using **user-mode Windows
      Filtering Platform** (`FwpmEngineOpen0` + ALE-layer filters keyed by
      `FWPM_CONDITION_ALE_APP_ID_PATH`, the same approach as simplewall).
      No kernel driver required; MIT-compatible licensing.
- [ ] **CPU priority controls** — set priority class per process; "priority
      pinning" re-applies on launch using a process-creation watcher
      (WMI `Win32_ProcessStartTrace` or ETW).
- [ ] **Application whitelist** — alert/notify when an unknown exe starts.
- [ ] Per-process network throughput via ETW (`Microsoft-Windows-Kernel-Network`).
- [ ] IPv6 connection tables.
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

## Non-goals

- Bundling a vulnerable/unsigned kernel driver in the default build.
- Any cloud component, account system, or telemetry.
- Platforms other than Windows (the core crates are portable, but there are no
  Linux/macOS backends planned right now).
