# DimControl

An open-source Windows monitoring suite, written in Rust — a free, privacy-respecting
alternative to [AppControl](https://www.appcontrol.com/).

**We make software, not data brokers.** DimControl runs entirely on your machine:
no accounts, no telemetry, no cloud.

![status](https://img.shields.io/badge/platform-Windows-blue) ![license](https://img.shields.io/badge/license-MIT-green) ![lang](https://img.shields.io/badge/lang-Rust-orange)

![DimControl overview](docs/screenshot.png)

## Features (v1 — monitoring)

- **Live monitoring** — CPU (overall + per-core usage & clocks), memory & commit
  charge, per-volume disk capacity, system-wide disk throughput, network rates
- **Processes** — sortable live process table with per-process CPU, memory, disk
  I/O, TCP/UDP connections (IPv4 + IPv6), Authenticode signature badges
  (embedded *and* catalog-signed binaries) and the publisher from each
  executable's version resource; end task from the UI
- **GPU** — NVIDIA via NVML (utilization, VRAM, temperature); any vendor via
  Windows GPU-engine performance counters + DXGI adapter info
- **Temperatures** — via WMI thermal zones where your firmware exposes them;
  NVIDIA GPUs via NVML
- **Battery & power** — charge, AC state, time remaining
- **Performance history** — minute aggregates in a local SQLite database,
  30-day retention by default, interactive charts
- **Alerts** — first-ever outbound connection per app, startup item changes
  (registry + folders), hosts-file modifications, temperature thresholds,
  sustained CPU/memory load — with Windows toast notifications
- **System tray** — live CPU/RAM tooltip, pause monitoring, close-to-tray,
  start minimized, launch on startup
- **Pause mode** — suspends sampling, history writes and alerts

Everything beyond this list (app firewall, priority controls, remote
multi-PC, AI integration) is on the roadmap — see [ROADMAP.md](ROADMAP.md).

## Building

Requirements: Windows 10+, Rust (stable, MSVC), Node.js ≥ 18, VS Build Tools
with the C++ workload.

```sh
# frontend deps
cd app/ui && npm install

# run in dev (starts Vite + the native shell)
npm run tauri dev

# production build + NSIS installer
npm run tauri build
```

> **Note:** a *debug* binary (`target/debug/dimcontrol.exe`) expects the Vite
> dev server on `localhost:5173` — launching it standalone shows
> "connection refused". Run it through `npm run tauri dev`, or use the
> *release* build (`target/release/dimcontrol.exe`), which embeds the UI.

Run library tests:

```sh
cargo test --workspace
```

## Architecture

```
crates/
  dc-core      serde domain types, settings, metrics catalog (shared with the UI over IPC)
  dc-collect   collectors: sysinfo, NVML, DXGI, PDH, WMI, netstat + the sampler loop
  dc-store     SQLite history + event storage (rusqlite, WAL)
  dc-alerts    alert engine (connections, startup, hosts file, temps, sustained load)
app/
  src-tauri    Tauri 2 shell: tray, IPC commands, event bridge, notifications
  ui           Svelte 5 + uPlot frontend (has a mock backend for browser-only dev)
scripts/       icon generator (no image deps)
```

The sampler ticks once per interval, produces a `Tick` (system snapshot +
process table), fans it out to the UI over a watch channel, aggregates
per-minute history into SQLite, and feeds the alert engine. Collectors
degrade gracefully: a machine without NVML just shows GPU data from Windows
counters, one without WMI thermal zones shows no temperature charts.

## Privacy & data

- All history stays in `%APPDATA%/app.dimcontrol.desktop/history.db` on your disk.
- No network calls are made by DimControl itself (it only *observes* your apps).
- MIT licensed — fork it, audit it, ship it.

## Resource usage

Measured on a reference desktop (~1000 processes, 1 s sampling interval):

- **CPU** — the sampler alternates light ticks (system-wide counters, ~1 s)
  and heavy ticks (full process table, ~2 s). Both run in the low-tens of
  milliseconds; wintrust signature verification is off-thread and budgeted, so
  it can never stall monitoring. The `tick_timing` test enforces the budget.
- **Disk writes** — history is minute aggregates (~15 rows/min) committed as
  a single SQLite transaction per minute in WAL mode: roughly 2–3 MB/day,
  ~60–90 MB per 30-day retention window including indexes. The daily prune
  is one bulk DELETE. SSD endurance impact is negligible.
- **Network** — DimControl makes no connections of its own; `processes`
  emit only to the local UI every 2 s (connection lists omitted when empty).

## Known limitations (v1)

- Full CPU package temperatures need a kernel driver (WinRing0-style), which
  Windows Defender flags as a vulnerable driver. DimControl v1 deliberately
  avoids that trade-off; see ROADMAP for the planned approach.
- Per-process network rates are estimates from IO-counter deltas (combined
  directions; includes some non-network device I/O). Exact per-direction
  accounting is planned via ETW in phase 2.

## License

[MIT](LICENSE) © 2026 DimControl contributors
