# UI Reference — AppControl field notes

Observed from the installed AppControl (Flutter desktop app) on 2026-12-01 via
screen capture. Four tabs: **Monitor / Apps / Customize / Events**, single
compact window (854×960), bottom tab bar. Notes below map each observed
pattern to what DimControl does today and what we should adopt.

## Monitor tab (main view)

- **Resource pills row** at the top: `CPU 61% · Memory 58% · Disk 0% ·
  GPU 0% · GPU 1 16% · Net 37.6 KB/s · [+]` — clicking a pill switches the
  big chart below; `[+]` adds more metrics.
  - *DimControl today*: stat cards with sparklines (similar data, no
    chart-switching). **Adopt**: make the Overview cards clickable to open
    that metric's History chart pre-filtered.
- **One dominant chart** with a right-side % axis and a
  **temperature strip** overlaid at its bottom edge (dual-axis red line,
  59 °C).
  - **Adopt**: overlay a temperature line on the CPU chart (secondary axis).
- **Timeline brush / minimap**: below the chart, a mini overview of the same
  window with a draggable selection rectangle (20.40.23–20.45.23) plus a
  range preset ("5 minutes ▾").
  - **Adopt**: uPlot supports this natively — add a minimap under the History
    chart with a draggable range selector.
- **Per-application grouping**: processes are aggregated by application, not
  by PID. Each group shows: icon, app name, **×N instance count** (Node.js
  ×104, ZCode ×42, vivaldi ×40), **publisher name** (OpenJS Foundation,
  Microsoft Windows…), a per-group expand chevron, an **inline sparkline**
  of the group's CPU history, and the big % number on the right.
  - *DimControl today*: per-PID table only. **Adopt (highest value)**:
    group-by-application mode with ×N counts, expandable to the instance
    list, and an inline sparkline per group.
- **Signature badges**: amber `Unsigned` chip on apps without a signature
  (also applied to *us* — DimControl shows up as Unsigned in their UI).
  - **Adopt**: WinVerifyTrust signature check per app path, cached; amber
    badge in the process list and in events.
- **Per-app status icons** (globe = has network, mic, location pin).
- **Search + "Sort by: CPU Activity ▾"** (sortable by other metrics too).
  - *DimControl*: search ✓, sort by clicking headers — add explicit sort
    dropdown (CPU/Memory/Name).

## Apps tab (app catalog)

- Full-width search, filter chips (`Activities ▾`, `Disabled`,
  `View ▾`).
- **Publisher-grouped collapsible catalog** of every known application
  (publisher sections like ".NET", "ASUSTeK COMPUTER INC."), each app with
  an action chip (context menu) and a detail arrow.
- **"Unsigned" group pinned at the top** — security-first ordering.
  - **Adopt**: our Firewall page lists running apps; add a catalog mode that
    groups by publisher with an Unsigned group on top, and per-app action
    menus (Block/Allow live here too).

## Customize tab (alert configuration)

- Sub-tabs: Desktop Alerts / Monitors / App Controls / Themes / Tray Icons.
- **Drag-to-configure alerts**: event-type chips are dragged between two
  groups — "Show Alerts" and "Don't Show Alerts" — with an Alert Exclusions
  link. Chip types include: Camera Access, Service Change, Unsigned App
  Launch, Critical Temperature, Hosts File Changes, Network Connection, New
  Browser Extension, New Startup App, App Updated, Location Tracking, Mic
  Access, New App Launch, New Suspicious App.
  - *DimControl today*: checkbox list in Settings. **Adopt**: same event set
    as toggle chips (drag optional), not a settings form.
  - **Note**: several of their alert types are PRO-gated (Critical
    Temperature, Hosts File Changes, Network Connection, New Startup App) —
    all of those are **free in DimControl already**.

## Events tab

- Filter chips: `All Events ▾`, `Apps ▾`, `Publishers ▾`, `Unread Only`,
  and `Mark all as read` — plus full-width search.
- **Day grouping** ("Today" header) and per-row: time, app icon, app name +
  publisher, signature badge, and the **event type on the right**
  ("App Updated", "Location Accessed", "New App Launched").
- *DimControl today*: ack/unack, unacked-only filter, mark-all ✓, time +
  severity + kind chip. **Adopt**: day grouping, unread-only ✓ (have),
  app/publisher filters, and event-type column styling.

## Form factor

AppControl is a compact always-on window with a bottom tab bar; DimControl
is a full dashboard with a sidebar. No need to copy the form factor — the
sidebar scales better for our page count — but the **density patterns**
(grouping, sparklines, brush, pills) are all portable.
