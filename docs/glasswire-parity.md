# GlassWire 4.x parity analysis

First-hand walkthrough of GlassWire PREMIUM (4.x, Qt) on the reference
machine (2026-12-09) plus its documentation. Goal: reach feature parity
within one month of the user's remaining subscription.

## GlassWire feature catalog (as observed)

### Tabs: Traffic Monitor | GlassWire Protect | Log Analysis | Network Scanner | Hardware Resources

### 1. Traffic Monitor (view modes: graph / world map / list)
- Stacked down/up traffic graph over a timeline; alert **shields drawn on
  the graph** at event points; timeline ruler with red event dots.
- World-map view with per-country traffic arcs (same data as our Map page).
- List view: per-app table for the range.
- **Filter panel**: per-app download+upload totals over the selected range
  (ZCode 65.8 MB ↓ / 65.7 MB ↑ …), "Apps" and "WAN & LAN" tabs; selecting an
  app filters the graph.
- **WAN vs LAN traffic split** (bottom bars: WAN 2.1 GB, LAN 242 MB).
- Down/Up total gauges; range picker (3h/24h/…); "Live Connections" toggle;
  zoom controls.

### 2. GlassWire Protect (firewall)
- Master firewall toggle + **Firewall Mode** ("Click To Block"; ask/block
  modes exist).
- **Firewall Profiles** ("Create New Profile").
- Per-app table: per-app **Blocked/Allowed dropdown chips**, In/Out
  connection counts, Version, resolved **Hosts** ("+37 more"), **VirusTotal
  score column (0/94)**, **per-app traffic sparklines**.
- Search + filter.
- Settings: **Firewall Rule Cleanup** — clear rules for uninstalled apps
  after 30 days / inactive apps after 30 days.

### 3. Log Analysis (events)
- Day-grouped feed, unread dots, "Mark all as read", search, "Important"
  filter, "All Time" range.
- Event taxonomy (from Settings → Log Analysis, each toggleable, with
  desktop-notification and "alerts level" per type):
  1. Network Scanner
  2. First network activity (country flags on hosts)
  3. System file monitor
  4. Device list monitor
  5. Application info monitor (**app version changed**)
  6. **While you were away** (digest after absence)
  7. **ARP spoofing detection**
  8. **RDP detection**
  9. **Proxy settings monitor**
  10. **DNS server settings monitor**
  11. Internet access monitor
  12. Remote GlassWire connection
  13. **Suspicious hosts monitor**

### 4. Network Scanner (Things)
- Device table: type icon, name, description (vendor/model), location,
  system (Windows/ChromeOS), IP, MAC, last seen, first seen.
- Adapter selector, Scan now, last-scanner-run date, search, **Auto-scan
  (30 min)**, options menu.
- Settings: auto-scan interval, **thread-count slider** (fewer = more
  accurate), **Used Protocols: DHCP / SNMP / mDNS / SSDP** — the source of
  its rich device names/types.

### 5. Hardware Resources
- CPU usage over time with per-app breakdown (documented; not captured).

### Main menu
Hide GlassWire, **Show Mini Viewer**, Management Console, Upgrade Plan,
Language, Themes, Settings, **Snooze (notifications off, 24 h)**,
**Incognito**, Mobile, Help, About, Exit.

### Settings sections
General (idle mode, run on startup, **send alerts to Windows Event Log**,
admin password request, DNS nslookup toggle, auto-updates, bandwidth units,
clear history), Appearance, Log Analysis, GlassWire Protect (rule cleanup),
Network Scanner, **Data Plan** (machine-wide quota: period Day/Week/Month,
GB amount, traffic type, **exclude local network traffic**), **VirusTotal**
(manual + automatic analysis of every app with network activity, API key),
**Remote Access** (listening port 7010, port range 7000-8000, encrypted,
"Remote access state: Not allowed", clients online), Server List, Account.

## DimControl parity matrix

| GlassWire feature | DimControl today | Verdict |
|---|---|---|
| Traffic graph (down/up over time) | History chart has net.rx/net.tx as separate metrics | Partial |
| Alert shields on the graph | — | Gap |
| World map | Map page (ETW session only) | Partial |
| Per-app traffic totals + graph filter | Traffic page (persisted per-minute, estimate + exact) | **Done** |
| WAN vs LAN traffic split | Traffic page Exact mode (ETW rows classified RFC1918/ULA/link-local vs routed) | **Done** (while ETW session runs) |
| Per-app firewall block/allow, persistent | Firewall page (WFP, 4 ALE layers) | **Done** |
| Firewall ask mode | — | Gap (notification with quick block) |
| Firewall profiles | — | Gap |
| VirusTotal reputation column + events | Authenticode verdict only | Gap |
| Per-app traffic sparkline in firewall table | — (Process page has CPU sparklines) | Gap |
| In/Out connection counts in firewall table | — (joinable from netstat) | Gap |
| Firewall rule cleanup (uninstalled/inactive) | Manual remove only | Gap |
| Day-grouped events feed | Events page | **Done** |
| First network activity | new-connection | **Done** |
| Device list monitor | new-device | **Done** |
| Application info monitor (version change) | app-version-change (persisted baseline, catches updates while closed) | **Done** |
| System file monitor | hosts-file changes only | Partial |
| ARP spoofing detection | arp-spoof (gateway IP→MAC diff between Things scans, critical) | **Done** |
| RDP detection | rdp (established :3389 sessions, deduped per host) | **Done** |
| Proxy settings monitor | proxy-change (WinINET registry state diff) | **Done** |
| DNS server settings monitor | dns-change (per-adapter server state diff) | **Done** |
| Internet access monitor | connection alerts overlap | Partial |
| While you were away digest | Events-page banner (events since last visit) | **Done** |
| Suspicious hosts monitor | — | Gap (heuristic; low priority) |
| Data Plan (machine quota, period, excl. LAN) | per-app daily quota only | Partial |
| Things device list | Things page | **Done** |
| Device fingerprinting (DHCP/SNMP/mDNS/SSDP) | reverse DNS only | Gap |
| Auto-scan + interval | LAN settings | **Done** |
| Hardware Resources (CPU per app) | Processes page (live) | Partial |
| Snooze notifications 24 h | pause monitoring (full pause) | Partial |
| Remote access / mobile / mini viewer / themes | Phase 3 / future | Out of parity scope |
| Send alerts to Windows Event Log | — | Gap (small) |

## Parity plan (ordered, ~4 weeks)

**Week 1 — traffic attribution core (the flagship gap)**
1. Persist per-app traffic over time (ETW session when active + IO-counter
   estimates otherwise) into SQLite; Traffic page: stacked down/up graph
   with per-app filter and WAN/LAN split (private-range classification).
2. Firewall event feed (already queued): WFP blocked-connection events in
   the Events stream + Firewall page activity.

**Week 2 — security monitors (engine + Events)** — shipped
3. ✅ Application info monitor: alert when a seen app's file version changes
   (exes→version baseline persisted in `app_versions`; the watcher polls
   first-seen paths and re-checks the cache round-robin from a dedicated
   thread, so a hung file/FFI read never stalls the sampler).
4. ✅ Proxy + DNS settings monitors (WinINET registry state + per-adapter
   DNS servers, canonicalized and diffed with a 60 s per-monitor cooldown).
5. ✅ RDP detection (established local :3389 TCP sessions, deduped per
   remote host).
6. ✅ ARP spoofing detection (gateway IP→MAC diff between Things scans,
   Critical).
7. ✅ While-you-were-away digest (Events-page banner counting events since
   the last visit; marker stored in the meta kv table).
8. ✅ (bonus, week-1 remainder) Traffic WAN/LAN split: exact ETW rows
   classified per remote host and persisted with a `scope` column;
   Estimate/Exact switch on the Traffic page.

**Week 3 — enrichment**
8. VirusTotal reputation: opt-in API key, hash-only lookups (no uploads),
   column on Firewall page + "VirusTotal scan result" events.
9. mDNS + SSDP fingerprinting for Things (device names + types like
   "Asus RT-AX53U", "Google Home Mini").
10. Firewall profiles + rule cleanup + per-app sparklines/in-out counts.
11. Data Plan: machine-wide quota (period + traffic type + exclude LAN).

**Week 4 — ship**
12. Installer + GitHub release/tag (`npm run tauri build`) — already queued.
13. Snooze notifications, event shields on the History graph, misc polish
    (Windows Event Log export as a bonus).

Temp driver stays LAST (user-ordered), beyond the parity window.
Remote access/mobile remain Phase 3 (different product axis).
