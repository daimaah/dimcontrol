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
| Firewall ask mode | ask-block events + live Allow/Block prompt cards + Events-page buttons (Block = one UAC) | **Done** |
| Firewall profiles | — | Gap (deferred — default-deny posture design) |
| VirusTotal reputation column + events | vt_verdicts cache + Reputation column + flagged-file events (opt-in key, hash-only) | **Done** |
| Per-app traffic sparkline in firewall table | 60-minute estimate sparkline per rule | **Done** |
| In/Out connection counts in firewall table | live established counts split by LAN/routed scope | **Done** |
| Firewall rule cleanup (uninstalled/inactive) | uninstalled detection + one-UAC bulk cleanup; inactive-30d via last_active stamps | **Done** |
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
| Data Plan (machine quota, period, excl. LAN) | machine-wide quota, Day/Week/Month, exclude-LAN via ETW split | **Done** |
| Things device list | Things page | **Done** |
| Device fingerprinting (DHCP/SNMP/mDNS/SSDP) | mDNS + SSDP (friendly names, local-net multicast only); DHCP/SNMP future | Partial |
| Auto-scan + interval | LAN settings | **Done** |
| Hardware Resources (CPU per app) | Processes page (live) | Partial |
| Snooze notifications 24 h | tray snooze 1h/8h/24h (toasts only; monitoring continues) | **Done** |
| Alert shields on the graph | History chart severity dots at event times | **Done** |
| Send alerts to Windows Event Log | Application/"DimControl" source + helper-registered formatting | **Done** |
| Firewall profiles | named blocked-set snapshots with one-UAC apply | **Done** |
| Remote access / mobile / mini viewer / themes | Phase 3 / future | Out of parity scope |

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

**Week 3 — enrichment** — shipped
8. ✅ VirusTotal reputation: opt-in API key (Settings), hash-only lookups of
   network-active executables via a rate-limited app-layer monitor
   (~2/min, ≤400/day, results cached in `vt_verdicts` keyed by SHA-256),
   Reputation column on the Firewall page, Warning/Critical events when
   engines flag a running file.
9. ✅ mDNS + SSDP fingerprinting for Things: hand-rolled RFC 1035 parser
   (with compression-pointer support) + M-SEARCH discovery, device
   description XML fetch restricted to private addresses, names merged
   per-IP (device friendlyName beats SSDP SERVER beats mDNS label).
10. ✅ Rule cleanup (uninstalled detection + bulk removal through one UAC
   prompt; `last_active_ms` stamped by a 10-minute toucher) + per-app
   60-minute traffic sparklines + live in/out connection counts split by
   LAN/routed scope. Firewall profiles deferred to week 4.
11. ✅ Data Plan: machine-wide quota (Day/Week/Month UTC periods) over the
   always-on estimate in a dedicated app-layer monitor; optional
   exclude-LAN subtracts the exact LAN bytes the ETW session records.
10. Firewall profiles + rule cleanup + per-app sparklines/in-out counts.
11. Data Plan: machine-wide quota (period + traffic type + exclude LAN).

**Week 4 — ship** — shipped
12. ✅ Installer (NSIS via the Tauri bundler) + GitHub release/tag.
13. ✅ Snooze notifications (tray 1h/8h/24h/off — desktop toasts only;
    events keep being recorded, emitted and persisted; state survives
    restarts via the meta table). ✅ Alert shields on the History graph
    (severity-colored dots at event times, toggleable, events_range
    query). ✅ Windows Event Log export (Application/"DimControl" source,
    severity-mapped; message-formatting entry registered through one UAC
    prompt via the helper's --register-event-source mode so Event Viewer
    renders entries verbatim). ✅ Firewall profiles (named blocked-set
    snapshots in firewall_profiles(+names) tables, save/apply/delete;
    apply replaces the current rules and reconciles through one UAC
    elevation).

Temp driver stays LAST (user-ordered), beyond the parity window.
Remote access/mobile remain Phase 3 (different product axis).
