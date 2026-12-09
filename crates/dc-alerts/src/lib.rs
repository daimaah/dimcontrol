//! Alert engine: consumes each sampler tick and emits [`AlertEvent`]s.
//!
//! Rules (each toggleable in settings):
//! - first-ever outbound connection per app + remote host
//! - startup item add/remove (registry Run keys + startup folders)
//! - hosts file content change
//! - temperature thresholds (with per-sensor cooldown)
//! - sustained high CPU / memory

mod hosts;
pub mod startup;

use dc_core::{AlertEvent, AlertKind, ProcessInfo, Proto, Settings, Severity, Snapshot};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{mpsc, Arc, RwLock};

const CONNECTION_SEEN_CAP: usize = 50_000;
const TEMP_COOLDOWN_MS: i64 = 10 * 60_000;
const RESOURCE_COOLDOWN_MS: i64 = 15 * 60_000;
const HOSTS_ALERT_COOLDOWN_MS: i64 = 30_000;
const STARTUP_SCAN_EVERY_TICKS: u64 = 15;
/// dt between bandwidth checks is clamped to this (a pause or laptop sleep
/// must not mass-credit hours of "transfer" to whatever runs next).
const BANDWIDTH_DT_CAP_MS: i64 = 15_000;
/// Remote Desktop port (inbound sessions on it are alerted).
const RDP_PORT: u16 = 3389;
/// Minimum gap between two alerts of the same settings monitor, so a
/// flapping read (e.g. a PAC URL toggling) can't spam the feed.
const STATE_CHANGE_COOLDOWN_MS: i64 = 60_000;

/// Which settings monitor a state string belongs to.
#[derive(Debug, Clone, Copy)]
enum SecMonitor {
    Proxy,
    Dns,
}

/// Readings from the Windows-backed security collectors (dc-collect), passed
/// in by the sampler. The engine owns baselines, dedup and cooldowns; these
/// are just raw comparable states and pre-computed version changes.
#[derive(Debug, Default)]
pub struct SecurityReadings {
    /// Canonical proxy state string, or None when not polled this tick or
    /// the read failed.
    pub proxy: Option<String>,
    /// Canonical per-adapter DNS state string, same None semantics.
    pub dns: Option<String>,
    /// Detected application version changes (old/new both known, differing).
    pub version_changes: Vec<(String, String, String)>,
}

pub struct AlertEngine {
    settings: Arc<RwLock<Settings>>,
    /// Lowercased executable paths the user has approved. Startup items whose
    /// extracted exe is NOT here alert as "unknown".
    whitelist: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables seen running before (persisted first-run
    /// baseline), shared with the app layer which loads/saves it.
    seen_apps: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables blocked by the app firewall, shared with the
    /// app layer (updated on every rule apply/remove). While an app is
    /// blocked, its visible connect attempts surface in the event feed.
    blocked_apps: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables allowed through a firewall ask prompt —
    /// they never trigger asks again (firewall ask-mode).
    ask_allowed: Arc<RwLock<HashSet<String>>>,
    hosts_rx: Option<mpsc::Receiver<(u64, i64)>>,
    _watcher: Option<notify::RecommendedWatcher>,
    seen_conns: HashSet<(String, String)>,
    conns_baseline_done: bool,
    seen_apps_done: bool,
    /// (blocked ident, remote host) attempts already reported.
    blocked_seen: HashSet<(String, String)>,
    startup_baseline: HashSet<String>,
    startup_done: bool,
    hosts_hash: u64,
    hosts_last_alert_ms: i64,
    temp_cooldowns: HashMap<String, i64>,
    cpu_hist: VecDeque<(i64, f32)>,
    mem_hist: VecDeque<(i64, f32)>,
    cpu_alert_until_ms: i64,
    mem_alert_until_ms: i64,
    /// Apps currently breaching the hog threshold: ident -> (breach start,
    /// last alert). Entries are removed when the rate drops back below.
    hog_tracks: HashMap<String, (i64, i64)>,
    /// Per-app estimated bytes transferred during the current UTC day.
    quota_today: HashMap<String, u64>,
    /// UTC day index the quota map belongs to; rollover clears it.
    quota_day: i64,
    quota_alerted: HashSet<String>,
    last_bw_check_ms: Option<i64>,
    /// First observation of the proxy state adopts silently; later
    /// differences alert.
    proxy_baseline: Option<String>,
    proxy_last_alert_ms: i64,
    /// Same for per-adapter DNS servers.
    dns_baseline: Option<String>,
    dns_last_alert_ms: i64,
    /// Remote hosts with an established RDP session already reported.
    rdp_seen: HashSet<String>,
    /// Apps already asked about this session (firewall ask-mode).
    ask_seen: HashSet<String>,
    /// Ask-mode baseline: executables already known when the engine was
    /// constructed (loaded from the persisted first-run store). Apps that
    /// appear afterwards ask on their first network activity; the first-run
    /// rule recording an app must never race the ask away, so this is a
    /// private snapshot rather than a live seen_apps read.
    ask_baseline: HashSet<String>,
    /// Readings for THIS tick, set by the sampler via [`Self::set_security`].
    /// Taken (not borrowed) inside check so the rule methods can mutate.
    security: SecurityReadings,
    tick: u64,
}

impl AlertEngine {
    pub fn new(
        settings: Arc<RwLock<Settings>>,
        whitelist: Arc<RwLock<HashSet<String>>>,
        seen_apps: Arc<RwLock<HashSet<String>>>,
        blocked_apps: Arc<RwLock<HashSet<String>>>,
        ask_allowed: Arc<RwLock<HashSet<String>>>,
    ) -> Self {
        let (hosts_rx, watcher) = hosts::spawn_watcher();
        // Ask-mode baseline snapshot: anything known NOW is pre-existing and
        // never asks; anything appearing afterwards does (first network use).
        let ask_baseline = seen_apps.read().map(|s| s.clone()).unwrap_or_default();
        Self {
            settings,
            whitelist,
            seen_apps,
            blocked_apps,
            ask_allowed,
            hosts_rx,
            _watcher: watcher,
            seen_conns: HashSet::new(),
            conns_baseline_done: false,
            seen_apps_done: false,
            blocked_seen: HashSet::new(),
            startup_baseline: HashSet::new(),
            startup_done: false,
            hosts_hash: 0,
            hosts_last_alert_ms: 0,
            temp_cooldowns: HashMap::new(),
            cpu_hist: VecDeque::new(),
            mem_hist: VecDeque::new(),
            cpu_alert_until_ms: 0,
            mem_alert_until_ms: 0,
            hog_tracks: HashMap::new(),
            quota_today: HashMap::new(),
            quota_day: 0,
            quota_alerted: HashSet::new(),
            last_bw_check_ms: None,
            proxy_baseline: None,
            proxy_last_alert_ms: 0,
            dns_baseline: None,
            dns_last_alert_ms: 0,
            rdp_seen: HashSet::new(),
            ask_seen: HashSet::new(),
            ask_baseline,
            security: SecurityReadings::default(),
            tick: 0,
        }
    }

    /// Feed this tick's Windows-backed security readings (proxy/DNS state
    /// strings and detected application version changes). Consumed by the
    /// next `check()` call; unset ticks see empty readings.
    pub fn set_security(&mut self, sec: SecurityReadings) {
        self.security = sec;
    }

    /// Evaluate every rule against the current tick.
    pub fn check(
        &mut self,
        snap: &Snapshot,
        procs: &[ProcessInfo],
        now_ms: i64,
    ) -> Vec<AlertEvent> {
        self.tick += 1;
        let cfg = self
            .settings
            .read()
            .map(|s| s.alerts.clone())
            .unwrap_or_default();
        let sec = std::mem::take(&mut self.security);
        let mut out = Vec::new();

        if cfg.hosts_file_changes {
            self.check_hosts(now_ms, &mut out);
        }
        if cfg.startup_changes && self.tick.is_multiple_of(STARTUP_SCAN_EVERY_TICKS) {
            let items = startup::scan();
            let whitelist = self.whitelist.read().map(|w| w.clone()).unwrap_or_default();
            for (added, display, exe) in self.diff_startup(items) {
                if !added {
                    out.push(make_event(
                        now_ms,
                        AlertKind::StartupChange,
                        Severity::Info,
                        "Startup item removed",
                        display,
                        None,
                    ));
                    continue;
                }
                let (severity, title, note) = classify_startup_add(&exe, &whitelist);
                out.push(make_event(
                    now_ms,
                    AlertKind::StartupChange,
                    severity,
                    title,
                    format!("{display} — {note}"),
                    exe,
                ));
            }
        }
        if cfg.new_connections {
            self.check_connections(procs, now_ms, &mut out);
        }
        // First-run baseline seeding runs unconditionally (the ask-mode and
        // first-run rules both key off it), but only the first-run rule
        // alerts. Ask-mode runs BEFORE first runs: a asked-about app is
        // recorded as seen, suppressing the duplicate first-run notice.
        self.seed_seen_apps(procs);
        if cfg.ask_mode {
            self.check_ask(procs, now_ms, &mut out);
        }
        if cfg.first_runs {
            self.check_first_runs(procs, now_ms, &mut out);
        }
        if cfg.temperature_threshold_c > 0.0 {
            self.check_temps(snap, now_ms, &cfg.temperature_threshold_c, &mut out);
        }
        if cfg.bandwidth_hog_enabled || cfg.daily_quota_bytes > 0 {
            self.check_bandwidth(procs, now_ms, &cfg, &mut out);
        }
        if cfg.rdp_detection {
            self.check_rdp(procs, now_ms, &mut out);
        }
        if let Some(state) = &sec.proxy {
            if cfg.proxy_changes {
                self.check_state_change(
                    SecMonitor::Proxy,
                    state,
                    now_ms,
                    AlertKind::ProxyChange,
                    "Proxy settings changed",
                    &mut out,
                );
            }
        }
        if let Some(state) = &sec.dns {
            if cfg.dns_changes {
                self.check_state_change(
                    SecMonitor::Dns,
                    state,
                    now_ms,
                    AlertKind::DnsChange,
                    "DNS settings changed",
                    &mut out,
                );
            }
        }
        for (path, old, new) in &sec.version_changes {
            if cfg.version_changes {
                let app = display_name(&path.to_lowercase());
                out.push(make_event(
                    now_ms,
                    AlertKind::AppVersionChange,
                    Severity::Info,
                    "Application updated",
                    format!("{app} changed version from {old} to {new}."),
                    Some(path.clone()),
                ));
            }
        }
        self.check_blocked_attempts(procs, now_ms, &mut out);
        self.check_sustained(snap, now_ms, &cfg, &mut out);
        out
    }

    /// Baseline + diff for a canonical state string (proxy, DNS): the first
    /// observation adopts silently, later differences alert once per change.
    fn check_state_change(
        &mut self,
        monitor: SecMonitor,
        state: &str,
        now_ms: i64,
        kind: AlertKind,
        title: &'static str,
        out: &mut Vec<AlertEvent>,
    ) {
        let (baseline_slot, last_alert) = match monitor {
            SecMonitor::Proxy => (&mut self.proxy_baseline, &mut self.proxy_last_alert_ms),
            SecMonitor::Dns => (&mut self.dns_baseline, &mut self.dns_last_alert_ms),
        };
        match baseline_slot {
            None => {
                *baseline_slot = Some(state.to_string());
            }
            Some(baseline) if baseline != state => {
                if now_ms - *last_alert >= STATE_CHANGE_COOLDOWN_MS {
                    *last_alert = now_ms;
                    out.push(make_event(
                        now_ms,
                        kind,
                        Severity::Warning,
                        title,
                        format!("Was: {baseline}. Now: {state}."),
                        None,
                    ));
                }
                // Track the new state even inside the cooldown window so
                // flapping reads never re-alert for an already-seen value.
                *baseline_slot = Some(state.to_string());
            }
            _ => {}
        }
    }

    /// Established TCP sessions whose LOCAL port is the RDP port: someone is
    /// connected to this machine over Remote Desktop. Deduped per remote
    /// host for the session (a reconnect from the same host stays silent).
    fn check_rdp(&mut self, procs: &[ProcessInfo], now_ms: i64, out: &mut Vec<AlertEvent>) {
        for p in procs {
            for c in p.connections.iter() {
                if c.proto != Proto::Tcp {
                    continue;
                }
                let Some(state) = &c.state else { continue };
                if state != "ESTABLISHED" {
                    continue;
                }
                let local_port: u16 = match c.local.rsplit_once(':') {
                    Some((_, port)) => match port.parse() {
                        Ok(v) => v,
                        Err(_) => continue,
                    },
                    None => continue,
                };
                if local_port != RDP_PORT {
                    continue;
                }
                let Some(remote) = &c.remote else { continue };
                let host = remote
                    .rsplit_once(':')
                    .map(|(h, _)| h.to_string())
                    .unwrap_or_else(|| remote.clone());
                if !self.rdp_seen.insert(host.clone()) {
                    continue;
                }
                if self.rdp_seen.len() > CONNECTION_SEEN_CAP {
                    self.rdp_seen.clear();
                }
                out.push(make_event(
                    now_ms,
                    AlertKind::Rdp,
                    Severity::Warning,
                    "Remote Desktop session",
                    format!("A remote desktop session is established from {host}."),
                    None,
                ));
            }
        }
    }

    /// Firewall event feed: while an app is blocked, WFP silently drops its
    /// packets — a blocked outbound attempt stays visible as a SYN_SENT row
    /// in the TCP table for the retry window, which this poll catches.
    /// Attempts are deduped per (app, remote host).
    fn check_blocked_attempts(
        &mut self,
        procs: &[ProcessInfo],
        now_ms: i64,
        out: &mut Vec<AlertEvent>,
    ) {
        let blocked = self
            .blocked_apps
            .read()
            .map(|b| b.clone())
            .unwrap_or_default();
        if blocked.is_empty() {
            return;
        }
        for p in procs {
            let ident = p.path.as_deref().unwrap_or(&p.name).to_ascii_lowercase();
            if !blocked.contains(&ident) {
                continue;
            }
            let app = display_name(&ident);
            for c in p.connections.iter() {
                if c.proto != Proto::Tcp {
                    continue;
                }
                let Some(state) = &c.state else { continue };
                if state != "SYN_SENT" && state != "SYN_RCVD" {
                    continue;
                }
                let Some(remote) = &c.remote else { continue };
                let host = remote
                    .rsplit_once(':')
                    .map(|(h, _)| h.to_ascii_lowercase())
                    .unwrap_or_else(|| remote.to_ascii_lowercase());
                if !self.blocked_seen.insert((ident.clone(), host.clone())) {
                    continue;
                }
                if self.blocked_seen.len() > CONNECTION_SEEN_CAP {
                    self.blocked_seen.clear();
                }
                out.push(make_event(
                    now_ms,
                    AlertKind::Firewall,
                    Severity::Warning,
                    "Blocked connection attempt",
                    format!("{app} is blocked by your firewall and tried to connect to {host}."),
                    Some(ident.clone()),
                ));
            }
        }
    }

    /// Bandwidth hog + daily quota, from the per-process IO-counter rate
    /// estimate (combined directions — the always-on source; exact
    /// per-direction numbers only exist while the ETW session runs).
    fn check_bandwidth(
        &mut self,
        procs: &[ProcessInfo],
        now_ms: i64,
        cfg: &dc_core::AlertSettings,
        out: &mut Vec<AlertEvent>,
    ) {
        // UTC day bucket; rollover resets the per-app accumulation.
        let day = now_ms.div_euclid(86_400_000);
        if self.quota_day != day {
            self.quota_day = day;
            self.quota_today.clear();
            self.quota_alerted.clear();
        }
        let dt_ms = match self.last_bw_check_ms {
            Some(t) => (now_ms - t).clamp(0, BANDWIDTH_DT_CAP_MS),
            None => 0,
        };
        self.last_bw_check_ms = Some(now_ms);

        let quota_on = cfg.daily_quota_bytes > 0;
        for p in procs {
            let ident = p.path.as_deref().unwrap_or(&p.name).to_ascii_lowercase();

            // Hog: rate above threshold, sustained, one alert per cooldown.
            if cfg.bandwidth_hog_enabled && p.net_bps >= cfg.hog_rate_bps as f64 {
                let since = match self.hog_tracks.get(&ident) {
                    Some(&(since, _)) => since,
                    None => {
                        self.hog_tracks.insert(ident.clone(), (now_ms, 0));
                        now_ms
                    }
                };
                let sustained_for = (now_ms - since) as u64;
                let last_alert = self.hog_tracks.get(&ident).map(|&(_, la)| la).unwrap_or(0);
                let cooled = last_alert == 0 || now_ms - last_alert >= RESOURCE_COOLDOWN_MS;
                if sustained_for >= cfg.hog_sustained_secs * 1000 && cooled {
                    if let Some(entry) = self.hog_tracks.get_mut(&ident) {
                        entry.1 = now_ms;
                    }
                    out.push(make_event(
                        now_ms,
                        AlertKind::Bandwidth,
                        Severity::Warning,
                        "Bandwidth hog detected",
                        format!(
                            "{} has been transferring about {}/s for {} s (IO-counter estimate, combined directions).",
                            display_name(&ident),
                            fmt_bytes(p.net_bps),
                            sustained_for / 1000
                        ),
                        Some(ident.clone()),
                    ));
                }
            } else if p.net_bps < cfg.hog_rate_bps as f64 {
                // Below threshold: forget the breach so it re-arms cleanly.
                self.hog_tracks.remove(&ident);
            }

            // Quota: accumulate the estimated transfer for the day. The very
            // first check has no elapsed time to credit.
            if quota_on && dt_ms > 0 {
                let bytes = (p.net_bps * (dt_ms as f64 / 1000.0)) as u64;
                let acc = self.quota_today.entry(ident.clone()).or_insert(0);
                *acc = acc.saturating_add(bytes);
                let over = *acc >= cfg.daily_quota_bytes;
                if over && !self.quota_alerted.contains(&ident) {
                    self.quota_alerted.insert(ident.clone());
                    out.push(make_event(
                        now_ms,
                        AlertKind::Bandwidth,
                        Severity::Warning,
                        "Daily data quota reached",
                        format!(
                            "{} has used about {} of network data today (IO-counter estimate).",
                            display_name(&ident),
                            fmt_bytes(*acc as f64)
                        ),
                        Some(ident.clone()),
                    ));
                }
            }
        }
        if self.quota_today.len() > 4_096 {
            self.quota_today.clear();
        }
    }

    fn check_hosts(&mut self, now_ms: i64, out: &mut Vec<AlertEvent>) {
        let Some(rx) = &self.hosts_rx else { return };
        while let Ok((hash, _ts)) = rx.try_recv() {
            if self.hosts_hash == 0 {
                // First observation: adopt silently as the known-good state.
                self.hosts_hash = hash;
                continue;
            }
            if hash != self.hosts_hash
                && now_ms - self.hosts_last_alert_ms > HOSTS_ALERT_COOLDOWN_MS
            {
                self.hosts_hash = hash;
                self.hosts_last_alert_ms = now_ms;
                out.push(make_event(
                    now_ms,
                    AlertKind::HostsFileChange,
                    Severity::Warning,
                    "Hosts file changed",
                    format!("{} was modified.", hosts::HOSTS_PATH),
                    None,
                ));
            }
        }
    }

    fn check_connections(&mut self, procs: &[ProcessInfo], now_ms: i64, out: &mut Vec<AlertEvent>) {
        let mut batch = HashSet::new();
        for p in procs {
            let ident = p.path.as_deref().unwrap_or(&p.name).to_ascii_lowercase();
            for c in p.connections.iter() {
                if let Some(remote) = &c.remote {
                    if let Some((host, _port)) = remote.rsplit_once(':') {
                        if is_local_host(host) {
                            continue;
                        }
                        batch.insert((ident.clone(), host.to_ascii_lowercase()));
                    }
                }
            }
        }
        if !self.conns_baseline_done {
            self.seen_conns.extend(batch);
            self.conns_baseline_done = true;
            return;
        }
        let fresh: Vec<(String, String)> = batch.difference(&self.seen_conns).cloned().collect();
        self.seen_conns.extend(fresh.iter().cloned());
        if self.seen_conns.len() > CONNECTION_SEEN_CAP {
            self.seen_conns.clear();
            self.seen_conns.extend(batch);
        }
        for (ident, host) in fresh {
            let app = ident
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&ident)
                .to_string();
            out.push(make_event(
                now_ms,
                AlertKind::NewConnection,
                Severity::Info,
                "New network connection",
                format!("{app} connected to {host}"),
                Some(ident.clone()),
            ));
        }
    }

    /// First-run detection: alert once per executable path that was never
    /// seen running before (execution whitelist / first-seen baseline).
    /// The baseline seeds unconditionally on the first tick, so the
    /// existing population never alerts — only genuinely new executables do.
    fn check_first_runs(&mut self, procs: &[ProcessInfo], now_ms: i64, out: &mut Vec<AlertEvent>) {
        // An installer can legitimately spawn dozens of new executables at
        // once; record all of them, but don't flood the event stream.
        const MAX_ALERTS_PER_TICK: usize = 8;
        let mut alerted = 0;
        for p in procs {
            let Some(path) = &p.path else { continue };
            let key = path.to_ascii_lowercase();
            let unseen = self
                .seen_apps
                .read()
                .map(|seen| !seen.contains(&key))
                .unwrap_or(false);
            if !unseen {
                continue;
            }
            // Record immediately so the same path never double-alerts, even
            // if the persistence side lags behind.
            if let Ok(mut seen) = self.seen_apps.write() {
                seen.insert(key);
            }
            if alerted < MAX_ALERTS_PER_TICK {
                alerted += 1;
                let name = path.rsplit(['\\', '/']).next().unwrap_or(path).to_string();
                out.push(make_event(
                    now_ms,
                    AlertKind::FirstRun,
                    Severity::Info,
                    "First run detected",
                    format!("{name} is running for the first time since DimControl started tracking applications."),
                    Some(path.clone()),
                ));
            }
        }
    }

    /// Unconditional first-tick seeding of the seen-apps baseline (shared
    /// by the first-run and ask-mode rules).
    fn seed_seen_apps(&mut self, procs: &[ProcessInfo]) {
        if self.seen_apps_done {
            return;
        }
        if let Ok(mut seen) = self.seen_apps.write() {
            for p in procs {
                if let Some(path) = &p.path {
                    seen.insert(path.to_ascii_lowercase());
                }
            }
        }
        self.seen_apps_done = true;
    }

    /// Firewall ask-mode: a brand-new executable (never seen running before)
    /// that starts using the network gets ONE ask event with one-click
    /// actions — Allow (never ask again) or Block (WFP rule + UAC). Known
    /// apps, already-blocked apps and ask-allowed apps never ask.
    fn check_ask(&mut self, procs: &[ProcessInfo], now_ms: i64, out: &mut Vec<AlertEvent>) {
        // An installer spawning dozens of new network-active executables at
        // once must not flood the feed (and the in-app prompts).
        const MAX_ASKS_PER_TICK: usize = 8;
        let mut asked = 0;
        let blocked = self
            .blocked_apps
            .read()
            .map(|b| b.clone())
            .unwrap_or_default();
        let allowed = self
            .ask_allowed
            .read()
            .map(|a| a.clone())
            .unwrap_or_default();
        for p in procs {
            if asked >= MAX_ASKS_PER_TICK {
                break;
            }
            let Some(path) = &p.path else { continue };
            let ident = path.to_ascii_lowercase();
            if blocked.contains(&ident) || allowed.contains(&ident) {
                continue;
            }
            if self.ask_baseline.contains(&ident) {
                continue; // known before ask-mode — the default posture allows it
            }
            let network_active = p.net_bps > 0.0 || !p.connections.is_empty();
            if !network_active {
                continue;
            }
            if !self.ask_seen.insert(ident.clone()) {
                continue; // asked about this app already this session
            }
            // The ask replaces the first-run notice for this app: record it
            // as seen so first_runs doesn't fire a duplicate.
            if let Ok(mut seen) = self.seen_apps.write() {
                seen.insert(ident.clone());
            }
            asked += 1;
            let name = display_name(&ident);
            out.push(make_event(
                now_ms,
                AlertKind::AskBlock,
                Severity::Warning,
                "New app wants network access",
                format!(
                    "{name} is using the network for the first time. Allow it, or block it (blocking applies a firewall rule)."
                ),
                Some(path.clone()),
            ));
        }
        if self.ask_seen.len() > CONNECTION_SEEN_CAP {
            self.ask_seen.clear();
        }
    }

    fn check_temps(
        &mut self,
        snap: &Snapshot,
        now_ms: i64,
        threshold: &f32,
        out: &mut Vec<AlertEvent>,
    ) {
        for t in &snap.temps {
            if t.celsius < *threshold {
                continue;
            }
            let cooled = match self.temp_cooldowns.get(&t.label) {
                Some(last) => now_ms - *last >= TEMP_COOLDOWN_MS,
                None => true,
            };
            if !cooled {
                continue;
            }
            self.temp_cooldowns.insert(t.label.clone(), now_ms);
            let severity = if t.celsius >= threshold + 10.0 {
                Severity::Critical
            } else {
                Severity::Warning
            };
            out.push(make_event(
                now_ms,
                AlertKind::Temperature,
                severity,
                "High temperature",
                format!("{} is running at {:.0} °C", t.label, t.celsius),
                None,
            ));
        }
    }

    fn check_sustained(
        &mut self,
        snap: &Snapshot,
        now_ms: i64,
        cfg: &dc_core::AlertSettings,
        out: &mut Vec<AlertEvent>,
    ) {
        let window_ms = i64::try_from(cfg.sustained_secs.max(1)).unwrap_or(60) * 1000;

        if cfg.cpu_threshold_pct > 0.0 {
            self.cpu_hist.push_back((now_ms, snap.cpu.usage));
            while matches!(self.cpu_hist.front(), Some(&(ts, _)) if now_ms - ts > window_ms) {
                self.cpu_hist.pop_front();
            }
            let span_ok = matches!(self.cpu_hist.front(), Some(&(ts, _)) if now_ms - ts >= window_ms * 9 / 10);
            let avg = self.cpu_hist.iter().map(|(_, v)| *v).sum::<f32>()
                / self.cpu_hist.len().max(1) as f32;
            if span_ok && avg >= cfg.cpu_threshold_pct && now_ms >= self.cpu_alert_until_ms {
                self.cpu_alert_until_ms = now_ms + RESOURCE_COOLDOWN_MS;
                out.push(make_event(
                    now_ms,
                    AlertKind::Resource,
                    Severity::Warning,
                    "Sustained high CPU usage",
                    format!(
                        "CPU usage averaged {:.0}% over the last {} s",
                        avg, cfg.sustained_secs
                    ),
                    None,
                ));
            }
        }
        if cfg.memory_threshold_pct > 0.0 && snap.memory.total_bytes > 0 {
            let mem_pct = 100.0 * snap.memory.used_bytes as f32 / snap.memory.total_bytes as f32;
            self.mem_hist.push_back((now_ms, mem_pct));
            while matches!(self.mem_hist.front(), Some(&(ts, _)) if now_ms - ts > window_ms) {
                self.mem_hist.pop_front();
            }
            let span_ok = matches!(self.mem_hist.front(), Some(&(ts, _)) if now_ms - ts >= window_ms * 9 / 10);
            let avg = self.mem_hist.iter().map(|(_, v)| *v).sum::<f32>()
                / self.mem_hist.len().max(1) as f32;
            if span_ok && avg >= cfg.memory_threshold_pct && now_ms >= self.mem_alert_until_ms {
                self.mem_alert_until_ms = now_ms + RESOURCE_COOLDOWN_MS;
                out.push(make_event(
                    now_ms,
                    AlertKind::Resource,
                    Severity::Warning,
                    "Sustained high memory usage",
                    format!(
                        "Memory usage averaged {:.0}% over the last {} s",
                        avg, cfg.sustained_secs
                    ),
                    None,
                ));
            }
        }
    }

    /// Diff a fresh startup-item scan against the baseline.
    /// Returns `(added, display_text, extracted_exe)` triples.
    fn diff_startup(&mut self, items: Vec<String>) -> Vec<(bool, String, Option<String>)> {
        let current: HashSet<String> = items.into_iter().collect();
        if !self.startup_done {
            self.startup_baseline = current;
            self.startup_done = true;
            return Vec::new();
        }
        let mut out = Vec::new();
        for item in current.difference(&self.startup_baseline) {
            out.push((true, startup::display(item), startup::extract_exe(item)));
        }
        for item in self.startup_baseline.difference(&current) {
            out.push((false, startup::display(item), startup::extract_exe(item)));
        }
        self.startup_baseline = current;
        out
    }
}

fn is_local_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h == "::1" || h == "::" || h == "0.0.0.0" || h.starts_with("127.") || h.starts_with("169.254.")
}

/// Basename of a lowercased path-or-name ident, for messages.
fn display_name(ident: &str) -> String {
    ident
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(ident)
        .to_string()
}

/// Compact byte rate/amount formatting for alert messages.
fn fmt_bytes(n: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n.max(0.0);
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{v:.0} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Severity + wording for a newly added startup item, based on whitelist
/// membership of its extracted executable path.
fn classify_startup_add(
    exe: &Option<String>,
    whitelist: &HashSet<String>,
) -> (Severity, &'static str, &'static str) {
    let known = exe
        .as_ref()
        .map(|e| whitelist.contains(&e.to_lowercase()))
        .unwrap_or(false);
    if known {
        (Severity::Info, "Startup item added", "whitelisted.")
    } else {
        (
            Severity::Warning,
            "Unknown startup item",
            "not on your startup whitelist.",
        )
    }
}

fn make_event(
    now_ms: i64,
    kind: AlertKind,
    severity: Severity,
    title: &str,
    message: impl Into<String>,
    app_path: Option<String>,
) -> AlertEvent {
    AlertEvent {
        id: 0,
        timestamp_ms: now_ms,
        kind,
        severity,
        title: title.to_string(),
        message: message.into(),
        acknowledged: false,
        app_path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dc_core::{
        AlertSettings, BatteryInfo, CpuInfo, IoInfo, MemoryInfo, NetConnection, NetInfo, Proto,
    };

    fn engine() -> AlertEngine {
        AlertEngine::new(
            Arc::new(RwLock::new(Settings::default())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
        )
    }

    fn snap(cpu: f32, mem_pct: f32) -> Snapshot {
        Snapshot {
            timestamp_ms: 0,
            uptime_secs: 0,
            cpu: CpuInfo {
                usage: cpu,
                ..Default::default()
            },
            memory: MemoryInfo {
                total_bytes: 16_000_000_000,
                used_bytes: (16_000_000_000_f64 * mem_pct as f64 / 100.0) as u64,
                ..Default::default()
            },
            io: IoInfo::default(),
            net: NetInfo::default(),
            battery: BatteryInfo::default(),
            ..Default::default()
        }
    }

    fn proc_with_conn(path: &str, host: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 42,
            name: "app.exe".into(),
            path: Some(path.into()),
            connections: std::sync::Arc::new(vec![NetConnection {
                proto: Proto::Tcp,
                local: "10.0.0.2:5000".into(),
                remote: Some(format!("{host}:443")),
                state: Some("ESTABLISHED".into()),
            }]),
            ..Default::default()
        }
    }

    #[test]
    fn first_tick_is_silent_baseline_then_new_host_alerts() {
        let mut e = engine();
        let p = proc_with_conn(r"C:\apps\chrome.exe", "1.2.3.4");
        let s = snap(5.0, 40.0);
        assert!(e.check(&s, std::slice::from_ref(&p), 1_000).is_empty());
        // same host again → silent
        assert!(e.check(&s, std::slice::from_ref(&p), 2_000).is_empty());
        // new host → alert
        let p2 = proc_with_conn(r"C:\apps\chrome.exe", "5.6.7.8");
        let alerts = e.check(&s, &[p2], 3_000);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::NewConnection);
        assert!(alerts[0].message.contains("5.6.7.8"));
    }

    #[test]
    fn loopback_is_ignored() {
        let mut e = engine();
        let p = proc_with_conn("app.exe", "1.2.3.4");
        assert!(e
            .check(&snap(0.0, 0.0), std::slice::from_ref(&p), 1)
            .is_empty());
        let local = proc_with_conn("app.exe", "127.0.0.1");
        assert!(e.check(&snap(0.0, 0.0), &[local], 2).is_empty());
    }

    #[test]
    fn startup_diff_reports_add_and_remove() {
        let mut e = engine();
        assert!(e
            .diff_startup(vec!["HKCU Run\u{1f}OneDrive\u{1f}C:\\od.exe".into()])
            .is_empty());
        let adds = e.diff_startup(vec![
            "HKCU Run\u{1f}OneDrive\u{1f}C:\\od.exe".into(),
            "HKLM Run\u{1f}Evil\u{1f}C:\\evil\\evil.exe".into(),
        ]);
        assert_eq!(adds.len(), 1);
        assert!(adds[0].0);
        assert!(adds[0].1.contains("Evil"));
        assert_eq!(adds[0].2.as_deref(), Some(r"C:\evil\evil.exe"));
        let removes = e.diff_startup(vec!["HKLM Run\u{1f}Evil\u{1f}C:\\evil\\evil.exe".into()]);
        assert_eq!(removes.len(), 1);
        assert!(!removes[0].0);
        assert!(removes[0].1.contains("OneDrive"));
    }

    #[test]
    fn startup_add_severity_depends_on_whitelist() {
        let wl: HashSet<String> = [r"c:\program files\onedrive.exe".to_string()].into();

        let known = Some(r"C:\Program Files\OneDrive.exe".to_string());
        let (sev, title, _) = super::classify_startup_add(&known, &wl);
        assert_eq!(sev, Severity::Info);
        assert_eq!(title, "Startup item added");

        let unknown = Some(r"C:\evil\evil.exe".to_string());
        let (sev, title, _) = super::classify_startup_add(&unknown, &wl);
        assert_eq!(sev, Severity::Warning);
        assert_eq!(title, "Unknown startup item");

        // No extractable exe → treated as unknown.
        let (sev, _, _) = super::classify_startup_add(&None, &wl);
        assert_eq!(sev, Severity::Warning);
    }

    #[test]
    fn temp_threshold_alerts_with_cooldown() {
        let mut e = engine();
        let mut s = snap(0.0, 0.0);
        s.temps.push(dc_core::TempSample {
            label: "TZ".into(),
            celsius: 92.0,
            source: "wmi".into(),
        });
        let alerts = e.check(&s, &[], 1_000);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::Temperature);
        assert_eq!(alerts[0].severity, Severity::Warning);
        // inside cooldown → silent
        assert!(e.check(&s, &[], 60_000).is_empty());
        // past cooldown + hotter → critical
        let mut s2 = s.clone();
        s2.temps[0].celsius = 100.0;
        let alerts = e.check(&s2, &[], 11 * 60_000);
        assert_eq!(alerts[0].severity, Severity::Critical);
    }

    #[test]
    fn sustained_cpu_alerts_once() {
        let mut e = engine();
        let settings = Settings {
            alerts: AlertSettings {
                cpu_threshold_pct: 90.0,
                sustained_secs: 10,
                ..Default::default()
            },
            ..Default::default()
        };
        e.settings = Arc::new(RwLock::new(settings));

        let s = snap(95.0, 50.0);
        let mut t = 1_000;
        let mut got = Vec::new();
        for _ in 0..12 {
            got.extend(e.check(&s, &[], t));
            t += 1_000;
        }
        assert_eq!(got.len(), 1, "exactly one alert within the window");
        assert_eq!(got[0].kind, AlertKind::Resource);
    }

    fn proc_at(path: &str) -> ProcessInfo {
        ProcessInfo {
            path: Some(path.into()),
            name: path.rsplit(['\\', '/']).next().unwrap_or(path).into(),
            ..Default::default()
        }
    }

    fn proc_at_rate(path: &str, net_bps: f64) -> ProcessInfo {
        ProcessInfo {
            net_bps,
            ..proc_at(path)
        }
    }

    fn hog_settings() -> Settings {
        Settings {
            alerts: AlertSettings {
                bandwidth_hog_enabled: true,
                hog_rate_bps: 100_000,
                hog_sustained_secs: 10,
                daily_quota_bytes: 0,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn hog_alerts_after_sustained_breach_then_rearms() {
        let mut e = engine();
        e.settings = Arc::new(RwLock::new(hog_settings()));
        let s = snap(1.0, 1.0);
        let p = proc_at_rate(r"C:\Tools\downloader.exe", 200_000.0);

        // Below the sustained window: silent.
        assert!(e.check(&s, std::slice::from_ref(&p), 1_000).is_empty());
        assert!(e.check(&s, std::slice::from_ref(&p), 6_000).is_empty());
        // Sustained 10 s: exactly one alert.
        let alerts = e.check(&s, std::slice::from_ref(&p), 11_000);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::Bandwidth);
        assert!(alerts[0].message.contains("downloader.exe"));
        // Still breaching: cooldown suppresses repeats.
        assert!(e.check(&s, std::slice::from_ref(&p), 30_000).is_empty());

        // Rate drops: the breach track is removed…
        let idle = proc_at_rate(r"C:\Tools\downloader.exe", 0.0);
        assert!(e.check(&s, std::slice::from_ref(&idle), 40_000).is_empty());
        // …so a fresh breach must sustain again before alerting.
        assert!(e.check(&s, std::slice::from_ref(&p), 45_000).is_empty());
        let alerts = e.check(&s, std::slice::from_ref(&p), 56_000);
        assert_eq!(alerts.len(), 1, "re-armed after the rate dropped");
    }

    #[test]
    fn hog_respects_the_toggle() {
        let mut e = engine();
        e.settings = Arc::new(RwLock::new(Settings {
            alerts: AlertSettings {
                bandwidth_hog_enabled: false,
                hog_rate_bps: 100_000,
                hog_sustained_secs: 10,
                ..Default::default()
            },
            ..Default::default()
        }));
        let s = snap(0.0, 0.0);
        let p = proc_at_rate(r"C:\Tools\hog.exe", 500_000.0);
        for t in 1..=20 {
            assert!(e.check(&s, std::slice::from_ref(&p), t * 1_000).is_empty());
        }
    }

    #[test]
    fn blocked_app_attempts_surface_once_per_host() {
        let blocked: HashSet<String> = [r"c:\tools\blocked.exe".to_string()].into();
        let mut e = AlertEngine::new(
            Arc::new(RwLock::new(Settings::default())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(blocked)),
            Arc::new(RwLock::new(HashSet::new())),
        );
        let s = snap(0.0, 0.0);
        let mut p = proc_at(r"C:\Tools\blocked.exe");
        p.connections = std::sync::Arc::new(vec![
            NetConnection {
                proto: Proto::Tcp,
                local: "10.0.0.2:5000".into(),
                remote: Some("1.2.3.4:443".into()),
                state: Some("SYN_SENT".into()),
            },
            NetConnection {
                proto: Proto::Tcp,
                local: "10.0.0.2:5001".into(),
                remote: Some("1.2.3.4:80".into()),
                state: Some("SYN_SENT".into()),
            },
            NetConnection {
                proto: Proto::Tcp,
                local: "10.0.0.2:5002".into(),
                remote: Some("5.6.7.8:443".into()),
                state: Some("ESTABLISHED".into()),
            },
        ]);

        // First tick: one firewall alert per distinct host with an attempt
        // (the generic new-connection rule may also fire for these hosts).
        let firewall = |evs: Vec<AlertEvent>| -> Vec<AlertEvent> {
            evs.into_iter()
                .filter(|ev| ev.kind == AlertKind::Firewall)
                .collect()
        };
        let alerts = firewall(e.check(&s, std::slice::from_ref(&p), 1_000));
        assert_eq!(alerts.len(), 1, "both SYN_SENT rows target the same host");
        assert!(alerts[0].message.contains("blocked.exe"));
        assert!(alerts[0].message.contains("1.2.3.4"));

        // Same attempts again: deduped.
        assert!(e.check(&s, std::slice::from_ref(&p), 2_000).is_empty());

        // A new host: fresh alert.
        p.connections = std::sync::Arc::new(vec![NetConnection {
            proto: Proto::Tcp,
            local: "10.0.0.2:5003".into(),
            remote: Some("9.9.9.9:443".into()),
            state: Some("SYN_SENT".into()),
        }]);
        let alerts = firewall(e.check(&s, std::slice::from_ref(&p), 3_000));
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].message.contains("9.9.9.9"));

        // Unblocked apps never alert.
        let mut quiet = e;
        quiet.blocked_apps = Arc::new(RwLock::new(HashSet::new()));
        assert!(quiet.check(&s, std::slice::from_ref(&p), 4_000).is_empty());
    }

    #[test]
    fn quota_fires_once_per_day_and_resets() {
        let mut e = engine();
        e.settings = Arc::new(RwLock::new(Settings {
            alerts: AlertSettings {
                bandwidth_hog_enabled: false,
                daily_quota_bytes: 1_000_000,
                ..Default::default()
            },
            ..Default::default()
        }));
        let s = snap(0.0, 0.0);
        // 500 KB/s: the first tick has no dt, the next two accumulate 1 MB.
        let p = proc_at_rate(r"C:\Apps\sync.exe", 500_000.0);
        let day_start = 15 * 86_400_000i64;
        assert!(e
            .check(&s, std::slice::from_ref(&p), day_start + 1_000)
            .is_empty());
        assert!(e
            .check(&s, std::slice::from_ref(&p), day_start + 2_000)
            .is_empty());
        let alerts = e.check(&s, std::slice::from_ref(&p), day_start + 3_000);
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].message.contains("sync.exe"));
        // Same day: no repeat.
        assert!(e
            .check(&s, std::slice::from_ref(&p), day_start + 3_000)
            .is_empty());
        // Next UTC day: quota resets, the app alerts again.
        let alerts = e.check(&s, std::slice::from_ref(&p), day_start + 26 * 3_600_000);
        assert_eq!(alerts.len(), 1, "day rollover re-arms the quota");
    }

    #[test]
    fn first_run_adopts_baseline_then_alerts_once() {
        let mut e = engine();
        let s = snap(1.0, 1.0);
        let t = 1_000_000;

        // Tick 1 seeds the baseline: nothing alerts for what already runs.
        let baseline = vec![proc_at("C:\\Windows\\explorer.exe")];
        let events = e.check(&s, &baseline, t);
        assert!(
            events.iter().all(|ev| ev.kind != AlertKind::FirstRun),
            "baseline adoption must be silent"
        );

        // Tick 2: a brand-new executable appears — exactly one alert.
        let procs = vec![
            proc_at("C:\\Windows\\explorer.exe"),
            proc_at("C:\\Tools\\brand-new.exe"),
        ];
        let events = e.check(&s, &procs, t + 1000);
        let runs: Vec<_> = events
            .iter()
            .filter(|ev| ev.kind == AlertKind::FirstRun)
            .collect();
        assert_eq!(runs.len(), 1, "one alert for the new executable");
        assert_eq!(
            runs[0].app_path.as_deref(),
            Some("C:\\Tools\\brand-new.exe")
        );

        // Tick 3: recorded as seen — no duplicates.
        let events = e.check(&s, &procs, t + 2000);
        assert!(
            events.iter().all(|ev| ev.kind != AlertKind::FirstRun),
            "the same path must not alert twice"
        );
    }

    #[test]
    fn first_run_respects_the_toggle() {
        let mut e = engine();
        let settings = Settings {
            alerts: AlertSettings {
                first_runs: false,
                ..Default::default()
            },
            ..Default::default()
        };
        e.settings = Arc::new(RwLock::new(settings));
        let s = snap(1.0, 1.0);
        let t = 1_000_000;
        let baseline = vec![proc_at("C:\\Windows\\explorer.exe")];
        let _ = e.check(&s, &baseline, t);
        let procs = vec![proc_at("C:\\Tools\\disabled-new.exe")];
        let events = e.check(&s, &procs, t + 1000);
        assert!(
            events.iter().all(|ev| ev.kind != AlertKind::FirstRun),
            "first_runs=false must suppress first-run alerts"
        );
    }

    fn ask_engine(allowed: HashSet<String>) -> AlertEngine {
        let mut e = AlertEngine::new(
            Arc::new(RwLock::new(Settings {
                alerts: AlertSettings {
                    ask_mode: true,
                    ..Default::default()
                },
                ..Default::default()
            })),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(allowed)),
        );
        let s = snap(0.0, 0.0);
        // Baseline seeding tick (an empty process table: everything that
        // shows up afterwards is genuinely new).
        let _ = e.check(&s, &[], 1);
        e
    }

    #[test]
    fn ask_mode_fires_once_per_new_network_app() {
        let mut e = ask_engine(HashSet::new());
        let s = snap(0.0, 0.0);
        let mut new_app = proc_at(r"C:\Tools\untracked.exe");
        new_app.net_bps = 100.0;

        let events = e.check(&s, std::slice::from_ref(&new_app), 2_000);
        let asks: Vec<_> = events
            .iter()
            .filter(|ev| ev.kind == AlertKind::AskBlock)
            .collect();
        assert_eq!(asks.len(), 1);
        assert_eq!(asks[0].severity, Severity::Warning);
        assert_eq!(asks[0].app_path.as_deref(), Some(r"C:\Tools\untracked.exe"));
        assert!(asks[0].message.contains("first time"));

        // The ask REPLACES the first-run notice for the same app.
        assert!(events.iter().all(|ev| ev.kind != AlertKind::FirstRun));

        // Same app again: silent for the session.
        assert!(e
            .check(&s, std::slice::from_ref(&new_app), 3_000)
            .iter()
            .all(|ev| ev.kind != AlertKind::AskBlock));

        // Toggle off (default settings): the same app now just gets the
        // regular first-run notice — the default posture allows it.
        let mut off = AlertEngine::new(
            Arc::new(RwLock::new(Settings::default())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
        );
        let _ = off.check(&s, &[], 1);
        let events = off.check(&s, std::slice::from_ref(&new_app), 10_000);
        assert!(events.iter().all(|ev| ev.kind != AlertKind::AskBlock));
    }

    #[test]
    fn ask_mode_skips_blocked_allowed_and_offline_apps() {
        let blocked: HashSet<String> = [r"c:\tools\blockednew.exe".to_string()].into();
        let allowed: HashSet<String> = [r"c:\tools\allowed.exe".to_string()].into();
        let mut e = AlertEngine::new(
            Arc::new(RwLock::new(Settings {
                alerts: AlertSettings {
                    ask_mode: true,
                    ..Default::default()
                },
                ..Default::default()
            })),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(HashSet::new())),
            Arc::new(RwLock::new(blocked)),
            Arc::new(RwLock::new(allowed)),
        );
        let s = snap(0.0, 0.0);
        let _ = e.check(&s, &[], 1);

        let mut blocked_p = proc_at(r"C:\Tools\blockednew.exe");
        blocked_p.net_bps = 50.0;
        let mut allowed_p = proc_at(r"C:\Tools\allowed.exe");
        allowed_p.net_bps = 50.0;
        let offline = proc_at(r"C:\Tools\offline.exe"); // no network activity
        let events = e.check(&s, &[blocked_p, allowed_p, offline], 2_000);
        assert!(
            events.iter().all(|ev| ev.kind != AlertKind::AskBlock),
            "blocked, ask-allowed and offline apps must never ask"
        );
    }

    #[test]
    fn proxy_change_adopts_then_alerts_once_per_value() {
        let mut e = engine();
        let s = snap(0.0, 0.0);
        let mut t = 1_000;

        // First reading adopts silently.
        e.set_security(SecurityReadings {
            proxy: Some("off".into()),
            ..Default::default()
        });
        assert!(e.check(&s, &[], t).is_empty());

        // Same value: silent.
        e.set_security(SecurityReadings {
            proxy: Some("off".into()),
            ..Default::default()
        });
        assert!(e.check(&s, &[], t).is_empty());

        // Changed value: one warning.
        t += 120_000;
        e.set_security(SecurityReadings {
            proxy: Some("on (server: 10.0.0.1:8080)".into()),
            ..Default::default()
        });
        let alerts = e.check(&s, &[], t);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::ProxyChange);
        assert!(alerts[0].message.contains("8080"));

        // The new value is already tracked; the cooldown suppresses the flap
        // back and forth within the window.
        e.set_security(SecurityReadings {
            proxy: Some("off".into()),
            ..Default::default()
        });
        assert!(e.check(&s, &[], t + 1_000).is_empty());

        // Toggle off: never alerts.
        let mut e = engine();
        e.settings = Arc::new(RwLock::new(Settings {
            alerts: AlertSettings {
                proxy_changes: false,
                ..Default::default()
            },
            ..Default::default()
        }));
        e.set_security(SecurityReadings {
            proxy: Some("off".into()),
            ..Default::default()
        });
        let _ = e.check(&s, &[], t);
        e.set_security(SecurityReadings {
            proxy: Some("on (server: x:1)".into()),
            ..Default::default()
        });
        assert!(e.check(&s, &[], t + 120_000).is_empty());
    }

    #[test]
    fn dns_change_alerts_with_before_and_after() {
        let mut e = engine();
        let s = snap(0.0, 0.0);
        e.set_security(SecurityReadings {
            dns: Some("Ethernet: 192.168.1.1".into()),
            ..Default::default()
        });
        assert!(e.check(&s, &[], 1_000).is_empty());
        e.set_security(SecurityReadings {
            dns: Some("Ethernet: 1.1.1.1".into()),
            ..Default::default()
        });
        let alerts = e.check(&s, &[], 61_000);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::DnsChange);
        assert_eq!(alerts[0].severity, Severity::Warning);
        assert!(alerts[0].message.contains("192.168.1.1"));
        assert!(alerts[0].message.contains("1.1.1.1"));
    }

    #[test]
    fn version_changes_report_old_and_new() {
        let mut e = engine();
        let s = snap(0.0, 0.0);
        e.set_security(SecurityReadings {
            version_changes: vec![(
                r"C:\Apps\chrome.exe".to_string(),
                "120.0.1".to_string(),
                "121.0.2".to_string(),
            )],
            ..Default::default()
        });
        let alerts = e.check(&s, &[], 1_000);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::AppVersionChange);
        assert_eq!(alerts[0].severity, Severity::Info);
        assert_eq!(alerts[0].app_path.as_deref(), Some(r"C:\Apps\chrome.exe"));
        assert!(alerts[0].message.contains("120.0.1"));
        assert!(alerts[0].message.contains("121.0.2"));

        // Toggle off suppresses.
        let mut e = engine();
        e.settings = Arc::new(RwLock::new(Settings {
            alerts: AlertSettings {
                version_changes: false,
                ..Default::default()
            },
            ..Default::default()
        }));
        e.set_security(SecurityReadings {
            version_changes: vec![(
                r"C:\Apps\chrome.exe".to_string(),
                "1".to_string(),
                "2".to_string(),
            )],
            ..Default::default()
        });
        assert!(e.check(&s, &[], 2_000).is_empty());
    }

    fn proc_with_conn_full(
        path: &str,
        local: &str,
        remote: Option<&str>,
        state: &str,
    ) -> ProcessInfo {
        ProcessInfo {
            pid: 7,
            name: "svc.exe".into(),
            path: Some(path.into()),
            connections: std::sync::Arc::new(vec![NetConnection {
                proto: Proto::Tcp,
                local: local.into(),
                remote: remote.map(|r| r.into()),
                state: Some(state.into()),
            }]),
            ..Default::default()
        }
    }

    #[test]
    fn rdp_session_alerts_once_per_host() {
        let mut e = engine();
        let s = snap(0.0, 0.0);
        let mut p = proc_with_conn_full(
            r"C:\Windows\System32\svchost.exe",
            "10.0.0.2:3389",
            Some("203.0.113.9:51000"),
            "ESTABLISHED",
        );

        let alerts = e.check(&s, std::slice::from_ref(&p), 1_000);
        let rdps: Vec<_> = alerts
            .iter()
            .filter(|ev| ev.kind == AlertKind::Rdp)
            .collect();
        assert_eq!(rdps.len(), 1);
        assert!(rdps[0].message.contains("203.0.113.9"));

        // Same session seen again: deduped.
        assert!(e
            .check(&s, std::slice::from_ref(&p), 2_000)
            .iter()
            .all(|ev| ev.kind != AlertKind::Rdp));

        // A different remote host alerts again.
        p.connections = std::sync::Arc::new(vec![NetConnection {
            proto: Proto::Tcp,
            local: "10.0.0.2:3389".into(),
            remote: Some("203.0.113.10:51001".into()),
            state: Some("ESTABLISHED".into()),
        }]);
        let alerts = e.check(&s, std::slice::from_ref(&p), 3_000);
        assert_eq!(
            alerts.iter().filter(|ev| ev.kind == AlertKind::Rdp).count(),
            1
        );
    }

    #[test]
    fn non_rdp_ports_and_states_stay_silent() {
        let mut e = engine();
        let s = snap(0.0, 0.0);
        let listening = proc_with_conn_full(
            r"C:\Windows\System32\svchost.exe",
            "0.0.0.0:3389",
            None,
            "LISTEN",
        );
        assert!(e.check(&s, &[listening], 1_000).is_empty());

        let outbound = proc_with_conn_full(
            r"C:\Apps\client.exe",
            "10.0.0.2:51000",
            Some("203.0.113.9:3389"),
            "ESTABLISHED",
        );
        // Remote port 3389 (an outgoing RDP client) is not an inbound
        // session. (The generic new-connection rule may still fire for the
        // host — only the Rdp kind matters here.)
        assert!(e
            .check(&s, &[outbound], 2_000)
            .iter()
            .all(|ev| ev.kind != AlertKind::Rdp));

        // Toggle off.
        let mut e = engine();
        e.settings = Arc::new(RwLock::new(Settings {
            alerts: AlertSettings {
                rdp_detection: false,
                ..Default::default()
            },
            ..Default::default()
        }));
        let session = proc_with_conn_full(
            r"C:\Windows\System32\svchost.exe",
            "10.0.0.2:3389",
            Some("203.0.113.9:51000"),
            "ESTABLISHED",
        );
        assert!(e.check(&s, &[session], 3_000).is_empty());
    }
}
