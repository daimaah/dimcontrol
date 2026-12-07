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

use dc_core::{AlertEvent, AlertKind, ProcessInfo, Settings, Severity, Snapshot};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{mpsc, Arc, RwLock};

const CONNECTION_SEEN_CAP: usize = 50_000;
const TEMP_COOLDOWN_MS: i64 = 10 * 60_000;
const RESOURCE_COOLDOWN_MS: i64 = 15 * 60_000;
const HOSTS_ALERT_COOLDOWN_MS: i64 = 30_000;
const STARTUP_SCAN_EVERY_TICKS: u64 = 15;

pub struct AlertEngine {
    settings: Arc<RwLock<Settings>>,
    /// Lowercased executable paths the user has approved. Startup items whose
    /// extracted exe is NOT here alert as "unknown".
    whitelist: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables seen running before (persisted first-run
    /// baseline), shared with the app layer which loads/saves it.
    seen_apps: Arc<RwLock<HashSet<String>>>,
    hosts_rx: Option<mpsc::Receiver<(u64, i64)>>,
    _watcher: Option<notify::RecommendedWatcher>,
    seen_conns: HashSet<(String, String)>,
    conns_baseline_done: bool,
    seen_apps_done: bool,
    startup_baseline: HashSet<String>,
    startup_done: bool,
    hosts_hash: u64,
    hosts_last_alert_ms: i64,
    temp_cooldowns: HashMap<String, i64>,
    cpu_hist: VecDeque<(i64, f32)>,
    mem_hist: VecDeque<(i64, f32)>,
    cpu_alert_until_ms: i64,
    mem_alert_until_ms: i64,
    tick: u64,
}

impl AlertEngine {
    pub fn new(
        settings: Arc<RwLock<Settings>>,
        whitelist: Arc<RwLock<HashSet<String>>>,
        seen_apps: Arc<RwLock<HashSet<String>>>,
    ) -> Self {
        let (hosts_rx, watcher) = hosts::spawn_watcher();
        Self {
            settings,
            whitelist,
            seen_apps,
            hosts_rx,
            _watcher: watcher,
            seen_conns: HashSet::new(),
            conns_baseline_done: false,
            seen_apps_done: false,
            startup_baseline: HashSet::new(),
            startup_done: false,
            hosts_hash: 0,
            hosts_last_alert_ms: 0,
            temp_cooldowns: HashMap::new(),
            cpu_hist: VecDeque::new(),
            mem_hist: VecDeque::new(),
            cpu_alert_until_ms: 0,
            mem_alert_until_ms: 0,
            tick: 0,
        }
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
        if cfg.first_runs {
            self.check_first_runs(procs, now_ms, &mut out);
        }
        if cfg.temperature_threshold_c > 0.0 {
            self.check_temps(snap, now_ms, &cfg.temperature_threshold_c, &mut out);
        }
        self.check_sustained(snap, now_ms, &cfg, &mut out);
        out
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
    /// The first enabled tick silently adopts everything currently running,
    /// so the existing population never alerts — only genuinely new
    /// executables do.
    fn check_first_runs(&mut self, procs: &[ProcessInfo], now_ms: i64, out: &mut Vec<AlertEvent>) {
        if !self.seen_apps_done {
            if let Ok(mut seen) = self.seen_apps.write() {
                for p in procs {
                    if let Some(path) = &p.path {
                        seen.insert(path.to_ascii_lowercase());
                    }
                }
            }
            self.seen_apps_done = true;
            return;
        }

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
}
