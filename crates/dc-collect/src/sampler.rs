//! The sampler loop: drives all collectors, produces `Tick`s for the UI,
//! minute aggregates for the history store, and feeds the alert engine.
//!
//! Ticks alternate light/heavy: light ticks sample system-wide counters every
//! interval; heavy ticks additionally rebuild the process table (and run the
//! process-dependent alert rules). The default interval is 1 s, so heavy work
//! runs at ~2 s — the same cadence the UI consumes processes at.

use dc_alerts::{AlertEngine, SecurityReadings};
use dc_core::{
    gpu_key, temp_key, AlertEvent, AppTrafficRow, IoInfo, MinuteRow, Settings, Snapshot, Tick,
    TrafficScope,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};

use crate::{battery, gpu, netstat, pdh, security, system, temps};

/// Heavy work runs every Nth tick.
const HEAVY_EVERY_TICKS: u64 = 2;
/// Security monitor sweep (proxy/DNS state + version re-checks) runs every
/// Nth heavy tick (~2 s each) — 30 ≈ once a minute.
const SECURITY_EVERY_HEAVY_TICKS: u64 = 30;

pub struct Sampler {
    settings: Arc<RwLock<Settings>>,
    /// Lowercased whitelisted startup executables, shared with the app layer
    /// (which updates it when the user edits the whitelist).
    startup_whitelist: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables seen running before (first-run baseline),
    /// loaded from the store by the app layer and persisted by it.
    seen_apps: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables blocked by the app firewall, shared with the
    /// app layer (updated on rule apply/remove).
    blocked_apps: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables allowed through a firewall ask prompt —
    /// shared with the app layer (updated when the user answers an ask).
    ask_allowed: Arc<RwLock<HashSet<String>>>,
    /// Persisted exe → last-seen file version (the version-change monitor's
    /// cross-restart baseline), read once at startup.
    version_seed: HashMap<String, String>,
    paused: Arc<AtomicBool>,
    tick_tx: watch::Sender<Arc<Tick>>,
    alert_tx: mpsc::Sender<AlertEvent>,
    batch_tx: mpsc::Sender<Vec<MinuteRow>>,
    app_tx: mpsc::Sender<Vec<AppTrafficRow>>,
    /// Fresh (path, version) pairs from the version watcher, persisted by the
    /// app layer (adoptions + changes).
    version_tx: mpsc::Sender<Vec<(String, String)>>,
}

struct MinuteAgg {
    min: f64,
    max: f64,
    sum: f64,
    n: u64,
}

impl MinuteAgg {
    fn push(&mut self, v: f64) {
        self.min = self.min.min(v);
        self.max = self.max.max(v);
        self.sum += v;
        self.n += 1;
    }

    fn avg(&self) -> f64 {
        if self.n == 0 {
            0.0
        } else {
            self.sum / self.n as f64
        }
    }
}

fn now_ms_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn push(aggs: &mut HashMap<String, MinuteAgg>, key: &str, v: f64) {
    let entry = aggs.entry(key.to_string()).or_insert(MinuteAgg {
        min: f64::INFINITY,
        max: f64::NEG_INFINITY,
        sum: 0.0,
        n: 0,
    });
    entry.push(v);
}

impl Sampler {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        settings: Arc<RwLock<Settings>>,
        startup_whitelist: Arc<RwLock<HashSet<String>>>,
        seen_apps: Arc<RwLock<HashSet<String>>>,
        blocked_apps: Arc<RwLock<HashSet<String>>>,
        ask_allowed: Arc<RwLock<HashSet<String>>>,
        version_seed: HashMap<String, String>,
        paused: Arc<AtomicBool>,
        tick_tx: watch::Sender<Arc<Tick>>,
        alert_tx: mpsc::Sender<AlertEvent>,
        batch_tx: mpsc::Sender<Vec<MinuteRow>>,
        app_tx: mpsc::Sender<Vec<AppTrafficRow>>,
        version_tx: mpsc::Sender<Vec<(String, String)>>,
    ) -> Self {
        Self {
            settings,
            startup_whitelist,
            seen_apps,
            blocked_apps,
            ask_allowed,
            version_seed,
            paused,
            tick_tx,
            alert_tx,
            batch_tx,
            app_tx,
            version_tx,
        }
    }

    pub async fn run(self) {
        let mut sys = system::SystemCollector::new();
        let pdh_mon = pdh::PdhMon::new();
        let mut gpu_collector = gpu::GpuCollector::new();
        let mut temp_collector = temps::TempCollector::new();
        let mut engine = AlertEngine::new(
            self.settings.clone(),
            self.startup_whitelist.clone(),
            self.seen_apps.clone(),
            self.blocked_apps.clone(),
            self.ask_allowed.clone(),
        );
        let versions = security::VersionWatcher::new(self.version_seed.clone());
        // Security sweeps run on a dedicated OS thread: their FFI calls
        // (GetAdaptersAddresses buffer retries, file-version reads on
        // network paths) can block for a long time, and blocking the
        // sampler loop froze the whole app once already. The watcher lives
        // in a cell the sweep thread takes/returns; while a sweep is in
        // flight no new one spawns, so a wedged call costs the monitors
        // their cadence, never the tick loop.
        let (sec_tx, sec_rx) =
            std::sync::mpsc::channel::<(SecurityReadings, Vec<(String, String)>)>();
        let watcher_cell = Arc::new(std::sync::Mutex::new(Some(versions)));

        let mut aggs: HashMap<String, MinuteAgg> = HashMap::new();
        let mut current_minute = 0i64;
        let mut generation = 0u64;
        let mut tick_no: u64 = 0;
        let mut heavy_tick_no: u64 = 0;
        let mut last_tick_at = Instant::now();
        // Per-app network bytes accumulated within the current minute from
        // the IO-counter rate estimate (combined directions).
        let mut net_accum: HashMap<String, u64> = HashMap::new();
        // `None` until the first pause transition so each edge emits exactly
        // once; the watch channel keeps the last value for new subscribers.
        let mut pause_pending: Option<bool> = None;
        let mut was_paused = false;
        // The last heavy tick's process table, re-shared (Arc clone) on light
        // ticks without rebuilding it.
        let mut last_procs = Arc::new(Vec::new());
        // The last published tick, kept for the single paused re-emission.
        let mut last_published: Option<Arc<Tick>> = None;

        loop {
            let interval_ms = self
                .settings
                .read()
                .map(|s| s.sample_interval_ms)
                .unwrap_or(1000);
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;

            let paused = self.paused.load(Ordering::Relaxed);
            if paused != was_paused {
                was_paused = paused;
                if paused {
                    pause_pending = Some(true);
                } else {
                    // Resuming: reset the rate baseline so the resume sample
                    // is not a spike; the next normal tick emits unpaused.
                    pause_pending = None;
                    last_tick_at = Instant::now();
                }
            }
            if paused {
                // Emit the paused state once per transition; no sampling.
                if let (Some(true), Some(t)) = (pause_pending, last_published.as_ref()) {
                    pause_pending = None;
                    let mut paused_tick = (**t).clone();
                    paused_tick.paused = true;
                    let paused_tick = Arc::new(paused_tick);
                    last_published = Some(paused_tick.clone());
                    let _ = self.tick_tx.send(paused_tick);
                }
                continue;
            }

            let heavy = tick_no.is_multiple_of(HEAVY_EVERY_TICKS);
            tick_no += 1;
            let now_ms = now_ms_i64();

            // Light refresh: system-wide counters (every tick).
            let (cpu, mut memory, disks, net) = sys.refresh_system(last_tick_at.elapsed());
            let secs = last_tick_at.elapsed().as_secs_f64().max(0.001);
            last_tick_at = Instant::now();

            let mut io = IoInfo::default();
            let mut pdh_gpu = None;
            if let Some(mon) = pdh_mon.as_ref() {
                let s = mon.sample();
                memory.commit_total_bytes = s.commit_total_bytes;
                memory.commit_limit_bytes = s.commit_limit_bytes;
                io.read_bps = s.read_bps;
                io.write_bps = s.write_bps;
                io.activity_pct = s.activity_pct;
                pdh_gpu = Some((s.gpu_util_sum, s.gpu_mem_used));
            }

            let gpus = gpu_collector.collect(pdh_gpu);
            let temp_list = temp_collector.sample(now_ms).await;
            let battery_info = battery::sample_battery();
            let uptime_secs = battery::uptime_secs();

            let snapshot = Snapshot {
                timestamp_ms: now_ms,
                uptime_secs,
                cpu,
                memory,
                gpus,
                disks,
                io,
                net,
                battery: battery_info,
                temps: temp_list,
            };

            // Heavy refresh: full process table + connections + alerts (2 s).
            let procs = if heavy {
                heavy_tick_no += 1;
                let mut procs = sys.refresh_processes(secs);
                let conn_map = netstat::connections_by_pid();
                for p in &mut procs {
                    if let Some(cs) = conn_map.get(&p.pid) {
                        p.connections = cs.clone();
                    }
                }
                let procs = Arc::new(procs);
                // Security sweep every ~minute, on its own thread. Results
                // come back through the std channel, drained without
                // blocking.
                let watcher_ready = watcher_cell.lock().map(|g| g.is_some()).unwrap_or(false);
                if heavy_tick_no.is_multiple_of(SECURITY_EVERY_HEAVY_TICKS) && watcher_ready {
                    let tx = sec_tx.clone();
                    let cell = watcher_cell.clone();
                    let paths: Vec<String> = procs.iter().filter_map(|p| p.path.clone()).collect();
                    let _ = std::thread::Builder::new()
                        .name("security-sweep".into())
                        .spawn(move || {
                            let taken = cell.lock().ok().and_then(|mut g| g.take());
                            let Some(mut watcher) = taken else {
                                return;
                            };
                            let proxy_state = security::proxy_state();
                            let dns_state = security::dns_state();
                            let poll = watcher.poll(&paths);
                            let sec = SecurityReadings {
                                proxy: proxy_state,
                                dns: dns_state,
                                version_changes: poll
                                    .changes
                                    .into_iter()
                                    .map(|c| (c.path, c.old, c.new))
                                    .collect(),
                            };
                            if let Ok(mut g) = cell.lock() {
                                *g = Some(watcher);
                            }
                            let _ = tx.send((sec, poll.seen));
                        });
                }
                while let Ok((sec, seen)) = sec_rx.try_recv() {
                    if !seen.is_empty() {
                        let _ = self.version_tx.send(seen).await;
                    }
                    engine.set_security(sec);
                }
                for ev in engine.check(&snapshot, &procs, now_ms) {
                    let _ = self.alert_tx.send(ev).await;
                }
                procs
            } else {
                last_procs.clone()
            };

            // Minute aggregation → history store.
            let minute = now_ms / 60_000 * 60_000;
            if current_minute == 0 {
                current_minute = minute;
            }
            if minute != current_minute {
                let batch: Vec<MinuteRow> = aggs
                    .drain()
                    .map(|(metric, a)| MinuteRow {
                        ts_minute: current_minute,
                        metric,
                        min: a.min,
                        avg: a.avg(),
                        max: a.max,
                    })
                    .collect();
                current_minute = minute;
                let _ = self.batch_tx.send(batch).await;
                // Per-app traffic rows for the minute that just closed.
                // Stored unit: epoch MINUTES (the store buckets by minute).
                if !net_accum.is_empty() {
                    let rows: Vec<AppTrafficRow> = net_accum
                        .drain()
                        .map(|(app, bytes)| AppTrafficRow {
                            ts_minute: current_minute / 60_000,
                            app,
                            bytes,
                            scope: TrafficScope::Total,
                        })
                        .collect();
                    let _ = self.app_tx.send(rows).await;
                }
            }
            // Per-app traffic estimate: rate × tick duration, attributed to
            // the executable basename (combined directions).
            for p in procs.iter() {
                if p.net_bps <= 0.0 {
                    continue;
                }
                let key = p
                    .path
                    .as_deref()
                    .and_then(|path| path.rsplit(['\\', '/']).next())
                    .unwrap_or(&p.name)
                    .to_string();
                let bytes = (p.net_bps * secs) as u64;
                *net_accum.entry(key).or_insert(0) += bytes;
            }
            push(&mut aggs, "cpu.usage", snapshot.cpu.usage as f64);
            push(&mut aggs, "mem.used", snapshot.memory.used_bytes as f64);
            push(
                &mut aggs,
                "mem.available",
                snapshot.memory.available_bytes as f64,
            );
            if snapshot.memory.commit_limit_bytes > 0 {
                push(
                    &mut aggs,
                    "mem.commit",
                    snapshot.memory.commit_total_bytes as f64,
                );
            }
            push(&mut aggs, "io.read", snapshot.io.read_bps);
            push(&mut aggs, "io.write", snapshot.io.write_bps);
            push(&mut aggs, "net.rx", snapshot.net.rx_bps);
            push(&mut aggs, "net.tx", snapshot.net.tx_bps);
            for (i, g) in snapshot.gpus.iter().enumerate() {
                if let Some(v) = g.utilization {
                    push(&mut aggs, &gpu_key(i as u32, "util"), v as f64);
                }
                if let Some(v) = g.memory_used_bytes {
                    push(&mut aggs, &gpu_key(i as u32, "mem"), v as f64);
                }
                if let Some(v) = g.temperature_c {
                    push(&mut aggs, &gpu_key(i as u32, "temp"), v as f64);
                }
            }
            for t in &snapshot.temps {
                push(&mut aggs, &temp_key(&t.label), t.celsius as f64);
            }
            if let Some(pct) = snapshot.battery.percent {
                push(&mut aggs, "battery.percent", pct as f64);
            }

            generation += 1;
            let tick = Arc::new(Tick {
                snapshot,
                processes: procs,
                generation,
                paused: false,
            });
            last_published = Some(tick.clone());
            last_procs = tick.processes.clone();
            let _ = self.tick_tx.send(tick);
        }
    }
}
