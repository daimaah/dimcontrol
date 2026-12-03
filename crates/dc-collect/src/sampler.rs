//! The sampler loop: drives all collectors once per interval, produces
//! `Tick`s for the UI, minute aggregates for the history store, and feeds
//! the alert engine.

use dc_alerts::AlertEngine;
use dc_core::{gpu_key, temp_key, AlertEvent, IoInfo, MinuteRow, Settings, Snapshot, Tick};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};

use crate::{battery, gpu, netstat, pdh, system, temps};

pub struct Sampler {
    settings: Arc<RwLock<Settings>>,
    /// Lowercased whitelisted startup executables, shared with the app layer
    /// (which updates it when the user edits the whitelist).
    startup_whitelist: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables seen running before (first-run baseline),
    /// loaded from the store by the app layer and persisted by it.
    seen_apps: Arc<RwLock<HashSet<String>>>,
    paused: Arc<AtomicBool>,
    tick_tx: watch::Sender<Arc<Tick>>,
    alert_tx: mpsc::Sender<AlertEvent>,
    batch_tx: mpsc::Sender<Vec<MinuteRow>>,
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
        paused: Arc<AtomicBool>,
        tick_tx: watch::Sender<Arc<Tick>>,
        alert_tx: mpsc::Sender<AlertEvent>,
        batch_tx: mpsc::Sender<Vec<MinuteRow>>,
    ) -> Self {
        Self {
            settings,
            startup_whitelist,
            seen_apps,
            paused,
            tick_tx,
            alert_tx,
            batch_tx,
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
        );

        let mut aggs: HashMap<String, MinuteAgg> = HashMap::new();
        let mut current_minute = 0i64;
        let mut generation = 0u64;
        let mut last_tick_at = Instant::now();
        let mut last_tick: Option<Tick> = None;
        // None until the first decision so the initial tick emits cleanly.
        let mut was_paused: Option<bool> = None;

        loop {
            let interval_ms = self
                .settings
                .read()
                .map(|s| s.sample_interval_ms)
                .unwrap_or(1000);
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;

            let paused = self.paused.load(Ordering::Relaxed);
            if was_paused != Some(paused) {
                was_paused = Some(paused);
                // Reset the rate baseline so the resume sample is not a spike.
                last_tick_at = Instant::now();
            }
            if paused {
                if let Some(t) = last_tick.as_ref().filter(|t| !t.paused) {
                    let mut t = t.clone();
                    t.paused = true;
                    let _ = self.tick_tx.send(Arc::new(t));
                }
                continue;
            }

            let elapsed = last_tick_at.elapsed();
            last_tick_at = Instant::now();
            let now_ms = now_ms_i64();

            let (cpu, mut memory, disks, net, mut procs) = sys.refresh(elapsed);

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

            let conn_map = netstat::connections_by_pid();
            for p in &mut procs {
                if let Some(cs) = conn_map.get(&p.pid) {
                    p.connections = cs.clone();
                }
            }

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

            for ev in engine.check(&snapshot, &procs, now_ms) {
                let _ = self.alert_tx.send(ev).await;
            }

            generation += 1;
            let tick = Tick {
                snapshot,
                processes: procs,
                generation,
                paused: false,
            };
            last_tick = Some(tick.clone());
            let _ = self.tick_tx.send(Arc::new(tick));
        }
    }
}
