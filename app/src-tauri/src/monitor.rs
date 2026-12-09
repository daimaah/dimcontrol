//! Background monitors that live in the app layer (not the sampler):
//! the machine-wide Data Plan quota, VirusTotal reputation lookups, and
//! firewall-rule activity stamping. Each owns a cadence; alerts flow
//! through the same persist + emit + toast path as engine events.

use crate::state::{persist_event, toast, AppState};
use dc_core::{period_start_ms, AlertEvent, AlertKind, DataPlanPeriod, Settings, Severity};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::watch;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Machine-wide bytes recorded by the exact (ETW) scope poller for the
/// CURRENT data-plan period — LAN-side only. The data-plan monitor
/// subtracts these when `exclude_lan` is on. Reset by the poller on period
/// rollover.
pub type LanBytesCell = Arc<Mutex<u64>>;

/// Fire one alert through the standard path.
async fn raise(app: &AppHandle, ev: AlertEvent) {
    let ev = persist_event(app, app.state::<AppState>().store.clone(), ev).await;
    let _ = app.emit("alert", &ev);
    toast(app, &ev);
}

/// Machine-wide Data Plan: accumulate the always-on estimate (sum of the
/// per-process IO-counter rates × tick duration, same methodology as the
/// engine's per-app quota) per Day/Week/Month period and warn once per
/// period when the quota is exceeded. With `exclude_lan`, the exact LAN
/// bytes recorded by the ETW scope poller are subtracted first.
pub fn spawn_data_plan(
    app: AppHandle,
    settings: Arc<std::sync::RwLock<Settings>>,
    mut tick_rx: watch::Receiver<Arc<dc_core::Tick>>,
    lan_bytes: LanBytesCell,
) {
    tauri::async_runtime::spawn(async move {
        let mut period_start = 0i64;
        let mut accumulated: u64 = 0;
        let mut alerted = false;
        let mut last_ts = 0i64;
        // A pause/sleep gap must not mass-credit stale rates.
        const DT_CAP_MS: i64 = 15_000;

        loop {
            if tick_rx.changed().await.is_err() {
                break;
            }
            let tick = tick_rx.borrow().clone();
            if tick.generation == 0 || tick.paused {
                continue;
            }
            let ts = tick.snapshot.timestamp_ms;
            let cfg = settings
                .read()
                .map(|s| s.data_plan.clone())
                .unwrap_or_default();
            if cfg.quota_bytes == 0 {
                // Disabled: reset state so re-enabling starts clean.
                accumulated = 0;
                alerted = false;
                last_ts = ts;
                period_start = period_start_ms(ts, cfg.period);
                continue;
            }
            let start = period_start_ms(ts, cfg.period);
            if start != period_start {
                period_start = start;
                accumulated = 0;
                alerted = false;
            }
            let dt = if last_ts == 0 {
                0
            } else {
                (ts - last_ts).clamp(0, DT_CAP_MS)
            };
            last_ts = ts;
            if dt > 0 {
                let rate: f64 = tick
                    .processes
                    .iter()
                    .map(|p| p.net_bps)
                    .sum::<f64>()
                    .max(0.0);
                accumulated = accumulated.saturating_add((rate * (dt as f64 / 1000.0)) as u64);
            }
            if alerted {
                continue;
            }
            let effective = if cfg.exclude_lan {
                let lan = lan_bytes.lock().map(|c| *c).unwrap_or(0);
                accumulated.saturating_sub(lan)
            } else {
                accumulated
            };
            if effective >= cfg.quota_bytes {
                alerted = true;
                let period_word = match cfg.period {
                    DataPlanPeriod::Day => "today",
                    DataPlanPeriod::Week => "this week",
                    DataPlanPeriod::Month => "this month",
                };
                raise(
                    &app,
                    AlertEvent {
                        id: 0,
                        timestamp_ms: now_ms(),
                        kind: AlertKind::DataPlan,
                        severity: Severity::Warning,
                        title: "Data plan quota reached".into(),
                        message: format!(
                            "The machine has transferred about {} {} (machine-wide estimate{}).",
                            human_bytes(effective as f64),
                            period_word,
                            if cfg.exclude_lan {
                                "; LAN traffic excluded via the ETW session"
                            } else {
                                ""
                            }
                        ),
                        acknowledged: false,
                        app_path: None,
                    },
                )
                .await;
            }
        }
    });
}

/// VirusTotal reputation: every 30 s, look up (hash-only) up to two
/// network-active executables that have no cached verdict. Flagged files
/// alert once per hash. Public-API friendly: ~2 requests/minute, ≤400/day.
pub fn spawn_vt(
    app: AppHandle,
    settings: Arc<std::sync::RwLock<Settings>>,
    tick_rx: watch::Receiver<Arc<dc_core::Tick>>,
) {
    tauri::async_runtime::spawn(async move {
        let mut day_key = 0i64;
        let mut lookups_today: u32 = 0;
        const DAILY_CAP: u32 = 400;
        const PER_TICK_LOOKUPS: usize = 2;

        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let (api_key, auto_scan) = {
                let s = settings.read().map(|s| s.virustotal.clone());
                match s {
                    Ok(vt) => (vt.api_key, vt.auto_scan),
                    Err(_) => (String::new(), false),
                }
            };
            if api_key.is_empty() || !auto_scan {
                continue;
            }
            let now = now_ms();
            let today = now.div_euclid(86_400_000);
            if today != day_key {
                day_key = today;
                lookups_today = 0;
            }
            if lookups_today >= DAILY_CAP {
                continue;
            }

            // Candidates: distinct executable paths currently using the
            // network. Paths with a fresh cached verdict are skipped WITHOUT
            // re-hashing (the store is indexed by path; hashing a 200 MB
            // browser binary every cycle would be real IO).
            let tick = tick_rx.borrow().clone();
            let state = app.state::<AppState>();
            let mut candidates: Vec<String> = Vec::new();
            for p in tick.processes.iter() {
                let Some(path) = &p.path else { continue };
                let busy = p.net_bps > 0.0 || !p.connections.is_empty();
                if busy && !candidates.iter().any(|c| c.eq_ignore_ascii_case(path)) {
                    candidates.push(path.clone());
                }
            }
            let store = state.store.clone();
            let mut skip: HashSet<String> = HashSet::new();
            {
                let guard = store.lock().ok();
                if let Some(g) = guard {
                    for path in &candidates {
                        if let Some((_, verdict, _, _, checked_ms)) =
                            g.vt_get_by_path(path).unwrap_or(None)
                        {
                            let fresh_clean =
                                verdict == "clean" && now - checked_ms < 7 * 86_400_000;
                            // Flagged files keep their verdict (and alert
                            // state); unknown files retry on a later cycle.
                            if fresh_clean || verdict != "unknown" {
                                skip.insert(path.to_lowercase());
                            }
                        }
                    }
                }
            }
            candidates.retain(|path| !skip.contains(&path.to_lowercase()));
            let known_hashes: HashSet<String> = {
                let guard = store.lock().ok();
                match guard {
                    Some(g) => g.vt_all_hashes().unwrap_or_default().into_iter().collect(),
                    None => HashSet::new(),
                }
            };
            for path in candidates.into_iter().take(PER_TICK_LOOKUPS) {
                let Some(hash) = sha256_file(&path) else {
                    continue;
                };
                if known_hashes.contains(&hash) {
                    // Same file already judged under a different path —
                    // cache the path mapping without a new API call.
                    if let Ok(guard) = store.lock() {
                        if let Some((_, verdict, positives, total, checked)) =
                            vt_cached_by_hash(&guard, &hash)
                        {
                            let _ =
                                guard.vt_upsert(&hash, &path, &verdict, positives, total, checked);
                        }
                    }
                    continue;
                }
                lookups_today += 1;
                match vt_lookup(&api_key, &hash).await {
                    Some((verdict, positives, total)) => {
                        let flagged = verdict != "clean" && verdict != "unknown";
                        if let Ok(guard) = store.lock() {
                            let _ =
                                guard.vt_upsert(&hash, &path, &verdict, positives, total, now_ms());
                        }
                        if flagged {
                            let name = path.rsplit(['\\', '/']).next().unwrap_or(&path);
                            let severity = if positives >= 5 {
                                Severity::Critical
                            } else {
                                Severity::Warning
                            };
                            let (title, word) = if verdict == "malicious" {
                                ("VirusTotal: malicious file", "flag it malicious")
                            } else {
                                ("VirusTotal: suspicious file", "flag it suspicious")
                            };
                            raise(
                                &app,
                                AlertEvent {
                                    id: 0,
                                    timestamp_ms: now_ms(),
                                    kind: AlertKind::VirusTotal,
                                    severity,
                                    title: title.into(),
                                    message: format!(
                                        "{positives}/{total} VirusTotal engines {word} — {name} is running and using the network."
                                    ),
                                    acknowledged: false,
                                    app_path: Some(path.clone()),
                                },
                            )
                            .await;
                        }
                    }
                    None => {
                        // Network/API failure: brief backoff via the loop's
                        // 30 s cadence; nothing cached so it retries.
                    }
                }
                if lookups_today >= DAILY_CAP {
                    break;
                }
            }
        }
    });
}

/// SHA-256 of a file (the ONLY thing VirusTotal ever receives).
fn sha256_file(path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Some(format!("{:x}", hasher.finalize()))
}

/// Cached verdict for a hash, if the store has one.
fn vt_cached_by_hash(
    guard: &std::sync::MutexGuard<'_, dc_store::Store>,
    hash: &str,
) -> Option<dc_store::VtVerdictRow> {
    // The vt_verdicts table is keyed by hash; check membership first so a
    // miss stays a cheap lookup.
    guard
        .vt_all_hashes()
        .ok()?
        .iter()
        .any(|h| h == hash)
        .then_some(())?;
    guard.vt_get_by_hash(hash).ok().flatten()
}

/// One VirusTotal file lookup. Returns (verdict, positives, total).
/// None = network error or unexpected response (nothing cached, retried).
async fn vt_lookup(api_key: &str, sha256: &str) -> Option<(String, u32, u32)> {
    let key = api_key.to_string();
    let hash = sha256.to_string();
    let result = tauri::async_runtime::spawn_blocking(move || {
        // Boxed: ureq::Error is large enough that clippy flags the closure.
        ureq::get(&format!("https://www.virustotal.com/api/v3/files/{hash}"))
            .timeout(std::time::Duration::from_secs(20))
            .set("x-apikey", &key)
            .call()
            .map_err(Box::new)
    })
    .await
    .ok()?;

    let resp = match result {
        Ok(r) => r,
        // 404 = the hash is unknown to VirusTotal (not a failure).
        Err(e) if matches!(*e, ureq::Error::Status(404, _)) => {
            return Some(("unknown".to_string(), 0, 0))
        }
        Err(_) => return None,
    };
    let body: serde_json::Value = serde_json::from_str(&resp.into_string().ok()?).ok()?;
    let stats = body
        .pointer("/data/attributes/last_analysis_stats")?
        .clone();
    let malicious = stats.get("malicious")?.as_u64()? as u32;
    let suspicious = stats.get("suspicious")?.as_u64()? as u32;
    let undetected = stats.get("undetected")?.as_u64()? as u32;
    let harmless = stats.get("harmless")?.as_u64()? as u32;
    let total = malicious + suspicious + undetected + harmless;
    let verdict = if malicious > 0 {
        "malicious"
    } else if suspicious > 0 {
        "suspicious"
    } else if total > 0 {
        "clean"
    } else {
        "unknown"
    };
    Some((verdict.to_string(), malicious + suspicious, total))
}

/// Stamp `last_active_ms` on firewall rules whose executables are currently
/// running — the rule-cleanup signal ("inactive for 30 days").
pub fn spawn_rule_activity(
    store: Arc<std::sync::Mutex<dc_store::Store>>,
    mut tick_rx: watch::Receiver<Arc<dc_core::Tick>>,
) {
    tauri::async_runtime::spawn(async move {
        let mut last = 0i64;
        loop {
            if tick_rx.changed().await.is_err() {
                break;
            }
            let now = now_ms();
            if now - last < 10 * 60_000 {
                continue;
            }
            last = now;
            let tick = tick_rx.borrow().clone();
            let paths: Vec<String> = tick
                .processes
                .iter()
                .filter_map(|p| p.path.clone())
                .collect();
            if paths.is_empty() {
                continue;
            }
            let st = store.clone();
            let _ = tauri::async_runtime::spawn_blocking(move || {
                if let Ok(guard) = st.lock() {
                    let _ = guard.firewall_touch_active(&paths, now);
                }
            })
            .await;
        }
    });
}

fn human_bytes(n: f64) -> String {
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
