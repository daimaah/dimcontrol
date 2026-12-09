//! Application state: settings, history store, sampler wiring, event bridge.

use dc_core::{ip_scope, AlertEvent, AppTrafficRow, MinuteRow, Settings, Tick, TrafficScope};
use dc_store::Store;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use tauri::menu::CheckMenuItem;
use tauri::{AppHandle, Emitter, Manager, Wry};
use tokio::sync::{mpsc, watch};

use crate::tray::TRAY_ID;

pub struct AppState {
    pub settings: Arc<RwLock<Settings>>,
    /// Lowercased whitelisted startup executables — shared with the sampler's
    /// alert engine and updated by the whitelist commands.
    pub startup_whitelist: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables blocked by the app firewall — shared with the
    /// sampler's alert engine and updated by the firewall commands.
    pub blocked_apps: Arc<RwLock<HashSet<String>>>,
    /// Lowercased executables allowed through a firewall ask prompt — shared
    /// with the sampler's alert engine and updated by the ask commands.
    pub ask_allowed: Arc<RwLock<HashSet<String>>>,
    pub paused: Arc<AtomicBool>,
    pub store: Arc<Mutex<Store>>,
    pub tick_rx: watch::Receiver<Arc<Tick>>,
    pub tray_pause: Mutex<Option<CheckMenuItem<Wry>>>,
    pub settings_path: PathBuf,
    /// LAN inventory ("Things") scan state, owned by the lan module.
    pub lan: crate::lan::LanState,
}

pub fn init(app: &AppHandle) -> Result<AppState, String> {
    let data_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&data_dir).map_err(|e| format!("create data dir: {e}"))?;
    let settings_path = data_dir.join("settings.json");
    let settings = Arc::new(RwLock::new(Settings::load(&settings_path)));
    let store = Arc::new(Mutex::new(
        Store::open(&data_dir.join("history.db")).map_err(|e| format!("open history db: {e}"))?,
    ));
    let paused = Arc::new(AtomicBool::new(false));
    {
        // Durable first-run/ask baseline: persist everything currently
        // running so a restart never re-alerts the existing population as
        // "first runs" and ask-mode only asks about apps that appear
        // afterwards. One sysinfo snapshot + one transaction at startup.
        let mut sys = sysinfo::System::new();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let running: Vec<String> = sys
            .processes()
            .values()
            .filter_map(|p| p.exe().map(|e| e.to_string_lossy().to_string()))
            .filter(|p| !p.is_empty())
            .collect();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        // Synchronous on purpose: the engine's baseline (loaded below) must
        // already include the running population.
        if let Ok(guard) = store.lock() {
            if let Err(e) = guard.seen_apps_insert_many(&running, now) {
                tracing::warn!(error = %e, "baseline persist failed");
            }
        }
    }
    let startup_whitelist = {
        let entries = store
            .lock()
            .map_err(|e| format!("open store: {e}"))?
            .whitelist_list()
            .unwrap_or_default();
        Arc::new(RwLock::new(
            entries
                .into_iter()
                .map(|e| e.app_path)
                .collect::<HashSet<String>>(),
        ))
    };
    // First-run baseline: executables seen running before (persisted).
    let seen_apps = {
        let paths = store
            .lock()
            .map_err(|e| format!("open store: {e}"))?
            .seen_apps_all()
            .unwrap_or_default();
        Arc::new(RwLock::new(paths.into_iter().collect::<HashSet<String>>()))
    };
    // Firewall-blocked executables (persisted rules), shared with the alert
    // engine so blocked connect attempts surface in the event feed.
    let blocked_apps = {
        let paths = store
            .lock()
            .map_err(|e| format!("open store: {e}"))?
            .firewall_blocked_paths()
            .unwrap_or_default();
        Arc::new(RwLock::new(paths.into_iter().collect::<HashSet<String>>()))
    };
    // Firewall ask-mode allow-list (persisted "Allow" answers), shared
    // with the alert engine.
    let ask_allowed = {
        let paths = store
            .lock()
            .map_err(|e| format!("open store: {e}"))?
            .ask_allowed_all()
            .unwrap_or_default();
        Arc::new(RwLock::new(paths.into_iter().collect::<HashSet<String>>()))
    };
    // Version-change monitor baseline: last seen file version per executable
    // (persisted), so an update that happened while DimControl was closed
    // still alerts on the next sweep.
    let version_seed: HashMap<String, String> = store
        .lock()
        .map_err(|e| format!("open store: {e}"))?
        .app_versions_all()
        .unwrap_or_default()
        .into_iter()
        .collect();

    let (tick_tx, tick_rx) = watch::channel(Arc::new(Tick::default()));
    let (alert_tx, alert_rx) = mpsc::channel::<AlertEvent>(256);
    let (batch_tx, batch_rx) = mpsc::channel::<Vec<MinuteRow>>(64);
    let (app_tx, app_rx) = mpsc::channel::<Vec<AppTrafficRow>>(64);
    let (version_tx, version_rx) = mpsc::channel::<Vec<(String, String)>>(64);
    // Machine-wide exact LAN bytes for the current data-plan period,
    // maintained by the scope poller (see monitor.rs).
    let lan_bytes: crate::monitor::LanBytesCell = Arc::new(Mutex::new(0));

    tauri::async_runtime::spawn(
        dc_collect::Sampler::new(
            settings.clone(),
            startup_whitelist.clone(),
            seen_apps.clone(),
            blocked_apps.clone(),
            ask_allowed.clone(),
            version_seed,
            paused.clone(),
            tick_tx,
            alert_tx,
            batch_tx,
            app_tx.clone(),
            version_tx,
        )
        .run(),
    );
    {
        let store = store.clone();
        let settings = settings.clone();
        tauri::async_runtime::spawn(store_writer(store, batch_rx, settings));
    }
    {
        let store = store.clone();
        tauri::async_runtime::spawn(app_traffic_writer(store, app_rx));
    }
    {
        let store = store.clone();
        tauri::async_runtime::spawn(version_writer(store, version_rx));
    }
    {
        let app_tx = app_tx.clone();
        let tick_rx = tick_rx.clone();
        let settings2 = settings.clone();
        let lan_bytes = lan_bytes.clone();
        tauri::async_runtime::spawn(scope_traffic_poller(app_tx, tick_rx, settings2, lan_bytes));
    }
    {
        let handle = app.clone();
        let tick_rx = tick_rx.clone();
        let store = store.clone();
        tauri::async_runtime::spawn(forwarder(handle, tick_rx, alert_rx, store));
    }
    {
        let handle = app.clone();
        let tick_rx = tick_rx.clone();
        let settings2 = settings.clone();
        let lan_bytes = lan_bytes.clone();
        crate::monitor::spawn_data_plan(handle, settings2, tick_rx, lan_bytes);
    }
    {
        let handle = app.clone();
        let tick_rx = tick_rx.clone();
        let settings2 = settings.clone();
        crate::monitor::spawn_vt(handle, settings2, tick_rx);
    }
    {
        let store2 = store.clone();
        let tick_rx = tick_rx.clone();
        crate::monitor::spawn_rule_activity(store2, tick_rx);
    }

    Ok(AppState {
        settings,
        startup_whitelist,
        blocked_apps,
        ask_allowed,
        paused,
        store,
        tick_rx,
        tray_pause: Mutex::new(None),
        settings_path,
        lan: crate::lan::LanState::new(),
    })
}

/// Flush per-app traffic minutes into the store.
async fn app_traffic_writer(store: Arc<Mutex<Store>>, mut rx: mpsc::Receiver<Vec<AppTrafficRow>>) {
    while let Some(rows) = rx.recv().await {
        let st = store.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || {
            if let Ok(guard) = st.lock() {
                if let Err(e) = guard.insert_app_traffic(&rows) {
                    tracing::warn!(error = %e, "app traffic insert failed");
                }
            }
        })
        .await;
    }
}

/// Persist the version watcher's fresh (path, version) pairs — both silent
/// adoptions and detected changes — so the baseline survives restarts.
async fn version_writer(store: Arc<Mutex<Store>>, mut rx: mpsc::Receiver<Vec<(String, String)>>) {
    while let Some(rows) = rx.recv().await {
        let st = store.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || {
            if let Ok(guard) = st.lock() {
                let now = now_ms();
                for (path, version) in rows {
                    if let Err(e) = guard.app_version_set(&path, &version, now) {
                        tracing::warn!(error = %e, "app version persist failed");
                    }
                }
            }
        })
        .await;
    }
}

/// Poll interval for the exact-traffic (LAN/WAN split) poller.
const SCOPE_POLL_MS: u64 = 15_000;

/// While the elevated ETW session runs, diff its cumulative per-pid/per-host
/// snapshot between polls, classify every remote host as LAN or WAN
/// ([`dc_core::ip_scope`]), and persist per-minute exact rows so the Traffic
/// page can draw the split even after the session is gone.
async fn scope_traffic_poller(
    app_tx: mpsc::Sender<Vec<AppTrafficRow>>,
    tick_rx: watch::Receiver<Arc<Tick>>,
    settings: Arc<RwLock<Settings>>,
    lan_bytes: crate::monitor::LanBytesCell,
) {
    use crate::traffic::read_snapshot;

    // Previous cumulative snapshot (per pid → per host → [sent, recv]).
    let mut prev: Option<dc_core::TrafficSnapshot> = None;
    // (app basename, scope) → bytes accumulated in the current minute.
    let mut accum: HashMap<(String, TrafficScope), u64> = HashMap::new();
    let mut current_minute = 0i64;
    // Period the lan_bytes cell belongs to; rollover zeroes it.
    let mut lan_period_start = 0i64;

    loop {
        tokio::time::sleep(std::time::Duration::from_millis(SCOPE_POLL_MS)).await;
        let Some(snap) = read_snapshot() else {
            prev = None;
            continue;
        };
        let alive = (0..15_000).contains(&(now_ms() - snap.updated_ms));
        if !alive {
            prev = None;
            continue;
        }
        // A restarted helper resets the cumulative totals: drop the baseline.
        if prev
            .as_ref()
            .is_some_and(|p| p.session_start_ms != snap.session_start_ms)
        {
            prev = None;
        }

        let now = now_ms();
        let now_minute = now / 60_000;
        if current_minute == 0 {
            current_minute = now_minute;
        }
        // Reset the Data Plan's LAN cell at period rollover.
        let period = settings
            .read()
            .map(|s| s.data_plan.period)
            .unwrap_or(dc_core::DataPlanPeriod::Month);
        let period_start = dc_core::period_start_ms(now, period);
        if period_start != lan_period_start {
            lan_period_start = period_start;
            if let Ok(mut cell) = lan_bytes.lock() {
                *cell = 0;
            }
        }

        if let Some(prev_snap) = &prev {
            // pid → app basename from the latest process table.
            let tick = tick_rx.borrow().clone();
            let mut pid_app: HashMap<u32, &str> = HashMap::new();
            for p in tick.processes.iter() {
                let base = p
                    .path
                    .as_deref()
                    .and_then(|path| path.rsplit(['\\', '/']).next())
                    .unwrap_or(&p.name);
                pid_app.entry(p.pid).or_insert(base);
            }
            let kernel = "System (kernel)";

            for (pid_str, t) in &snap.processes {
                let Ok(pid) = pid_str.parse::<u32>() else {
                    continue;
                };
                let Some(prev_t) = prev_snap.processes.get(pid_str) else {
                    continue;
                };
                let app = pid_app
                    .get(&pid)
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| kernel.to_string());
                for (ip, &[sent, recv]) in &t.hosts {
                    let Some(&[prev_sent, prev_recv]) = prev_t.hosts.get(ip) else {
                        continue;
                    };
                    let delta = sent.saturating_sub(prev_sent) + recv.saturating_sub(prev_recv);
                    if delta == 0 {
                        continue;
                    }
                    let scope = ip_scope(ip);
                    if scope == TrafficScope::Total {
                        // Not classifiable (shouldn't happen for parsed IPs).
                        continue;
                    }
                    *accum.entry((app.clone(), scope)).or_insert(0) += delta;
                }
            }
        }
        prev = Some(snap);

        // Minute roll: flush the accumulated exact rows and credit the
        // Data Plan's exclude-LAN cell with this minute's LAN-side bytes.
        if now_minute != current_minute {
            if !accum.is_empty() {
                let mut lan_flushed: u64 = 0;
                let rows: Vec<AppTrafficRow> = accum
                    .drain()
                    .map(|((app, scope), bytes)| {
                        if scope == TrafficScope::Lan {
                            lan_flushed += bytes;
                        }
                        AppTrafficRow {
                            ts_minute: current_minute,
                            app,
                            bytes,
                            scope,
                        }
                    })
                    .collect();
                if lan_flushed > 0 {
                    if let Ok(mut cell) = lan_bytes.lock() {
                        *cell = cell.saturating_add(lan_flushed);
                    }
                }
                let _ = app_tx.send(rows).await;
            }
            current_minute = now_minute;
        }
    }
}

async fn store_writer(
    store: Arc<Mutex<Store>>,
    mut rx: mpsc::Receiver<Vec<MinuteRow>>,
    settings: Arc<RwLock<Settings>>,
) {
    let mut last_prune = 0i64;
    while let Some(rows) = rx.recv().await {
        let st = store.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || {
            if let Ok(guard) = st.lock() {
                if let Err(e) = guard.insert_minutes(&rows) {
                    tracing::warn!(error = %e, "history insert failed");
                }
            }
        })
        .await;

        let now = now_ms();
        if now - last_prune > 24 * 3_600_000 {
            last_prune = now;
            let days = settings
                .read()
                .map(|s| s.history_retention_days)
                .unwrap_or(30);
            let st = store.clone();
            let _ = tauri::async_runtime::spawn_blocking(move || {
                if let Ok(guard) = st.lock() {
                    match guard.prune(days) {
                        Ok(n) => tracing::info!(pruned = n, "history pruned"),
                        Err(e) => tracing::warn!(error = %e, "history prune failed"),
                    }
                }
            })
            .await;
        }
    }
}

async fn forwarder(
    app: AppHandle,
    mut tick_rx: watch::Receiver<Arc<Tick>>,
    mut alert_rx: mpsc::Receiver<AlertEvent>,
    store: Arc<Mutex<Store>>,
) {
    let mut counter = 0u64;
    loop {
        tokio::select! {
            changed = tick_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                counter += 1;
                let tick = tick_rx.borrow().clone();
                if tick.generation == 0 {
                    continue;
                }
                let _ = app.emit("snapshot", &tick.snapshot);
                if counter.is_multiple_of(2) {
                    let _ = app.emit("processes", &tick.processes);
                }
                update_tray_tooltip(&app, &tick.snapshot);
            }
            Some(ev) = async { alert_rx.recv().await } => {
                let ev = persist_event(&app, store.clone(), ev).await;
                let _ = app.emit("alert", &ev);
                if ev.kind == dc_core::AlertKind::AskBlock {
                    // Asks must not be missed: native toast with Allow/Block
                    // buttons, plus focus (visible window) or taskbar flash
                    // (hidden window) so the in-app prompt gets seen.
                    if snoozed_until(&app) <= now_ms() {
                        crate::native_toast::ask(
                            ev.app_path.clone().unwrap_or_default(),
                            ev.id,
                            ev.title.clone(),
                            ev.message.clone(),
                        );
                        grab_attention(&app);
                    }
                } else {
                    toast(&app, &ev);
                }
            }
            else => break,
        }
    }
}

pub(crate) async fn persist_event(
    app: &AppHandle,
    store: Arc<Mutex<Store>>,
    mut ev: AlertEvent,
) -> AlertEvent {
    let wel_on = app
        .try_state::<AppState>()
        .map(|s| {
            s.settings
                .read()
                .map(|st| st.alerts.wel_export)
                .unwrap_or(false)
        })
        .unwrap_or(false);
    let ev_ref = ev.clone();
    let id = tauri::async_runtime::spawn_blocking(move || {
        let guard = store.lock().ok()?;
        let id = guard.insert_event(&ev_ref).ok();
        // First-run alerts extend the persisted baseline so the same
        // executable never alerts again.
        if ev_ref.kind == dc_core::AlertKind::FirstRun {
            if let Some(path) = &ev_ref.app_path {
                let _ = guard.seen_apps_insert(path, ev_ref.timestamp_ms);
            }
        }
        id
    })
    .await
    .ok()
    .flatten();
    if let Some(id) = id {
        ev.id = id;
    }
    if wel_on {
        // Best-effort mirror; never blocks or fails the alert path.
        let sev = ev.severity;
        let (title, message) = (ev.title.clone(), ev.message.clone());
        tauri::async_runtime::spawn_blocking(move || {
            crate::wel::write_alert(sev, &title, &message);
        });
    }
    ev
}

pub(crate) fn toast(app: &AppHandle, ev: &AlertEvent) {
    use tauri_plugin_notification::NotificationExt;
    // Snooze suppresses desktop notifications only — events keep being
    // recorded, emitted to the UI, and persisted.
    if snoozed_until(app) > now_ms() {
        return;
    }
    let _ = app
        .notification()
        .builder()
        .title(format!("DimControl — {}", ev.title))
        .body(&ev.message)
        .show();
}

/// The snoozed-until epoch ms (0 = not snoozed), read from the store's meta
/// table so a snooze survives restarts.
pub(crate) fn snoozed_until(app: &AppHandle) -> i64 {
    app.try_state::<AppState>()
        .and_then(|state| {
            state
                .store
                .lock()
                .ok()
                .and_then(|g| g.meta_get("snoozed_until_ms").ok().flatten())
        })
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
}

/// Draw the user's eye to an ask: focus the window when it is visible,
/// flash the taskbar button when it is hidden. Never force-shows — a
/// hidden window keeps monitoring quietly until the user is ready.
fn grab_attention(app: &AppHandle) {
    let Some(win) = app.get_webview_window("main") else {
        return;
    };
    let visible = win.is_visible().unwrap_or(false);
    if visible {
        let _ = win.unminimize();
        let _ = win.set_focus();
        return;
    }
    #[cfg(windows)]
    {
        use windows::Win32::UI::WindowsAndMessaging::{
            FlashWindowEx, FLASHWINFO, FLASHW_ALL, FLASHW_TIMERNOFG,
        };
        if let Ok(hwnd) = win.hwnd() {
            // tauri's HWND is windows-0.62's type; ours is 0.58's. Both wrap
            // the same raw handle.
            let hwnd = windows::Win32::Foundation::HWND(hwnd.0);
            let info = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd,
                dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
                uCount: 0,
                dwTimeout: 0,
            };
            let _ = unsafe { FlashWindowEx(&info) };
        }
    }
}

fn update_tray_tooltip(app: &AppHandle, snap: &dc_core::Snapshot) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let mem_pct = if snap.memory.total_bytes > 0 {
        100.0 * snap.memory.used_bytes as f32 / snap.memory.total_bytes as f32
    } else {
        0.0
    };
    let _ = tray.set_tooltip(Some(format!(
        "DimControl — CPU {:.0}% · RAM {:.0}%",
        snap.cpu.usage, mem_pct
    )));
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
