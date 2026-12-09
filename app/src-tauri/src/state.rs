//! Application state: settings, history store, sampler wiring, event bridge.

use dc_core::{AlertEvent, AppTrafficRow, MinuteRow, Settings, Tick};
use dc_store::Store;
use std::collections::HashSet;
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

    let (tick_tx, tick_rx) = watch::channel(Arc::new(Tick::default()));
    let (alert_tx, alert_rx) = mpsc::channel::<AlertEvent>(256);
    let (batch_tx, batch_rx) = mpsc::channel::<Vec<MinuteRow>>(64);
    let (app_tx, app_rx) = mpsc::channel::<Vec<AppTrafficRow>>(64);

    tauri::async_runtime::spawn(
        dc_collect::Sampler::new(
            settings.clone(),
            startup_whitelist.clone(),
            seen_apps.clone(),
            blocked_apps.clone(),
            paused.clone(),
            tick_tx,
            alert_tx,
            batch_tx,
            app_tx,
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
        let handle = app.clone();
        let tick_rx = tick_rx.clone();
        let store = store.clone();
        tauri::async_runtime::spawn(forwarder(handle, tick_rx, alert_rx, store));
    }

    Ok(AppState {
        settings,
        startup_whitelist,
        blocked_apps,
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
                let ev = persist_event(store.clone(), ev).await;
                let _ = app.emit("alert", &ev);
                toast(&app, &ev);
            }
            else => break,
        }
    }
}

pub(crate) async fn persist_event(store: Arc<Mutex<Store>>, mut ev: AlertEvent) -> AlertEvent {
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
    ev
}

pub(crate) fn toast(app: &AppHandle, ev: &AlertEvent) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app
        .notification()
        .builder()
        .title(format!("DimControl — {}", ev.title))
        .body(&ev.message)
        .show();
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
