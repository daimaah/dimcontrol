//! Tauri IPC commands exposed to the UI.

use dc_core::{AlertEvent, MetricDef, ProcessInfo, SeriesResponse, Settings, Snapshot};
use serde::Serialize;
use std::sync::atomic::Ordering;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::state::AppState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub paused: bool,
}

pub fn focus_main(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

/// Toggle pause; syncs tray checkbox and notifies the UI.
pub fn set_paused(app: &AppHandle, paused: bool) {
    let state = app.state::<AppState>();
    state.paused.store(paused, Ordering::Relaxed);
    if let Ok(guard) = state.tray_pause.lock() {
        if let Some(item) = guard.as_ref() {
            let _ = item.set_checked(paused);
        }
    }
    let _ = app.emit("paused", paused);
}

#[tauri::command]
pub fn snapshot(state: State<AppState>) -> Snapshot {
    state.tick_rx.borrow().snapshot.clone()
}

#[tauri::command]
pub fn processes(state: State<AppState>) -> Vec<ProcessInfo> {
    state.tick_rx.borrow().processes.to_vec()
}

#[tauri::command]
pub fn is_paused(state: State<AppState>) -> bool {
    state.paused.load(Ordering::Relaxed)
}

#[tauri::command]
pub fn end_task(pid: u32) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, false, pid)
            .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
        let ok = TerminateProcess(handle, 1);
        let _ = CloseHandle(handle);
        if ok.is_ok() {
            Ok(())
        } else {
            Err("TerminateProcess failed — protected processes require DimControl to run as administrator".into())
        }
    }
}

#[tauri::command]
pub async fn history_range(
    state: State<'_, AppState>,
    metric: String,
    from_ms: i64,
    to_ms: i64,
) -> Result<SeriesResponse, String> {
    let span = (to_ms - from_ms).max(60_000);
    let step_secs: i64 = if span <= 2 * 3_600_000 {
        60
    } else if span <= 24 * 3_600_000 {
        300
    } else if span <= 7 * 86_400_000 {
        900
    } else {
        3600
    };
    let store = state.store.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let guard = store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        guard
            .series(&metric, from_ms, to_ms, step_secs)
            .map(|points| SeriesResponse { points, step_secs })
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn events_list(
    state: State<'_, AppState>,
    unacked_only: Option<bool>,
    limit: Option<u32>,
) -> Result<Vec<AlertEvent>, String> {
    let store = state.store.clone();
    let unacked = unacked_only.unwrap_or(false);
    let limit = limit.unwrap_or(200);
    tauri::async_runtime::spawn_blocking(move || {
        let guard = store
            .lock()
            .map_err(|_| "event store unavailable".to_string())?;
        guard
            .events(unacked, limit)
            .map_err(|e| format!("query events: {e}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn events_ack(state: State<'_, AppState>, id: Option<u64>) -> Result<(), String> {
    let store = state.store.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let guard = store
            .lock()
            .map_err(|_| "event store unavailable".to_string())?;
        let res = match id {
            Some(id) => guard.ack_event(id),
            None => guard.ack_all(),
        };
        res.map(|_| ()).map_err(|e| format!("ack: {e}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Meta key marking the last time the user looked at the Events page.
const EVENTS_VIEWED_KEY: &str = "events_viewed_ms";

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AwayDigest {
    /// Timestamp the digest starts from (the previous "viewed" marker).
    pub since_ms: i64,
    /// Events since that timestamp, summed across kinds.
    pub total: u64,
    /// Per-kind counts (kebab-case kind, count), largest first.
    pub by_kind: Vec<(String, u64)>,
}

/// While-you-were-away digest: events since the last time the Events page
/// was opened. With `advance`, the marker moves to now (the Events page
/// mount); other surfaces pass false so peeking doesn't clear the banner.
#[tauri::command]
pub async fn events_digest(
    state: State<'_, AppState>,
    advance: Option<bool>,
) -> Result<AwayDigest, String> {
    let store = state.store.clone();
    let advance = advance.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let guard = store
            .lock()
            .map_err(|_| "event store unavailable".to_string())?;
        let since = guard
            .meta_get(EVENTS_VIEWED_KEY)
            .ok()
            .flatten()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        let by_kind = guard
            .events_digest_since(since)
            .map_err(|e| format!("digest: {e}"))?;
        let mut rows: Vec<(String, u64)> = by_kind
            .into_iter()
            .map(|(kind, n)| {
                let key = serde_json::to_string(&kind)
                    .unwrap_or_else(|_| "\"resource\"".into())
                    .trim_matches('"')
                    .to_string();
                (key, n)
            })
            .collect();
        rows.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let total = rows.iter().map(|(_, n)| n).sum();
        if advance {
            let _ = guard.meta_set(EVENTS_VIEWED_KEY, &now_ms().to_string());
        }
        Ok(AwayDigest {
            since_ms: since,
            total,
            by_kind: rows,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn settings_get(state: State<AppState>) -> Settings {
    state.settings.read().map(|s| s.clone()).unwrap_or_default()
}

#[tauri::command]
pub fn settings_set(
    app: AppHandle,
    state: State<AppState>,
    settings: Settings,
) -> Result<Settings, String> {
    let mut s = settings;
    let prev_autostart = state
        .settings
        .read()
        .map(|p| p.launch_on_startup)
        .unwrap_or(false);
    s.clamp();
    if s.launch_on_startup != prev_autostart {
        use tauri_plugin_autostart::ManagerExt;
        let manager = app.autolaunch();
        let res = if s.launch_on_startup {
            manager.enable()
        } else {
            manager.disable()
        };
        res.map_err(|e| format!("failed to update launch-on-startup: {e}"))?;
    }
    s.save(&state.settings_path)
        .map_err(|e| format!("failed to save settings: {e}"))?;
    if let Ok(mut guard) = state.settings.write() {
        *guard = s.clone();
    }
    Ok(s)
}

#[tauri::command]
pub fn pause_set(app: AppHandle, paused: bool) {
    set_paused(&app, paused);
}

#[tauri::command]
pub fn metrics_catalog() -> &'static [MetricDef] {
    dc_core::METRICS
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VtStatus {
    pub key_set: bool,
    pub auto_scan: bool,
    pub cached: u64,
}

#[tauri::command]
pub fn vt_status(state: State<AppState>) -> VtStatus {
    let (key_set, auto_scan) = state
        .settings
        .read()
        .map(|s| (!s.virustotal.api_key.is_empty(), s.virustotal.auto_scan))
        .unwrap_or((false, false));
    let cached = state
        .store
        .lock()
        .map(|g| g.vt_count().unwrap_or(0))
        .unwrap_or(0);
    VtStatus {
        key_set,
        auto_scan,
        cached,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnoozeStatus {
    /// Epoch ms when desktop notifications resume (0 = not snoozed).
    pub until_ms: i64,
}

#[tauri::command]
pub fn snooze_status(app: AppHandle) -> SnoozeStatus {
    SnoozeStatus {
        until_ms: crate::state::snoozed_until(&app),
    }
}

/// Snooze desktop notifications for `hours` (None = cancel). Monitoring,
/// event recording and the UI feed continue; only toasts are suppressed.
#[tauri::command]
pub fn snooze_set(app: AppHandle, state: State<AppState>, hours: Option<f64>) -> SnoozeStatus {
    let until = hours
        .filter(|h| *h > 0.0)
        .map(|h| now_ms() + (h * 3_600_000.0) as i64)
        .unwrap_or(0);
    if let Ok(guard) = state.store.lock() {
        let _ = guard.meta_set("snoozed_until_ms", &until.to_string());
    }
    let _ = app.emit("snooze", until);
    SnoozeStatus { until_ms: until }
}

#[tauri::command]
pub fn app_info(app: AppHandle, state: State<AppState>) -> AppInfo {
    AppInfo {
        version: app.package_info().version.to_string(),
        paused: state.paused.load(Ordering::Relaxed),
    }
}

/// Events inside an epoch-ms range for the history graph's alert shields.
#[tauri::command]
pub async fn events_range(
    state: State<'_, AppState>,
    from_ms: i64,
    to_ms: i64,
    limit: Option<u32>,
) -> Result<Vec<AlertEvent>, String> {
    let store = state.store.clone();
    let limit = limit.unwrap_or(2000);
    tauri::async_runtime::spawn_blocking(move || {
        let guard = store
            .lock()
            .map_err(|_| "event store unavailable".to_string())?;
        guard
            .events_range(from_ms, to_ms, limit)
            .map_err(|e| format!("query events: {e}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WelStatus {
    pub enabled: bool,
    pub source_registered: bool,
}

#[tauri::command]
pub fn wel_status(state: State<AppState>) -> WelStatus {
    let enabled = state
        .settings
        .read()
        .map(|s| s.alerts.wel_export)
        .unwrap_or(false);
    WelStatus {
        enabled,
        source_registered: crate::wel::source_registered(),
    }
}

/// Register the "DimControl" Application-log source (one UAC prompt via the
/// elevated helper) so Event Viewer renders the exported alerts verbatim.
#[tauri::command]
pub async fn wel_register_source(state: State<'_, AppState>) -> Result<WelStatus, String> {
    let helper = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("dimcontrol-firewall-helper.exe")))
        .unwrap_or_else(|| std::path::PathBuf::from("dimcontrol-firewall-helper.exe"));
    if !helper.exists() {
        return Err("dimcontrol-firewall-helper.exe not found".into());
    }
    let result = tauri::async_runtime::spawn_blocking(move || {
        crate::firewall::run_elevated_pub(&helper, "--register-event-source")
    })
    .await
    .map_err(|e| e.to_string())??;
    if result != 0 {
        return Err(format!(
            "helper exit code {result} — registration may have failed"
        ));
    }
    Ok(WelStatus {
        enabled: state
            .settings
            .read()
            .map(|s| s.alerts.wel_export)
            .unwrap_or(false),
        source_registered: crate::wel::source_registered(),
    })
}
