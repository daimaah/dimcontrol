//! Startup whitelist IPC: manage approved autostart executables.

use dc_core::WhitelistEntry;
use tauri::State;

use crate::state::AppState;

#[tauri::command]
pub fn startup_whitelist_list(state: State<AppState>) -> Vec<WhitelistEntry> {
    state
        .store
        .lock()
        .ok()
        .and_then(|g| g.whitelist_list().ok())
        .unwrap_or_default()
}

#[tauri::command]
pub fn startup_whitelist_add(state: State<AppState>, app_path: String) -> Result<(), String> {
    let path = app_path.trim().to_lowercase();
    if path.is_empty() {
        return Err("empty path".into());
    }
    let now = now_ms();
    state
        .store
        .lock()
        .map_err(|_| "history store unavailable".to_string())?
        .whitelist_add(&path, now)
        .map_err(|e| format!("whitelist add: {e}"))?;
    if let Ok(mut set) = state.startup_whitelist.write() {
        set.insert(path);
    }
    Ok(())
}

#[tauri::command]
pub fn startup_whitelist_remove(state: State<AppState>, app_path: String) -> Result<(), String> {
    let path = app_path.trim().to_lowercase();
    state
        .store
        .lock()
        .map_err(|_| "history store unavailable".to_string())?
        .whitelist_remove(&path)
        .map_err(|e| format!("whitelist remove: {e}"))?;
    if let Ok(mut set) = state.startup_whitelist.write() {
        set.remove(&path);
    }
    Ok(())
}

/// Trust everything currently autostarting: whitelist every executable found
/// in the live startup scan.
#[tauri::command]
pub fn startup_whitelist_seed(state: State<AppState>) -> Result<usize, String> {
    let now = now_ms();
    let exes = dc_alerts::startup::scan()
        .iter()
        .filter_map(|item| dc_alerts::startup::extract_exe(item))
        .map(|p| p.to_lowercase())
        .collect::<Vec<_>>();
    {
        let guard = state
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        for exe in &exes {
            guard
                .whitelist_add(exe, now)
                .map_err(|e| format!("whitelist add: {e}"))?;
        }
    }
    if let Ok(mut set) = state.startup_whitelist.write() {
        set.extend(exes.iter().cloned());
    }
    Ok(exes.len())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
