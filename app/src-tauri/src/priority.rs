//! Per-process priority control and priority pinning rules.

use dc_core::{PriorityClass, PriorityRule};
use std::time::Duration;
use tauri::{AppHandle, Manager, State};

use crate::state::AppState;

#[tauri::command]
pub fn set_process_priority(pid: u32, priority: PriorityClass) -> Result<PriorityClass, String> {
    dc_collect::process_priority::set(pid, priority)?;
    Ok(priority)
}

#[tauri::command]
pub fn priority_rules(state: State<AppState>) -> Vec<PriorityRule> {
    state
        .store
        .lock()
        .ok()
        .and_then(|g| g.priority_rules().ok())
        .unwrap_or_default()
}

/// Set (or clear, with `priority: null`) the pinning rule for an executable.
#[tauri::command]
pub fn set_priority_rule(
    state: State<AppState>,
    app_path: String,
    priority: Option<PriorityClass>,
) -> Result<Vec<PriorityRule>, String> {
    let now = now_ms();
    {
        let guard = state
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        match priority {
            Some(class) => guard
                .set_priority_rule(&app_path, class, now)
                .map_err(|e| format!("write rule: {e}"))?,
            None => {
                guard
                    .remove_priority_rule(&app_path)
                    .map_err(|e| format!("remove rule: {e}"))?;
            }
        }
    }
    rules_or_empty(&state)
}

/// Polling re-apply loop: every 2 s, for each pinning rule, force the target
/// priority onto every matching process. This "pins" new launches within one
/// interval without an admin-only process-start watcher.
pub fn spawn_pinning(app: AppHandle) {
    let store = app.state::<AppState>().store.clone();
    let tick_rx = app.state::<AppState>().tick_rx.clone();
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            let rules = {
                let Ok(guard) = store.lock() else { continue };
                guard.priority_rules().unwrap_or_default()
            };
            if rules.is_empty() {
                continue;
            }
            let tick = tick_rx.borrow().clone();
            if tick.generation == 0 || tick.paused {
                continue;
            }
            for rule in &rules {
                let target = rule.app_path.to_lowercase();
                for p in tick.processes.iter().filter(|p| {
                    p.path
                        .as_deref()
                        .map(|p| p.to_lowercase() == target)
                        .unwrap_or(false)
                }) {
                    if p.priority_class != Some(rule.priority) {
                        if let Err(e) = dc_collect::process_priority::set(p.pid, rule.priority) {
                            tracing::debug!(pid = p.pid, error = %e, "priority pin re-apply pending");
                        }
                    }
                }
            }
        }
    });
}

fn rules_or_empty(state: &State<AppState>) -> Result<Vec<PriorityRule>, String> {
    let guard = state
        .store
        .lock()
        .map_err(|_| "history store unavailable".to_string())?;
    guard
        .priority_rules()
        .map_err(|e| format!("read rules: {e}"))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
