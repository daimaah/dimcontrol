//! Firewall IPC: per-app block rules applied through the elevated helper.

use dc_core::{FirewallRule, RuleFile};
use serde::Serialize;
use std::path::PathBuf;
use tauri::State;

use crate::state::AppState;

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FirewallStatus {
    /// Desired rules as stored locally.
    pub rules: Vec<FirewallRule>,
    /// Executables actually blocked in WFP right now (read-only enumeration).
    pub active_blocked: Vec<String>,
    pub helper_found: bool,
    pub error: Option<String>,
}

fn helper_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("dimcontrol-firewall-helper.exe")))
        .unwrap_or_else(|| PathBuf::from("dimcontrol-firewall-helper.exe"))
}

fn data_dir(state: &State<AppState>) -> PathBuf {
    state
        .settings_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_default()
}

fn build_status(state: &State<AppState>) -> FirewallStatus {
    let helper_found = helper_path().exists();
    let guard = match state.store.lock() {
        Ok(g) => g,
        Err(_) => {
            return FirewallStatus {
                rules: vec![],
                active_blocked: vec![],
                helper_found,
                error: Some("history store unavailable".into()),
            }
        }
    };
    let rules = guard.firewall_rules().unwrap_or_default();
    let (active_blocked, error) = match dc_firewall::enumerate_blocked() {
        Ok(v) => (v, None),
        Err(e) => (vec![], Some(e.to_string())),
    };
    FirewallStatus {
        rules,
        active_blocked,
        helper_found,
        error,
    }
}

/// Restore the stored rule to its previous value after a failed apply, so the
/// stored state keeps matching the live WFP state.
fn revert_rule(state: &State<AppState>, app_path: &str, prev: Option<bool>) {
    if let Ok(guard) = state.store.lock() {
        match prev {
            Some(blocked) => {
                let _ = guard.set_firewall_rule(app_path, blocked, now_ms());
            }
            None => {
                let _ = guard.remove_firewall_rule(app_path);
            }
        }
    }
}

#[tauri::command]
pub fn firewall_status(state: State<AppState>) -> FirewallStatus {
    build_status(&state)
}

/// Set (or clear) a block rule for one executable and apply it live through
/// the elevated helper (UAC prompt). The store change is reverted if the
/// helper fails, keeping stored state == live state.
#[tauri::command]
pub fn firewall_set_block(
    state: State<AppState>,
    app_path: String,
    blocked: bool,
) -> Result<FirewallStatus, String> {
    if app_path.trim().is_empty() {
        return Err("empty executable path".into());
    }

    let prev = {
        let guard = state
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        guard
            .firewall_rules()
            .map_err(|e| format!("read rules: {e}"))?
            .into_iter()
            .find(|r| r.app_path == app_path)
            .map(|r| r.blocked)
    };

    {
        let guard = state
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        guard
            .set_firewall_rule(&app_path, blocked, now_ms())
            .map_err(|e| format!("write rule: {e}"))?;
        let blocked_paths = guard
            .firewall_blocked_paths()
            .map_err(|e| format!("read rules: {e}"))?;
        let rules_path = data_dir(&state).join("firewall-rules.json");
        RuleFile::from_paths(&blocked_paths)
            .save(&rules_path)
            .map_err(|e| format!("write rules file: {e}"))?;
    }

    let helper = helper_path();
    if !helper.exists() {
        revert_rule(&state, &app_path, prev);
        return Err("dimcontrol-firewall-helper.exe not found — build the full workspace".into());
    }

    let rules_path = data_dir(&state).join("firewall-rules.json");
    match run_elevated(&helper, &rules_path) {
        Ok(0) => Ok(build_status(&state)),
        Ok(2) => {
            revert_rule(&state, &app_path, prev);
            Err("Administrator approval was declined — the rule was not applied".into())
        }
        Ok(code) => {
            revert_rule(&state, &app_path, prev);
            let detail = read_result_error(&rules_path)
                .unwrap_or_else(|| format!("helper exited with code {code}"));
            Err(format!("firewall apply failed: {detail}"))
        }
        Err(e) => {
            revert_rule(&state, &app_path, prev);
            Err(e)
        }
    }
}

fn read_result_error(rules_path: &std::path::Path) -> Option<String> {
    let result_path = rules_path.with_extension("result.json");
    let bytes = std::fs::read(result_path).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("error")?.as_str().map(|s| s.to_string())
}

/// Launches the helper via a `runas` shell elevation (UAC prompt), waits for
/// it to finish, and returns its exit code.
fn run_elevated(helper: &std::path::Path, rules_path: &std::path::Path) -> Result<u32, String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

    let file_w = wide0(&helper.to_string_lossy());
    let verb_w = wide0("runas");
    let params_w = wide0(&format!("--apply \"{}\"", rules_path.display()));

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: 0, // SW_HIDE — the helper is a headless console app
        ..Default::default()
    };

    // SAFETY: all pointers live across the call; the process handle is closed
    // when the struct drops. The wait timeout covers a slow UAC confirmation.
    unsafe {
        ShellExecuteExW(&mut sei).map_err(|e| {
            let hr = e.code().0 as u32;
            if hr & 0xFFFF == 122 {
                // ERROR_CANCELLED
                "Administrator approval was declined".to_string()
            } else {
                format!("elevation failed: {e}")
            }
        })?;
        if sei.hProcess.is_invalid() {
            return Err("elevation produced no process handle".into());
        }
        // Up to four minutes: the UAC prompt can wait for the user.
        WaitForSingleObject(sei.hProcess, 240_000);
        let mut code = 0u32;
        GetExitCodeProcess(sei.hProcess, &mut code)
            .map_err(|e| format!("read helper exit code: {e}"))?;
        Ok(code)
    }
}

fn wide0(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
