//! Firewall IPC: per-app block rules applied through the elevated helper.

use dc_core::{AlertEvent, AlertKind, FirewallRule, RuleFile, Severity};
use serde::Serialize;
use std::path::PathBuf;
use tauri::{AppHandle, Emitter, State};

use crate::state::AppState;

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FirewallStatus {
    /// Desired rules as stored locally.
    pub rules: Vec<FirewallRule>,
    /// Executables actually blocked in WFP as of the last apply — written by
    /// the elevated helper (live enumeration is admin-only).
    pub active_blocked: Vec<String>,
    pub status_updated_ms: Option<i64>,
    pub helper_found: bool,
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct StatusSnapshot {
    updated_ms: i64,
    blocked_apps: Vec<String>,
}

fn read_status_snapshot(state: &State<AppState>) -> Option<StatusSnapshot> {
    let path = data_dir(state).join("firewall-status.json");
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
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
                status_updated_ms: None,
                helper_found,
            }
        }
    };
    let rules = guard.firewall_rules().unwrap_or_default();
    drop(guard);
    let snapshot = read_status_snapshot(state);
    FirewallStatus {
        rules,
        active_blocked: snapshot
            .as_ref()
            .map(|s| s.blocked_apps.clone())
            .unwrap_or_default(),
        status_updated_ms: snapshot.map(|s| s.updated_ms),
        helper_found,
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

/// Sync the shared blocked-executables set the alert engine reads.
fn update_blocked_set(state: &State<AppState>) {
    let paths = state
        .store
        .lock()
        .ok()
        .map(|g| g.firewall_blocked_paths().unwrap_or_default())
        .unwrap_or_default();
    if let Ok(mut set) = state.blocked_apps.write() {
        *set = paths.into_iter().collect();
    }
}

/// Persist a rule-change event into the feed (no toast — rule edits are
/// deliberate actions, the Events entry is the record).
fn record_rule_event(app: &AppHandle, state: &State<AppState>, app_path: &str, blocked: bool) {
    let name = app_path.rsplit(['\\', '/']).next().unwrap_or(app_path);
    let (title, message) = if blocked {
        (
            "Firewall rule applied",
            format!("{name} was blocked — persistent WFP filters applied."),
        )
    } else {
        (
            "Firewall rule removed",
            format!("{name} was unblocked and its rule removed."),
        )
    };
    let mut ev = AlertEvent {
        id: 0,
        timestamp_ms: now_ms(),
        kind: AlertKind::Firewall,
        severity: Severity::Info,
        title: title.into(),
        message,
        acknowledged: false,
        app_path: Some(app_path.to_string()),
    };
    if let Ok(guard) = state.store.lock() {
        if let Ok(id) = guard.insert_event(&ev) {
            ev.id = id;
        }
    }
    let _ = app.emit("alert", &ev);
}

#[tauri::command]
pub fn firewall_status(state: State<AppState>) -> FirewallStatus {
    build_status(&state)
}

/// One rule's live activity row (GlassWire Protect-style table columns).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallActivity {
    pub app_path: String,
    pub blocked: bool,
    /// Estimated transfer over the last 60 minutes (per-minute totals,
    /// oldest first — feeds the row sparkline).
    pub sparkline: Vec<u64>,
    /// Established connections to LAN / non-LAN remote hosts right now.
    pub in_count: u32,
    pub out_count: u32,
    /// active = running now; idle = on disk, not running;
    /// uninstalled = the executable no longer exists.
    pub status: &'static str,
    /// Cached VirusTotal verdict (verdict, positives, total) when present.
    pub verdict: Option<VtVerdict>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VtVerdict {
    pub verdict: String,
    pub positives: u32,
    pub total: u32,
}

/// Live activity for every rule: sparkline, in/out connection counts,
/// install status and cached VT verdict, all in one IPC round trip.
#[tauri::command]
pub fn firewall_activity(state: State<AppState>) -> Result<Vec<FirewallActivity>, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "history store unavailable".to_string())?;
    let rules = store
        .firewall_rules()
        .map_err(|e| format!("read rules: {e}"))?;

    let tick = state.tick_rx.borrow().clone();
    let now = now_ms();
    let mut out = Vec::new();
    for rule in &rules {
        // Sparkline: last 60 per-minute estimates for the rule's basename.
        let basename = rule
            .app_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&rule.app_path)
            .to_string();
        let raw = store
            .traffic_series(
                Some(&basename),
                &[dc_core::TrafficScope::Total],
                now - 3_600_000,
                now,
                1,
            )
            .unwrap_or_default();
        let mut by_minute: std::collections::HashMap<i64, u64> = std::collections::HashMap::new();
        for (ts, bytes) in raw {
            by_minute.insert(ts / 60_000, bytes.max(0) as u64);
        }
        let start_minute = (now - 3_600_000) / 60_000;
        let sparkline: Vec<u64> = (0..60)
            .map(|i| by_minute.get(&(start_minute + i)).copied().unwrap_or(0))
            .collect();

        // In/out established connections right now, split by remote scope.
        let mut in_count = 0u32;
        let mut out_count = 0u32;
        let mut running = false;
        for p in tick.processes.iter() {
            if let Some(path) = &p.path {
                if path.eq_ignore_ascii_case(&rule.app_path) {
                    running = true;
                    for c in p.connections.iter() {
                        let Some(remote) = &c.remote else { continue };
                        let host = remote.rsplit_once(':').map(|(h, _)| h).unwrap_or(remote);
                        match dc_core::ip_scope(host) {
                            dc_core::TrafficScope::Lan => in_count += 1,
                            _ => out_count += 1,
                        }
                    }
                }
            }
        }
        let status = if !std::path::Path::new(&rule.app_path).exists() {
            "uninstalled"
        } else if running {
            "active"
        } else {
            "idle"
        };
        let verdict = store.vt_get_by_path(&rule.app_path).ok().flatten().map(
            |(_, verdict, positives, total, _)| VtVerdict {
                verdict,
                positives,
                total,
            },
        );
        out.push(FirewallActivity {
            app_path: rule.app_path.clone(),
            blocked: rule.blocked,
            sparkline,
            in_count,
            out_count,
            status,
            verdict,
        });
    }
    Ok(out)
}

/// Remove rules whose executables no longer exist on disk (the
/// "uninstalled apps" half of GlassWire's rule cleanup). Applies the empty
/// slots through the elevated helper once (one UAC prompt).
#[tauri::command]
pub fn firewall_cleanup(app: AppHandle, state: State<AppState>) -> Result<FirewallStatus, String> {
    let removed: Vec<String> = {
        let store = state
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        store
            .firewall_rules()
            .map_err(|e| format!("read rules: {e}"))?
            .into_iter()
            .filter(|r| !std::path::Path::new(&r.app_path).exists())
            .map(|r| r.app_path)
            .collect()
    };
    if removed.is_empty() {
        return Ok(build_status(&state));
    }
    {
        let store = state
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        for path in &removed {
            let _ = store.remove_firewall_rule(path);
        }
        let blocked_paths = store
            .firewall_blocked_paths()
            .map_err(|e| format!("read rules: {e}"))?;
        let rules_path = data_dir(&state).join("firewall-rules.json");
        RuleFile::from_paths(&blocked_paths)
            .save(&rules_path)
            .map_err(|e| format!("write rules file: {e}"))?;
    }

    let helper = helper_path();
    if !helper.exists() {
        return Err("dimcontrol-firewall-helper.exe not found".into());
    }
    let rules_path = data_dir(&state).join("firewall-rules.json");
    match run_elevated(&helper, &rules_path) {
        Ok(0) => {
            update_blocked_set(&state);
            let count = removed.len();
            let names: Vec<String> = removed
                .iter()
                .map(|p| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string())
                .collect();
            let mut ev = AlertEvent {
                id: 0,
                timestamp_ms: now_ms(),
                kind: AlertKind::Firewall,
                severity: Severity::Info,
                title: "Firewall rules cleaned up".into(),
                message: format!(
                    "Removed {count} rule(s) for uninstalled apps: {}.",
                    names.join(", ")
                ),
                acknowledged: false,
                app_path: None,
            };
            if let Ok(guard) = state.store.lock() {
                if let Ok(id) = guard.insert_event(&ev) {
                    ev.id = id;
                }
            }
            let _ = app.emit("alert", &ev);
            Ok(build_status(&state))
        }
        Ok(2) => Err("Administrator approval was declined — rules kept".into()),
        Ok(code) => {
            let detail = read_result_error(&rules_path)
                .unwrap_or_else(|| format!("helper exited with code {code}"));
            Err(format!("firewall apply failed: {detail}"))
        }
        Err(e) => Err(e),
    }
}

/// Set (or clear) a block rule for one executable and apply it live through
/// the elevated helper (UAC prompt). The store change is reverted if the
/// helper fails, keeping stored state == live state.
#[tauri::command]
pub fn firewall_set_block(
    app: AppHandle,
    state: State<AppState>,
    app_path: String,
    blocked: bool,
) -> Result<FirewallStatus, String> {
    apply_block_inner(&app, &state, &app_path, blocked)?;
    Ok(build_status(&state))
}

/// The set-block flow without the IPC wrapper — shared by the command and
/// the native-toast action handler.
pub(crate) fn apply_block_inner(
    app: &AppHandle,
    state: &State<AppState>,
    app_path: &str,
    blocked: bool,
) -> Result<(), String> {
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
            .set_firewall_rule(app_path, blocked, now_ms())
            .map_err(|e| format!("write rule: {e}"))?;
        let blocked_paths = guard
            .firewall_blocked_paths()
            .map_err(|e| format!("read rules: {e}"))?;
        let rules_path = data_dir(state).join("firewall-rules.json");
        RuleFile::from_paths(&blocked_paths)
            .save(&rules_path)
            .map_err(|e| format!("write rules file: {e}"))?;
    }

    let helper = helper_path();
    if !helper.exists() {
        revert_rule(state, app_path, prev);
        return Err("dimcontrol-firewall-helper.exe not found — build the full workspace".into());
    }

    let rules_path = data_dir(state).join("firewall-rules.json");
    match run_elevated(&helper, &rules_path) {
        Ok(0) => {
            update_blocked_set(state);
            record_rule_event(app, state, app_path, blocked);
            Ok(())
        }
        Ok(2) => {
            revert_rule(state, app_path, prev);
            Err("Administrator approval was declined — the rule was not applied".into())
        }
        Ok(code) => {
            revert_rule(state, app_path, prev);
            let detail = read_result_error(&rules_path)
                .unwrap_or_else(|| format!("helper exited with code {code}"));
            Err(format!("firewall apply failed: {detail}"))
        }
        Err(e) => {
            revert_rule(state, app_path, prev);
            Err(e)
        }
    }
}

/// Remove a rule entirely: clears the stored entry and re-applies (which
/// drops its filters and refreshes the status snapshot) through the helper.
#[tauri::command]
pub fn firewall_remove_rule(
    app: AppHandle,
    state: State<AppState>,
    app_path: String,
) -> Result<FirewallStatus, String> {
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
    };

    {
        let guard = state
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        guard
            .remove_firewall_rule(&app_path)
            .map_err(|e| format!("remove rule: {e}"))?;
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
        if let Some(rule) = prev {
            let guard = state.store.lock();
            if let Ok(guard) = guard {
                let _ = guard.set_firewall_rule(&app_path, rule.blocked, now_ms());
            }
        }
        return Err("dimcontrol-firewall-helper.exe not found".into());
    }

    let rules_path = data_dir(&state).join("firewall-rules.json");
    match run_elevated(&helper, &rules_path) {
        Ok(0) => {
            update_blocked_set(&state);
            record_rule_event(&app, &state, &app_path, false);
            Ok(build_status(&state))
        }
        Ok(2) => {
            if let Some(rule) = prev {
                let guard = state.store.lock();
                if let Ok(guard) = guard {
                    let _ = guard.set_firewall_rule(&app_path, rule.blocked, now_ms());
                }
            }
            Err("Administrator approval was declined — the rule was not removed".into())
        }
        Ok(code) => {
            if let Some(rule) = prev {
                let guard = state.store.lock();
                if let Ok(guard) = guard {
                    let _ = guard.set_firewall_rule(&app_path, rule.blocked, now_ms());
                }
            }
            let detail = read_result_error(&rules_path)
                .unwrap_or_else(|| format!("helper exited with code {code}"));
            Err(format!("firewall apply failed: {detail}"))
        }
        Err(e) => {
            if let Some(rule) = prev {
                let guard = state.store.lock();
                if let Ok(guard) = guard {
                    let _ = guard.set_firewall_rule(&app_path, rule.blocked, now_ms());
                }
            }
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

/// Allow-list an executable from a firewall ask prompt: it never asks again
/// and stays unblocked. (Blocking goes through the normal firewall rule.)
#[tauri::command]
pub fn ask_allow(state: State<AppState>, app_path: String) -> Result<(), String> {
    ask_allow_inner(&state, &app_path)
}

pub(crate) fn ask_allow_inner(st: &AppState, app_path: &str) -> Result<(), String> {
    let path = app_path.trim().to_string();
    if path.is_empty() {
        return Err("empty executable path".into());
    }
    {
        let store = st
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        store
            .ask_allow(&path, now_ms())
            .map_err(|e| format!("ask allow: {e}"))?;
    }
    if let Ok(mut set) = st.ask_allowed.write() {
        set.insert(path.to_lowercase());
    }
    Ok(())
}

/// Public wrapper for the waiting helper elevation — used by the WEL
/// source-registration command (a fixed, argument-free helper mode).
pub fn run_elevated_pub(helper: &std::path::Path, args: &str) -> Result<u32, String> {
    run_elevated_args(helper, args)
}

/// run_elevated with explicit helper arguments (no rules path involved).
fn run_elevated_args(helper: &std::path::Path, args: &str) -> Result<u32, String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

    let file_w = wide0(&helper.to_string_lossy());
    let verb_w = wide0("runas");
    let params_w = wide0(args);

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: 0, // SW_HIDE
        ..Default::default()
    };
    unsafe {
        ShellExecuteExW(&mut sei).map_err(|e| {
            let hr = e.code().0 as u32;
            if hr & 0xFFFF == 122 {
                "Administrator approval was declined".to_string()
            } else {
                format!("elevation failed: {e}")
            }
        })?;
        if sei.hProcess.is_invalid() {
            return Err("elevation produced no process handle".into());
        }
        WaitForSingleObject(sei.hProcess, 240_000);
        let mut code = 0u32;
        GetExitCodeProcess(sei.hProcess, &mut code)
            .map_err(|e| format!("read helper exit code: {e}"))?;
        Ok(code)
    }
}

/// One named rule snapshot (GlassWire-style firewall profile).
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FirewallProfile {
    pub name: String,
    pub rules: u32,
    pub saved_ms: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallProfilesChanged {
    pub profiles: Vec<FirewallProfile>,
    pub status: FirewallStatus,
}

fn list_profiles(store: &std::sync::MutexGuard<'_, dc_store::Store>) -> Vec<FirewallProfile> {
    store
        .firewall_profiles()
        .unwrap_or_default()
        .into_iter()
        .map(|(name, rules, saved_ms)| FirewallProfile {
            name,
            rules,
            saved_ms,
        })
        .collect()
}

#[tauri::command]
pub fn firewall_profiles(state: State<AppState>) -> Vec<FirewallProfile> {
    state
        .store
        .lock()
        .map(|g| list_profiles(&g))
        .unwrap_or_default()
}

/// Snapshot the current blocked-set into a named profile.
#[tauri::command]
pub fn firewall_profile_save(
    state: State<AppState>,
    name: String,
) -> Result<FirewallProfilesChanged, String> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("profile name is empty".into());
    }
    if name.len() > 64 {
        return Err("profile name too long (max 64)".into());
    }
    let store = state
        .store
        .lock()
        .map_err(|_| "history store unavailable".to_string())?;
    let blocked = store
        .firewall_blocked_paths()
        .map_err(|e| format!("read rules: {e}"))?;
    store
        .firewall_profile_save(&name, &blocked, now_ms())
        .map_err(|e| format!("save profile: {e}"))?;
    Ok(FirewallProfilesChanged {
        profiles: list_profiles(&store),
        status: build_status(&state),
    })
}

/// Apply a named profile: the profile's blocked-set REPLACES the current
/// rules (removals + additions reconciled through one UAC elevation).
#[tauri::command]
pub fn firewall_profile_apply(
    app: AppHandle,
    state: State<AppState>,
    name: String,
) -> Result<FirewallProfilesChanged, String> {
    let desired = {
        let store = state
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        store
            .firewall_profile_get(&name)
            .map_err(|e| format!("read profile: {e}"))?
    };
    {
        let store = state
            .store
            .lock()
            .map_err(|_| "history store unavailable".to_string())?;
        let current: Vec<String> = store
            .firewall_rules()
            .map_err(|e| format!("read rules: {e}"))?
            .into_iter()
            .map(|r| r.app_path)
            .collect();
        for gone in current.iter().filter(|p| !desired.contains(p)) {
            let _ = store.remove_firewall_rule(gone);
        }
        for path in &desired {
            store
                .set_firewall_rule(path, true, now_ms())
                .map_err(|e| format!("write rule: {e}"))?;
        }
        let blocked_paths = store
            .firewall_blocked_paths()
            .map_err(|e| format!("read rules: {e}"))?;
        let rules_path = data_dir(&state).join("firewall-rules.json");
        RuleFile::from_paths(&blocked_paths)
            .save(&rules_path)
            .map_err(|e| format!("write rules file: {e}"))?;
    }

    let helper = helper_path();
    if !helper.exists() {
        return Err("dimcontrol-firewall-helper.exe not found".into());
    }
    let rules_path = data_dir(&state).join("firewall-rules.json");
    match run_elevated(&helper, &rules_path) {
        Ok(0) => {
            update_blocked_set(&state);
            let count = desired.len();
            let mut ev = AlertEvent {
                id: 0,
                timestamp_ms: now_ms(),
                kind: AlertKind::Firewall,
                severity: Severity::Info,
                title: "Firewall profile applied".into(),
                message: format!("Profile \"{name}\" applied — {count} blocked app(s) now active."),
                acknowledged: false,
                app_path: None,
            };
            if let Ok(guard) = state.store.lock() {
                if let Ok(id) = guard.insert_event(&ev) {
                    ev.id = id;
                }
                let profiles = list_profiles(&guard);
                let status = build_status(&state);
                let _ = app.emit("alert", &ev);
                return Ok(FirewallProfilesChanged { profiles, status });
            }
            Ok(FirewallProfilesChanged {
                profiles: Vec::new(),
                status: build_status(&state),
            })
        }
        Ok(2) => Err("Administrator approval was declined — rules unchanged".into()),
        Ok(code) => {
            let detail = read_result_error(&rules_path)
                .unwrap_or_else(|| format!("helper exited with code {code}"));
            Err(format!("firewall apply failed: {detail}"))
        }
        Err(e) => Err(e),
    }
}

#[tauri::command]
pub fn firewall_profile_delete(
    state: State<AppState>,
    name: String,
) -> Result<Vec<FirewallProfile>, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "history store unavailable".to_string())?;
    store
        .firewall_profile_delete(&name)
        .map_err(|e| format!("delete profile: {e}"))?;
    Ok(list_profiles(&store))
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

/// Launches the helper elevated (UAC prompt) and returns immediately — used
/// for the long-running traffic session, which we never wait on. The caller
/// detects success via the session's snapshot file.
pub fn run_elevated_detached(helper: &std::path::Path, args: &str) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};

    let file_w = wide0(&helper.to_string_lossy());
    let verb_w = wide0("runas");
    let params_w = wide0(args);

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: 0, // SW_HIDE
        ..Default::default()
    };

    // SAFETY: all pointers live across the call; without
    // SEE_MASK_NOCLOSEPROCESS no process handle is returned to close.
    unsafe {
        ShellExecuteExW(&mut sei).map_err(|e| {
            let hr = e.code().0 as u32;
            if hr & 0xFFFF == 122 {
                // ERROR_CANCELLED
                "Administrator approval was declined".to_string()
            } else {
                format!("elevation failed: {e}")
            }
        })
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
