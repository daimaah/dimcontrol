//! Traffic monitoring IPC: exact per-app up/down bytes via the elevated
//! helper's ETW session (`--traffic-session`). Unlike the firewall apply,
//! the elevated process is long-running, so we do NOT wait on it — we
//! poll its snapshot file and stop it cooperatively via a stop file.

use crate::state::AppState;
use dc_core::{Point, SeriesResponse, TrafficSnapshot};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use tauri::State;

fn data_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(|d| PathBuf::from(d).join("app.dimcontrol.desktop"))
        .unwrap_or_default()
}

fn snapshot_path() -> PathBuf {
    data_dir().join("traffic-snapshot.json")
}

fn stop_path() -> PathBuf {
    data_dir().join("traffic-stop.json")
}

fn helper_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("dimcontrol-firewall-helper.exe")))
        .unwrap_or_else(|| PathBuf::from("dimcontrol-firewall-helper.exe"))
}

/// Whether the helper session is alive: the snapshot was updated recently.
fn session_alive(snapshot: Option<&TrafficSnapshot>) -> bool {
    match snapshot {
        Some(s) => {
            let age = now_ms() - s.updated_ms;
            (0..15_000).contains(&age)
        }
        None => false,
    }
}

pub(crate) fn read_snapshot() -> Option<TrafficSnapshot> {
    let bytes = std::fs::read(snapshot_path()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Whether the helper reports its ETW session as registered, via the
/// snapshot's debug block (used by the geo/map layer for status display).
pub(crate) fn read_session_registered() -> Option<bool> {
    read_snapshot().and_then(|s| s.debug.session_registered)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStatus {
    active: bool,
    helper_found: bool,
    session_start_ms: Option<i64>,
    updated_ms: Option<i64>,
    pid_count: Option<u32>,
}

#[tauri::command]
pub fn traffic_status() -> TrafficStatus {
    let snapshot = read_snapshot();
    TrafficStatus {
        active: session_alive(snapshot.as_ref()),
        helper_found: helper_path().exists(),
        session_start_ms: snapshot.as_ref().map(|s| s.session_start_ms),
        updated_ms: snapshot.as_ref().map(|s| s.updated_ms),
        pid_count: snapshot.as_ref().map(|s| s.pid_count),
    }
}

/// Starts the elevated ETW session (UAC prompt). No-op if already alive.
#[tauri::command]
pub fn traffic_start() -> Result<TrafficStatus, String> {
    let existing = read_snapshot();
    if session_alive(existing.as_ref()) {
        return Ok(traffic_status());
    }
    let helper = helper_path();
    if !helper.exists() {
        return Err("Traffic helper binary not found next to the app".into());
    }
    // Clean stale stop/snapshot files from a previous session.
    let _ = std::fs::remove_file(stop_path());
    let _ = std::fs::remove_file(snapshot_path());
    crate::firewall::run_elevated_detached(&helper, "--traffic-session")?;
    // The UAC prompt waits on the user, so poll for the helper's initial
    // snapshot for up to 60 s instead of assuming a fast approval.
    for _ in 0..120 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let snapshot = read_snapshot();
        if session_alive(snapshot.as_ref()) {
            return Ok(traffic_status());
        }
    }
    Err("The traffic session did not start — it may have been declined or blocked".into())
}

/// Signals the helper to stop (writes the stop file it polls).
#[tauri::command]
pub fn traffic_stop() -> Result<TrafficStatus, String> {
    std::fs::write(stop_path(), b"{}").map_err(|e| format!("write stop file: {e}"))?;
    Ok(traffic_status())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageHost {
    pub host: String,
    pub sent: u64,
    pub recv: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageApp {
    pub name: String,
    pub path: String,
    pub sent: u64,
    pub recv: u64,
    pub hosts: Vec<UsageHost>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageResponse {
    pub active: bool,
    pub session_start_ms: Option<i64>,
    pub updated_ms: Option<i64>,
    pub apps: Vec<UsageApp>,
}

/// Per-application usage (session totals), resolving pids against the live
/// process table and merging across instances of the same executable.
#[tauri::command]
pub fn traffic_usage(state: State<AppState>) -> UsageResponse {
    let snapshot = read_snapshot();
    let active = session_alive(snapshot.as_ref());
    let Some(snapshot) = snapshot else {
        return UsageResponse {
            active,
            session_start_ms: None,
            updated_ms: None,
            apps: Vec::new(),
        };
    };

    // pid → (name, path) from the latest tick.
    let tick = state.tick_rx.borrow().clone();
    let mut pid_map: std::collections::HashMap<u32, (&String, &String)> =
        std::collections::HashMap::new();
    for p in tick.processes.iter() {
        if let Some(path) = &p.path {
            pid_map.entry(p.pid).or_insert((&p.name, path));
        }
    }
    // Kernel-network events for offloaded/received traffic are frequently
    // attributed to pid 4 (System) rather than the owning process — surfacing
    // that as its own row keeps the totals honest.
    let system_name = String::from("System (kernel)");
    let system_path = String::from("[kernel]");
    pid_map.entry(4).or_insert((&system_name, &system_path));

    let mut apps: BTreeMap<String, UsageApp> = BTreeMap::new();
    for (pid_str, t) in &snapshot.processes {
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let Some((name, path)) = pid_map.get(&pid) else {
            continue; // process exited; its totals vanish from the live view
        };
        let key = path.to_lowercase();
        let entry = apps.entry(key).or_insert_with(|| UsageApp {
            name: (*name).clone(),
            path: (*path).clone(),
            sent: 0,
            recv: 0,
            hosts: Vec::new(),
        });
        entry.sent += t.sent;
        entry.recv += t.recv;
        merge_hosts(&mut entry.hosts, &t.hosts);
    }
    let mut apps: Vec<UsageApp> = apps.into_values().collect();
    apps.sort_by_key(|a| std::cmp::Reverse(a.sent + a.recv));

    UsageResponse {
        active,
        session_start_ms: Some(snapshot.session_start_ms),
        updated_ms: Some(snapshot.updated_ms),
        apps,
    }
}

fn merge_hosts(dst: &mut Vec<UsageHost>, src: &BTreeMap<String, [u64; 2]>) {
    for (ip, [sent, recv]) in src {
        if let Some(h) = dst.iter_mut().find(|h| h.host == *ip) {
            h.sent += sent;
            h.recv += recv;
        } else {
            dst.push(UsageHost {
                host: ip.clone(),
                sent: *sent,
                recv: *recv,
            });
        }
    }
    dst.sort_by_key(|h| std::cmp::Reverse(h.sent + h.recv));
    dst.truncate(64);
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficAppTotal {
    pub app: String,
    pub bytes: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficHistoryResponse {
    /// Aggregated transfer rate (bytes per second averaged over the bucket).
    /// The estimate source; empty in exact mode (use lan/wan instead).
    pub series: SeriesResponse,
    /// Exact LAN-side rate series; present in exact mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan: Option<SeriesResponse>,
    /// Exact WAN-side rate series; present in exact mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wan: Option<SeriesResponse>,
    /// Top apps in the range, most traffic first.
    pub apps: Vec<TrafficAppTotal>,
    pub step_secs: i64,
}

fn bucketed_series(raw: Vec<(i64, i64)>, step_secs: i64) -> SeriesResponse {
    let points = raw
        .into_iter()
        .map(|(t_ms, bytes)| Point {
            t_ms,
            // Average bytes/second over the bucket for a familiar unit.
            value: bytes as f64 / (step_secs as f64),
        })
        .collect();
    SeriesResponse { points, step_secs }
}

/// Per-app network traffic history from the persisted minute rows. Source
/// "estimate" (default) reads the always-on IO-counter totals; "exact" reads
/// the ETW session's LAN/WAN-split rows (recorded while the session runs).
#[tauri::command]
pub fn traffic_history(
    state: State<AppState>,
    app: Option<String>,
    from_ms: i64,
    to_ms: i64,
    source: Option<String>,
) -> Result<TrafficHistoryResponse, String> {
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
    let store = state
        .store
        .lock()
        .map_err(|_| "history store unavailable".to_string())?;
    let exact = source.as_deref() == Some("exact");
    let step_minutes = step_secs / 60;
    if exact {
        let lan_raw = store
            .traffic_series(
                app.as_deref(),
                &[dc_core::TrafficScope::Lan],
                from_ms,
                to_ms,
                step_minutes,
            )
            .map_err(|e| format!("traffic series: {e}"))?;
        let wan_raw = store
            .traffic_series(
                app.as_deref(),
                &[dc_core::TrafficScope::Wan],
                from_ms,
                to_ms,
                step_minutes,
            )
            .map_err(|e| format!("traffic series: {e}"))?;
        let apps = store
            .traffic_apps(
                &[dc_core::TrafficScope::Lan, dc_core::TrafficScope::Wan],
                from_ms,
                to_ms,
                15,
            )
            .map_err(|e| format!("traffic apps: {e}"))?
            .into_iter()
            .map(|(app, bytes)| TrafficAppTotal {
                app,
                bytes: bytes.max(0) as u64,
            })
            .collect();
        return Ok(TrafficHistoryResponse {
            series: SeriesResponse {
                points: Vec::new(),
                step_secs,
            },
            lan: Some(bucketed_series(lan_raw, step_secs)),
            wan: Some(bucketed_series(wan_raw, step_secs)),
            apps,
            step_secs,
        });
    }
    let raw = store
        .traffic_series(
            app.as_deref(),
            &[dc_core::TrafficScope::Total],
            from_ms,
            to_ms,
            step_minutes,
        )
        .map_err(|e| format!("traffic series: {e}"))?;
    let apps = store
        .traffic_apps(&[dc_core::TrafficScope::Total], from_ms, to_ms, 15)
        .map_err(|e| format!("traffic apps: {e}"))?
        .into_iter()
        .map(|(app, bytes)| TrafficAppTotal {
            app,
            bytes: bytes.max(0) as u64,
        })
        .collect();
    Ok(TrafficHistoryResponse {
        series: bucketed_series(raw, step_secs),
        lan: None,
        wan: None,
        apps,
        step_secs,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
