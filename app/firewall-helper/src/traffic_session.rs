//! `--traffic-session`: exact per-app network accounting via a real-time ETW
//! session on the Microsoft-Windows-Kernel-Network provider (event 10 = send,
//! 11 = receive; the event header's pid is the socket owner). Requires
//! elevation. Aggregates pid → sent/recv and pid → remote-host → [sent, recv]
//! since session start and writes a snapshot JSON every ~2 s that the main
//! app polls. Stops cooperatively when the stop file appears.

use dc_core::{PidTraffic, TrafficSnapshot};
use ferrisetw::{
    parser::Parser,
    provider::Provider,
    trace::{stop_trace_by_name, UserTrace},
    EventRecord, SchemaLocator,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Provider GUID of Microsoft-Windows-Kernel-Network.
const KERNEL_NETWORK_GUID: &str = "7DD42A49-312F-11D3-A504-00C04FA3CA33";
const TRACE_NAME: &str = "DimControl-Traffic-Session";
/// Cap hosts per pid so a single busy process (torrent-style) can't balloon
/// the snapshot.
const HOSTS_PER_PID_CAP: usize = 256;
/// Cap tracked pids.
const PID_CAP: usize = 4096;
const SNAPSHOT_WRITE_INTERVAL_MS: u64 = 2000;
const STOP_POLL_MS: u64 = 500;

struct Totals {
    session_start_ms: i64,
    processes: Mutex<HashMap<u32, PidTraffic>>,
    event_count: AtomicU64,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Records bytes for (pid, direction, remote ip). Defensive about property
/// names: `size` is the documented field; on any parse failure the event
/// still counts toward the pid/host so totals stay sane.
fn handle_record(record: &EventRecord, locator: &SchemaLocator, totals: &Totals) {
    // Kernel-Network data events: 10 = send, 11 = receive.
    let event_id = record.event_id();
    if event_id != 10 && event_id != 11 {
        return;
    }
    let pid = record.process_id();
    if pid == 0 {
        return;
    }

    let schema = match locator.event_schema(record) {
        Ok(s) => s,
        Err(_) => return,
    };
    let parser = Parser::create(record, &schema);

    let bytes: u64 = parser
        .try_parse::<u32>("size")
        .map(|v| v as u64)
        .or_else(|_| parser.try_parse::<u64>("size"))
        .unwrap_or(0);
    let remote: Option<String> = if event_id == 10 {
        parser
            .try_parse::<std::net::IpAddr>("daddr")
            .ok()
            .map(|ip| ip.to_string())
    } else {
        parser
            .try_parse::<std::net::IpAddr>("saddr")
            .ok()
            .map(|ip| ip.to_string())
    };

    let mut processes = totals.processes.lock().expect("totals mutex");
    if processes.len() >= PID_CAP && !processes.contains_key(&pid) {
        return;
    }
    let entry = processes.entry(pid).or_default();
    if event_id == 10 {
        entry.sent = entry.sent.saturating_add(bytes);
    } else {
        entry.recv = entry.recv.saturating_add(bytes);
    }
    if let Some(ip) = remote {
        if entry.hosts.len() < HOSTS_PER_PID_CAP {
            let slot = entry.hosts.entry(ip).or_insert([0u64; 2]);
            let idx = if event_id == 10 { 0 } else { 1 };
            slot[idx] = slot[idx].saturating_add(bytes);
        }
    }
    totals.event_count.fetch_add(1, Ordering::Relaxed);
}

fn snapshot_payload(totals: &Totals) -> Option<Vec<u8>> {
    let processes: HashMap<u32, PidTraffic> =
        totals.processes.lock().expect("totals mutex").clone();
    let snap = TrafficSnapshot {
        updated_ms: now_ms(),
        session_start_ms: totals.session_start_ms,
        pid_count: processes.len() as u32,
        processes: processes
            .into_iter()
            .map(|(pid, t)| (pid.to_string(), t))
            .collect(),
    };
    serde_json::to_vec(&snap).ok()
}

/// Temp-file + rename so the app never reads a half-written snapshot.
fn write_snapshot(snapshot_path: &Path, totals: &Totals) -> bool {
    let Some(payload) = snapshot_payload(totals) else {
        return false;
    };
    let mut tmp: PathBuf = snapshot_path.to_path_buf().into_os_string().into();
    tmp.as_mut_os_string().push(".tmp");
    if std::fs::write(&tmp, &payload).is_err() {
        return false;
    }
    std::fs::rename(&tmp, snapshot_path).is_ok()
}

/// Runs the session until the stop file appears. Called elevated.
pub fn run_traffic_session(snapshot_path: PathBuf, stop_path: PathBuf) -> i32 {
    let snapshot_path = match validate_confined(&snapshot_path) {
        Some(p) => p,
        None => {
            eprintln!("traffic: snapshot path escapes the DimControl data dir");
            return 2;
        }
    };
    let stop_path = match validate_confined(&stop_path) {
        Some(p) => p,
        None => {
            eprintln!("traffic: stop path escapes the DimControl data dir");
            return 2;
        }
    };

    let totals = Arc::new(Totals {
        session_start_ms: now_ms(),
        processes: Mutex::new(HashMap::new()),
        event_count: AtomicU64::new(0),
    });

    // A previous helper instance may have died without stopping its session
    // (crash, kill) — real-time sessions outlive their process. Clear it.
    let _ = stop_trace_by_name(TRACE_NAME);

    // Event-callback thread: ferrisetw processes the real-time session here.
    let totals_for_cb = totals.clone();
    let provider = Provider::by_guid(KERNEL_NETWORK_GUID)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            handle_record(record, locator, &totals_for_cb);
        })
        .build();
    let trace_name = TRACE_NAME.to_string();
    let totals_for_trace = totals.clone();
    let snapshot_for_trace = snapshot_path.clone();
    let processing = std::thread::spawn(move || {
        let trace = UserTrace::new()
            .named(trace_name)
            .enable(provider)
            .start_and_process();
        if let Err(e) = trace {
            eprintln!("traffic: failed to start ETW session: {e:?}");
        }
        let _ = totals_for_trace;
        let _ = snapshot_for_trace;
    });

    // Writer + stop-watch thread.
    let totals_for_writer = totals.clone();
    let snapshot_for_writer = snapshot_path.clone();
    let watcher = std::thread::spawn(move || {
        let started = std::time::Instant::now();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(SNAPSHOT_WRITE_INTERVAL_MS));
            write_snapshot(&snapshot_for_writer, &totals_for_writer);
            if stop_path.exists() {
                let _ = std::fs::remove_file(&stop_path);
                let _ = stop_trace_by_name(TRACE_NAME);
                // Give the processing thread a moment to unwind, then exit;
                // the process teardown closes the session cleanly.
                std::thread::sleep(std::time::Duration::from_millis(300));
                std::process::exit(0);
            }
            // Safety valve: never run unattended for more than 24 h.
            if started.elapsed() > std::time::Duration::from_secs(24 * 3600) {
                let _ = stop_trace_by_name(TRACE_NAME);
                std::process::exit(0);
            }
            let _ = STOP_POLL_MS;
        }
    });

    // Initial snapshot so the app sees an empty session immediately.
    write_snapshot(&snapshot_path, &totals);
    let _ = watcher.join();
    let _ = processing.join();
    let count = totals.event_count.load(Ordering::Relaxed);
    eprintln!("traffic: session ended after {count} events");
    0
}

/// Same APPDATA confinement rule as `--apply`: the parent directory must
/// resolve inside the DimControl data directory and the file name must be a
/// plain name. The files themselves are helper *outputs* and may not exist
/// yet, so the file path is never canonicalized (canonicalize requires
/// existence and would reject a first launch).
fn validate_confined(p: &Path) -> Option<PathBuf> {
    let name = p.file_name()?;
    if name.is_empty() || name == ".." {
        return None;
    }
    let parent = p.parent()?;
    let canonical_parent = parent.canonicalize().ok()?;
    let data_dir = known_appdata()?;
    let data_canonical = data_dir.canonicalize().ok()?;
    if canonical_parent.starts_with(&data_canonical) {
        Some(canonical_parent.join(name))
    } else {
        None
    }
}

fn known_appdata() -> Option<PathBuf> {
    std::env::var("APPDATA")
        .ok()
        .map(|d| PathBuf::from(d).join("app.dimcontrol.desktop"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_confined_paths() {
        // Outputs that don't exist yet MUST validate (first launch); paths
        // outside the data dir, unresolvable parents, and traversal must not.
        let Ok(appdata) = std::env::var("APPDATA") else {
            return;
        };
        let dir = PathBuf::from(appdata).join("app.dimcontrol.desktop");
        std::fs::create_dir_all(&dir).ok();
        let inside = dir.join("traffic-snapshot.json");
        assert!(validate_confined(&inside).is_some());
        assert!(validate_confined(&PathBuf::from("C:\\Windows\\evil.json")).is_none());
        assert!(validate_confined(&PathBuf::from("C:\\nonexistent-xyz\\a.json")).is_none());
        assert!(validate_confined(&dir.join("..\\..\\evil.json")).is_none());
    }

    #[test]
    fn snapshot_payload_serializes() {
        let totals = Totals {
            session_start_ms: 1,
            processes: Mutex::new(HashMap::new()),
            event_count: AtomicU64::new(0),
        };
        let payload = snapshot_payload(&totals).unwrap();
        let back: TrafficSnapshot = serde_json::from_slice(&payload).unwrap();
        assert_eq!(back.session_start_ms, 1);
        assert_eq!(back.pid_count, 0);
    }
}
