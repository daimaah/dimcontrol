//! `--traffic-session`: exact per-app network accounting via a real-time ETW
//! session on the Microsoft-Windows-Kernel-Network provider (event 10 = send,
//! 11 = receive; the event header's pid is the socket owner). Requires
//! elevation. Aggregates pid → sent/recv and pid → remote-host → [sent, recv]
//! since session start and writes a snapshot JSON every ~2 s that the main
//! app polls. Stops cooperatively when the stop file appears.

use dc_core::{PidTraffic, TrafficDebug, TrafficSnapshot};
use ferrisetw::{
    parser::Parser,
    provider::Provider,
    trace::{TraceTrait, UserTrace},
    EventRecord, SchemaLocator,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Provider GUID of Microsoft-Windows-Kernel-Network. Verified against
/// `logman query providers` — several older references list a different
/// (classic TCP/IP tracer) GUID that EnableTraceEx2 silently accepts while
/// delivering no events.
const KERNEL_NETWORK_GUID: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
/// KERNEL_NETWORK_KEYWORD_IPV4 (0x10) | KERNEL_NETWORK_KEYWORD_IPV6 (0x20),
/// from `logman query providers Microsoft-Windows-Kernel-Network`.
const KEYWORDS_IPV4_IPV6: u64 = 0x30;
/// Verified GUIDs for the comparison providers (see snapshot diagnostics).
const DNS_CLIENT_GUID: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";
const TCPIP_GUID: &str = "2F07E2EE-15DB-40F1-90EF-9D7BA282188A";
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
    /// Every ETW record by event id — diagnostics for a silent trace.
    event_ids: Mutex<BTreeMap<u32, u64>>,
    /// Comparison-provider counters (diagnostics).
    dns_events: std::sync::atomic::AtomicU64,
    tcpip_events: std::sync::atomic::AtomicU64,
    start_error: Mutex<Option<String>>,
}

/// Panic hook capture — ferrisetw spawns its own processing thread, whose
/// panics would otherwise vanish with the hidden console.
static LAST_PANIC: std::sync::OnceLock<Mutex<String>> = std::sync::OnceLock::new();
#[cfg(test)]
static LAST_RC: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// Whether the named real-time session currently exists (admin query via
/// ControlTraceW — the non-elevated `logman` view can hide sessions).
fn session_exists(name: &str) -> Option<bool> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Diagnostics::Etw::{
        ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES,
    };

    // 4201 = ERROR_WMI_INSTANCE_NOT_FOUND ("the data collector set was not
    // found") — verified empirically against a nonexistent session name.
    const ERROR_WMI_INSTANCE_NOT_FOUND: u32 = 4201;

    let name16: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut buf = vec![0u8; 4096];
    // SAFETY: `buf` outlives the call; ETW requires the properties header to
    // carry the total buffer size, which we set before the call.
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    // SAFETY: `buf` outlives the call; ETW requires the properties header to
    // carry the total buffer size, which we set before the call.
    unsafe {
        (*props).Wnode.BufferSize = buf.len() as u32;
        let rc = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name16.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_QUERY,
        );
        #[cfg(test)]
        LAST_RC.set(rc.0 as u32).ok();
        if rc == ERROR_SUCCESS {
            return Some(true);
        } else if rc.0 == ERROR_WMI_INSTANCE_NOT_FOUND {
            return Some(false);
        }
        None
    }
}

/// Stops the named real-time session (admin ControlTraceW STOP). Used
/// instead of ferrisetw's stop_trace_by_name, which silently failed on this
/// Windows build. Returns the raw WIN32_ERROR for diagnostics.
fn stop_session(name: &str) -> u32 {
    use windows::core::PCWSTR;
    use windows::Win32::System::Diagnostics::Etw::{
        ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
        WNODE_FLAG_TRACED_GUID,
    };

    let name16: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut buf = vec![0u8; 4096];
    // SAFETY: same buffer initialization contract as the query above.
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*props).Wnode.BufferSize = buf.len() as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        let rc = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name16.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
        rc.0 as u32
    }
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
    let event_id = record.event_id();
    // Diagnostics first: every record is counted by id, so a wrong-id
    // assumption shows up as nonzero counts under other ids.
    {
        let mut ids = totals.event_ids.lock().expect("ids mutex");
        *ids.entry(event_id as u32).or_insert(0) += 1;
    }
    // Kernel-Network data events: 10 = send, 11 = receive.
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
        debug: TrafficDebug {
            event_ids: totals.event_ids.lock().expect("ids mutex").clone(),
            start_error: totals.start_error.lock().expect("err mutex").clone(),
            dns_events: totals.dns_events.load(std::sync::atomic::Ordering::Relaxed),
            tcpip_events: totals
                .tcpip_events
                .load(std::sync::atomic::Ordering::Relaxed),
            panic_message: LAST_PANIC
                .get()
                .map(|c| c.lock().expect("panic mutex").clone())
                .filter(|s| !s.is_empty()),
            session_registered: session_exists(TRACE_NAME),
        },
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
///
/// Takes no paths from the caller: an elevated process must not trust
/// caller-supplied paths, so the snapshot/stop files are always anchored to
/// the DimControl data directory by name.
pub fn run_traffic_session() -> i32 {
    let data_dir = known_appdata().unwrap_or_else(|| PathBuf::from("."));
    let snapshot_path = data_dir.join("traffic-snapshot.json");
    let stop_path = data_dir.join("traffic-stop.json");

    // Stage breadcrumbs: the hidden console makes crashes invisible, so each
    // startup stage appends to this file. Removed on clean stop.
    let diag_path = data_dir.join("traffic-diag.txt");
    let diag = |msg: &str| {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&diag_path)
        {
            let _ = f.write_all(
                format!(
                    "{msg}
"
                )
                .as_bytes(),
            );
        }
    };
    diag(&format!(
        "stage1: data_dir={} snapshot={} stop={}",
        data_dir.display(),
        snapshot_path.display(),
        stop_path.display()
    ));

    let totals = Arc::new(Totals {
        session_start_ms: now_ms(),
        processes: Mutex::new(HashMap::new()),
        event_ids: Mutex::new(BTreeMap::new()),
        dns_events: std::sync::atomic::AtomicU64::new(0),
        tcpip_events: std::sync::atomic::AtomicU64::new(0),
        start_error: Mutex::new(None),
    });

    // A previous helper instance may have died without stopping its session
    // (crash, kill) — real-time sessions outlive their process. Clear it.
    let cleanup_rc = stop_session(TRACE_NAME);
    diag(&format!("stage2: zombie cleanup rc={cleanup_rc}"));
    eprintln!("traffic: stale-session cleanup rc={cleanup_rc}");

    // ferrisetw spawns its own processing thread; capture panics from ANY
    // thread into the snapshot (the console is hidden and useless).
    let hook_cell: &'static Mutex<String> = LAST_PANIC.get_or_init(|| Mutex::new(String::new()));
    std::panic::set_hook(Box::new(move |info| {
        let msg = format!("{info}");
        *hook_cell.lock().expect("panic mutex") = msg;
    }));
    diag("stage3: panic hook set");

    // Event-callback thread: ferrisetw processes the real-time session here.
    // Two comparison providers (DNS-Client, TCPIP) are enabled alongside so a
    // zero-event session can be attributed: if they count while Kernel-Network
    // doesn't, the problem is Kernel-Network-specific enablement; if nothing
    // counts, the session/callback wiring itself is at fault.
    let totals_for_cb = totals.clone();
    let provider = Provider::by_guid(KERNEL_NETWORK_GUID)
        .any(KEYWORDS_IPV4_IPV6)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            handle_record(record, locator, &totals_for_cb);
        })
        .build();
    let dns_totals = totals.clone();
    let dns_provider = Provider::by_guid(DNS_CLIENT_GUID)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            let _ = record;
            let _ = locator;
            dns_totals
                .dns_events
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })
        .build();
    let tcpip_totals = totals.clone();
    let tcpip_provider = Provider::by_guid(TCPIP_GUID)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            let _ = record;
            let _ = locator;
            tcpip_totals
                .tcpip_events
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })
        .build();
    let trace_name = TRACE_NAME.to_string();
    diag("stage4: providers built");
    let totals_for_err = totals.clone();
    let processing = std::thread::spawn(move || {
        // Panics in this thread would vanish with the hidden console —
        // surface them through the snapshot like any other start error.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // start() — NOT start_and_process(): the Trace instance stops the
            // session when dropped, so it must be kept alive for as long as
            // events should flow. It is leaked deliberately; the session is
            // ended only via the cooperative stop (stop_trace_by_name) below
            // or by process exit.
            UserTrace::new()
                .named(trace_name)
                .enable(provider)
                .enable(dns_provider)
                .enable(tcpip_provider)
                .start()
        }));
        match result {
            Ok(Ok((trace, handle))) => {
                std::mem::forget(trace);
                // Blocks this thread consuming events until the session stops.
                let _ = UserTrace::process_from_handle(handle);
            }
            Ok(Err(e)) => {
                *totals_for_err.start_error.lock().expect("err mutex") = Some(format!("{e:?}"));
            }
            Err(payload) => {
                let msg = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "opaque panic payload".into());
                *totals_for_err.start_error.lock().expect("err mutex") =
                    Some(format!("processing thread panicked: {msg}"));
            }
        }
    });

    diag("stage5: processing thread running");

    // Writer + stop-watch thread.
    let totals_for_writer = totals.clone();
    let snapshot_for_writer = snapshot_path.clone();
    let diag_for_writer = diag_path.clone();
    let diag_writer = move |msg: &str| {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&diag_for_writer)
        {
            let _ = f.write_all(format!("{msg}\n").as_bytes());
        }
    };
    let watcher = std::thread::spawn(move || {
        let started = std::time::Instant::now();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(SNAPSHOT_WRITE_INTERVAL_MS));
            write_snapshot(&snapshot_for_writer, &totals_for_writer);
            if stop_path.exists() {
                let _ = std::fs::remove_file(&stop_path);
                let stop_rc = stop_session(TRACE_NAME);
                diag_writer(&format!("stage9: stop rc={stop_rc}"));
                // Diagnostic breadcrumb: survives the process so a failed
                // session stop is visible to the app and the user.
                let _ = std::fs::write(
                    snapshot_for_writer.with_extension("stop-result.txt"),
                    format!(
                        "stop_rc={stop_rc} after_exit={}
",
                        session_exists(TRACE_NAME)
                            .map(|b| b.to_string())
                            .unwrap_or("query-failed".into())
                    ),
                );
                // Give the processing thread a moment to unwind, then exit;
                // the process teardown closes the session cleanly.
                std::thread::sleep(std::time::Duration::from_millis(300));
                std::process::exit(0);
            }
            // Safety valve: never run unattended for more than 24 h.
            if started.elapsed() > std::time::Duration::from_secs(24 * 3600) {
                stop_session(TRACE_NAME);
                std::process::exit(0);
            }
            let _ = STOP_POLL_MS;
        }
    });

    // Initial snapshot so the app sees an empty session immediately.
    write_snapshot(&snapshot_path, &totals);
    let _ = watcher.join();
    let _ = processing.join();
    let ids = totals.event_ids.lock().expect("ids mutex").clone();
    eprintln!("traffic: session ended, event ids: {ids:?}");
    0
}

#[cfg(test)]
fn last_rc_log() -> Option<u32> {
    LAST_RC.get().copied()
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
    fn snapshot_payload_serializes() {
        let totals = Totals {
            session_start_ms: 1,
            processes: Mutex::new(HashMap::new()),
            event_ids: Mutex::new(BTreeMap::new()),
            dns_events: std::sync::atomic::AtomicU64::new(0),
            tcpip_events: std::sync::atomic::AtomicU64::new(0),
            start_error: Mutex::new(None),
        };
        let payload = snapshot_payload(&totals).unwrap();
        let back: TrafficSnapshot = serde_json::from_slice(&payload).unwrap();
        assert_eq!(back.session_start_ms, 1);
        assert_eq!(back.pid_count, 0);
    }

    #[test]
    #[ignore = "diagnostic: needs to know the raw ControlTraceW rc"]
    fn session_exists_reports_missing_sessions() {
        // Querying a session that cannot exist exercises the full
        // ControlTraceW initialization: Some(false) means the call succeeded
        // and returned "not found"; None would mean broken parameters.
        let r = session_exists("DimControl-Nonexistent-Session-Test");
        println!(
            "session_exists diagnostic: rc={:?} result={:?}",
            last_rc_log(),
            r
        );
        assert_eq!(r, Some(false));
    }
}
