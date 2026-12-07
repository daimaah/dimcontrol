//! Types for the elevated traffic-monitoring session (exact per-app up/down
//! bytes from the Microsoft-Windows-Kernel-Network ETW provider). The helper
//! writes these snapshots; the app reads and resolves pids to applications.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Per-pid byte totals since session start, written by the elevated helper.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSnapshot {
    /// When the helper last wrote the file (epoch ms).
    pub updated_ms: i64,
    /// When the session started (epoch ms).
    pub session_start_ms: i64,
    /// Number of tracked pids (for the app to sanity-check).
    pub pid_count: u32,
    /// pid → byte totals. Keys are decimal pid strings (JSON object keys).
    pub processes: BTreeMap<String, PidTraffic>,
    /// Session diagnostics (event counts + start error), always present so a
    /// silent trace failure is visible in the file itself.
    #[serde(default)]
    pub debug: TrafficDebug,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficDebug {
    /// Every ETW record seen, by event id (so a wrong-id assumption shows up
    /// as nonzero counts under different ids).
    pub event_ids: BTreeMap<u32, u64>,
    /// Session/enablement failure, if any.
    pub start_error: Option<String>,
    /// Comparison-provider counters: nonzero when the session works but
    /// Kernel-Network specifically doesn't deliver.
    #[serde(default)]
    pub dns_events: u64,
    #[serde(default)]
    pub tcpip_events: u64,
    /// Last panic message seen in the helper (any thread), if any.
    #[serde(default)]
    pub panic_message: Option<String>,
    /// Whether ControlTraceW finds the session registered. null = query failed.
    #[serde(default)]
    pub session_registered: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PidTraffic {
    pub sent: u64,
    pub recv: u64,
    /// remote ip → [sent, recv]. Capped by the helper per pid.
    pub hosts: BTreeMap<String, [u64; 2]>,
}
