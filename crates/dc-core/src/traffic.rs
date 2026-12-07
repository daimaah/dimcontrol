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
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PidTraffic {
    pub sent: u64,
    pub recv: u64,
    /// remote ip → [sent, recv]. Capped by the helper per pid.
    pub hosts: BTreeMap<String, [u64; 2]>,
}
