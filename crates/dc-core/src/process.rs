use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::snapshot::Snapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetConnection {
    pub proto: Proto,
    pub local: String,
    /// None for listening TCP entries and UDP entries.
    pub remote: Option<String>,
    pub state: Option<String>,
}

/// Cheap share handle for connection lists: collectors build the vec once per
/// cadence window and every process row that owns it clones only the `Arc`.
pub type ConnectionList = Arc<Vec<NetConnection>>;

fn connections_is_empty(c: &ConnectionList) -> bool {
    c.is_empty()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    /// Smoothed per-tick usage from sysinfo, percent of one CPU.
    pub cpu_usage: f32,
    pub memory_bytes: u64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    /// Estimated network bytes/sec (combined directions) from IO-counter
    /// deltas — see `dc_collect::process_net`. 0 until the second tick.
    pub net_bps: f64,
    /// Omitted on the wire when empty (most processes own no sockets).
    #[serde(skip_serializing_if = "connections_is_empty")]
    pub connections: ConnectionList,
    /// Windows priority class, if readable.
    pub priority_class: Option<PriorityClass>,
    /// Authenticode status of the executable: `valid`, `unsigned` or
    /// `untrusted` (signature present but fails verification).
    pub signature: Option<String>,
    /// CompanyName from the executable's version resource, when present.
    pub publisher: Option<String>,
}

/// Windows priority classes, wire format is the lowercase kebab form used in
/// the priority_rules table and the UI dropdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PriorityClass {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

impl PriorityClass {
    pub const ALL: [PriorityClass; 6] = [
        PriorityClass::Idle,
        PriorityClass::BelowNormal,
        PriorityClass::Normal,
        PriorityClass::AboveNormal,
        PriorityClass::High,
        PriorityClass::Realtime,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PriorityClass::Idle => "Idle",
            PriorityClass::BelowNormal => "Below normal",
            PriorityClass::Normal => "Normal",
            PriorityClass::AboveNormal => "Above normal",
            PriorityClass::High => "High",
            PriorityClass::Realtime => "Realtime",
        }
    }
}

/// A pinning rule: `priority` is re-applied to every process from
/// `app_path` while DimControl runs (polling re-apply, no watcher needed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PriorityRule {
    pub app_path: String,
    pub priority: PriorityClass,
    pub updated_ms: i64,
}

/// One full sampler tick: system metrics plus the process table.
///
/// `processes` is an `Arc` so the sampler can re-share the same table on
/// light ticks without cloning ~1000 rows.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tick {
    pub snapshot: Snapshot,
    pub processes: Arc<Vec<ProcessInfo>>,
    /// Monotonic counter; generation 0 means "nothing sampled yet".
    pub generation: u64,
    pub paused: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_is_lowercase() {
        assert_eq!(serde_json::to_string(&Proto::Tcp).unwrap(), r#""tcp""#);
    }

    #[test]
    fn priority_class_kebab_roundtrip() {
        for c in PriorityClass::ALL {
            let json = serde_json::to_string(&c).unwrap();
            let back: PriorityClass = serde_json::from_str(&json).unwrap();
            assert_eq!(c, back);
        }
        assert_eq!(
            serde_json::to_string(&PriorityClass::AboveNormal).unwrap(),
            r#""above-normal""#
        );
    }
}
