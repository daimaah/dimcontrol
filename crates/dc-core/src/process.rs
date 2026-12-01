use serde::{Deserialize, Serialize};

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
    pub connections: Vec<NetConnection>,
}

/// One full sampler tick: system metrics plus the process table.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tick {
    pub snapshot: Snapshot,
    pub processes: Vec<ProcessInfo>,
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
}
