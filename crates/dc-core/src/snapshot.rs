use serde::{Deserialize, Serialize};

/// Aggregate CPU state for one sampling tick.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CpuInfo {
    pub usage: f32,
    pub per_core: Vec<f32>,
    pub freq_mhz: Vec<u64>,
    pub brand: String,
    pub logical_cores: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[derive(Default)]
pub struct GpuInfo {
    pub index: u32,
    pub name: String,
    /// 0-100 utilization. NVIDIA via NVML; any vendor via GPU Engine counters.
    pub utilization: Option<f32>,
    pub memory_used_bytes: Option<u64>,
    pub memory_total_bytes: Option<u64>,
    pub temperature_c: Option<f32>,
    /// `"nvml"` or `"pdh"`.
    pub source: String,
}

/// One logical volume (capacity view). Throughput lives in [`IoInfo`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskInfo {
    pub mount: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub kind: String,
}

/// System-wide disk throughput (sum over physical disks).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IoInfo {
    pub read_bps: f64,
    pub write_bps: f64,
    pub activity_pct: f32,
}

/// Aggregate network throughput across all interfaces.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetInfo {
    pub rx_bps: f64,
    pub tx_bps: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatteryInfo {
    pub present: bool,
    pub percent: Option<u8>,
    pub charging: bool,
    pub ac_online: bool,
    pub secs_remaining: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempSample {
    pub label: String,
    pub celsius: f32,
    /// `"wmi"`, `"nvml"`.
    pub source: String,
}

/// Everything the UI needs for one point in time, minus the process table
/// (which lives in [`crate::process::Tick`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    /// Milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
    pub uptime_secs: u64,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub gpus: Vec<GpuInfo>,
    pub disks: Vec<DiskInfo>,
    pub io: IoInfo,
    pub net: NetInfo,
    pub battery: BatteryInfo,
    pub temps: Vec<TempSample>,
}
