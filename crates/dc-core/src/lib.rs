//! Shared domain types for DimControl.
//!
//! Everything here is serde-serializable and travels straight through the
//! Tauri IPC boundary as `camelCase` JSON.

pub mod config;
pub mod events;
pub mod firewall;
pub mod history;
pub mod lan;
pub mod metrics;
pub mod process;
pub mod snapshot;
pub mod startup;
pub mod traffic;

pub use config::{
    period_start_ms, AlertSettings, DataPlanPeriod, DataPlanSettings, LanSettings, Settings,
    VtSettings,
};
pub use events::{AlertEvent, AlertKind, Severity};
pub use firewall::{FirewallRule, RuleFile, RULE_FILE_VERSION};
pub use history::{ip_scope, AppTrafficRow, MinuteRow, Point, SeriesResponse, TrafficScope};
pub use lan::LanDevice;
pub use metrics::{gpu_key, temp_key, MetricDef, MetricUnit, METRICS};
pub use process::{
    ConnectionList, NetConnection, PriorityClass, PriorityRule, ProcessInfo, Proto, Tick,
};
pub use snapshot::{
    BatteryInfo, CpuInfo, DiskInfo, GpuInfo, IoInfo, MemoryInfo, NetInfo, Snapshot, TempSample,
};
pub use startup::WhitelistEntry;
pub use traffic::{PidTraffic, TrafficDebug, TrafficSnapshot};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip() {
        let s = Settings::default();
        let json = serde_json::to_string(&s).unwrap();
        let back: Settings = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }

    #[test]
    fn settings_tolerates_missing_fields() {
        let back: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(back, Settings::default());
    }

    #[test]
    fn alert_event_is_camel_case() {
        let ev = AlertEvent {
            id: 1,
            timestamp_ms: 42,
            kind: AlertKind::NewConnection,
            severity: Severity::Info,
            title: "t".into(),
            message: "m".into(),
            acknowledged: false,
            app_path: Some("x".into()),
        };
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("timestampMs"));
        assert!(json.contains("new-connection"));
        assert!(json.contains("appPath"));
    }
}
