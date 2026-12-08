use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub sample_interval_ms: u64,
    pub history_retention_days: u32,
    pub start_minimized: bool,
    pub close_to_tray: bool,
    pub launch_on_startup: bool,
    pub alerts: AlertSettings,
    /// LAN device inventory ("Things" page) scanning.
    pub lan: LanSettings,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LanSettings {
    /// Periodic ARP-table scans of the local subnet.
    pub enabled: bool,
    /// Minutes between automatic scans.
    pub scan_interval_min: u32,
    /// Alert when a MAC address never seen before appears.
    pub alert_new_devices: bool,
}

impl Default for LanSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            scan_interval_min: 10,
            alert_new_devices: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AlertSettings {
    pub new_connections: bool,
    pub startup_changes: bool,
    pub hosts_file_changes: bool,
    /// Alert when an executable runs that was never seen before.
    pub first_runs: bool,
    /// Celsius; 0 disables.
    pub temperature_threshold_c: f32,
    /// Percent of total CPU; 0 disables.
    pub cpu_threshold_pct: f32,
    /// Percent of total memory; 0 disables.
    pub memory_threshold_pct: f32,
    /// How long CPU/memory must stay above threshold before alerting.
    pub sustained_secs: u64,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            new_connections: true,
            startup_changes: true,
            hosts_file_changes: true,
            first_runs: true,
            temperature_threshold_c: 85.0,
            cpu_threshold_pct: 0.0,
            memory_threshold_pct: 0.0,
            sustained_secs: 60,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            sample_interval_ms: 1000,
            history_retention_days: 30,
            start_minimized: false,
            close_to_tray: true,
            launch_on_startup: false,
            alerts: AlertSettings::default(),
            lan: LanSettings::default(),
        }
    }
}

impl Settings {
    /// Enforce sane ranges in place (used when settings come from IPC or disk).
    pub fn clamp(&mut self) {
        self.sample_interval_ms = self.sample_interval_ms.clamp(250, 10_000);
        self.history_retention_days = self.history_retention_days.clamp(1, 365);
        self.alerts.temperature_threshold_c = self.alerts.temperature_threshold_c.clamp(0.0, 120.0);
        self.alerts.cpu_threshold_pct = self.alerts.cpu_threshold_pct.clamp(0.0, 100.0);
        self.alerts.memory_threshold_pct = self.alerts.memory_threshold_pct.clamp(0.0, 100.0);
        self.alerts.sustained_secs = self.alerts.sustained_secs.clamp(10, 3600);
        self.lan.scan_interval_min = self.lan.scan_interval_min.clamp(1, 1440);
    }

    pub fn load(path: &Path) -> Settings {
        match std::fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<Settings>(&bytes) {
                Ok(mut s) => {
                    s.clamp();
                    s
                }
                Err(e) => {
                    eprintln!("dimcontrol: invalid settings file ({e}), using defaults");
                    Settings::default()
                }
            },
            Err(_) => Settings::default(),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).expect("settings serialize");
        std::fs::write(path, json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_rejects_bad_values() {
        let mut s = Settings {
            sample_interval_ms: 1,
            history_retention_days: 99_999,
            alerts: AlertSettings {
                temperature_threshold_c: 1000.0,
                ..Default::default()
            },
            ..Default::default()
        };
        s.clamp();
        assert_eq!(s.sample_interval_ms, 250);
        assert_eq!(s.history_retention_days, 365);
        assert_eq!(s.alerts.temperature_threshold_c, 120.0);
    }

    #[test]
    fn roundtrip_via_disk() {
        let dir = std::env::temp_dir().join("dc-core-test-settings");
        let path = dir.join("settings.json");
        let s = Settings::default();
        s.save(&path).unwrap();
        let loaded = Settings::load(&path);
        assert_eq!(s, loaded);
        std::fs::remove_file(&path).ok();
    }
}
