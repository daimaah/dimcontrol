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
    /// Machine-wide data plan quota (GlassWire's "Data Plan").
    pub data_plan: DataPlanSettings,
    /// VirusTotal reputation lookups (opt-in, hash-only).
    pub virustotal: VtSettings,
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
    /// Alert when a gateway IP starts resolving to a different MAC — the
    /// classic ARP-spoofing signature.
    pub alert_arp_spoofing: bool,
    /// Enrich discovered devices with mDNS/SSDP names (multicast probes of
    /// the LOCAL network only).
    pub fingerprinting: bool,
}

impl Default for LanSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            scan_interval_min: 10,
            alert_new_devices: true,
            alert_arp_spoofing: true,
            fingerprinting: true,
        }
    }
}

/// Quota period for the machine-wide data plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DataPlanPeriod {
    Day,
    Week,
    Month,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DataPlanSettings {
    /// Machine-wide transfer bytes per period; 0 disables.
    pub quota_bytes: u64,
    /// Quota period length.
    pub period: DataPlanPeriod,
    /// Subtract the exact LAN-side bytes (recorded while the ETW session
    /// runs) from the always-on estimate before comparing to the quota.
    /// Without a session the estimate unavoidably includes LAN traffic.
    pub exclude_lan: bool,
}

impl Default for DataPlanSettings {
    fn default() -> Self {
        Self {
            quota_bytes: 0,
            period: DataPlanPeriod::Month,
            exclude_lan: false,
        }
    }
}

/// Start (epoch ms, inclusive) of the period containing `now_ms`.
pub fn period_start_ms(now_ms: i64, period: DataPlanPeriod) -> i64 {
    match period {
        DataPlanPeriod::Day => now_ms.div_euclid(86_400_000) * 86_400_000,
        DataPlanPeriod::Week => {
            // UTC weeks start Monday: day index shifted by 3 (Thu 1970-01-01).
            let day = now_ms.div_euclid(86_400_000);
            (day - (day + 3).rem_euclid(7)) * 86_400_000
        }
        DataPlanPeriod::Month => {
            // Civil UTC month start: decompose days-since-epoch with the
            // Hinnant civil_from_days algorithm, then rewind to day 1 of the
            // month (the leap-year-accurate month length lives in the mp/doy
            // arithmetic — no year/month bookkeeping needed).
            let days = now_ms.div_euclid(86_400_000);
            let z = days + 719_468;
            let era = z.div_euclid(146_097);
            let doe = z - era * 146_097; // [0, 146096]
            let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
            let mp = (5 * doy + 2) / 153; // [0, 11]
                                          // First day of this month in epoch days: rewind the day-of-month.
            let dom = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
            let start_days = days - (dom - 1);
            start_days * 86_400_000
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VtSettings {
    /// VirusTotal API key. Empty = disabled. Lookups are hash-only: only the
    /// SHA-256 of an executable is sent, never the file itself.
    pub api_key: String,
    /// Automatically look up executables that are actively using the network.
    pub auto_scan: bool,
}

impl Default for VtSettings {
    fn default() -> Self {
        Self {
            api_key: String::new(),
            auto_scan: true,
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
    /// Alert when one app transfers above `hog_rate_bps` (combined
    /// directions, IO-counter estimate) for `hog_sustained_secs`.
    pub bandwidth_hog_enabled: bool,
    /// Bytes per second; the hog alert threshold.
    pub hog_rate_bps: u64,
    /// Seconds the rate must stay above the threshold.
    pub hog_sustained_secs: u64,
    /// Per-app estimated bytes per calendar day; 0 disables.
    pub daily_quota_bytes: u64,
    /// Alert when a tracked application's file version changes.
    pub version_changes: bool,
    /// Alert when the system proxy configuration changes.
    pub proxy_changes: bool,
    /// Alert when an adapter's DNS servers change.
    pub dns_changes: bool,
    /// Alert on established Remote Desktop (port 3389) sessions.
    pub rdp_detection: bool,
    /// Mirror every alert into the classic Windows Event Log (Application,
    /// "DimControl" source) — GlassWire's "send to Windows Event Log".
    pub wel_export: bool,
    /// Firewall ask-mode: when a brand-new executable starts using the
    /// network, ask the user to allow or block it (a Warning event with
    /// one-click actions) instead of only raising a first-run notice.
    pub ask_mode: bool,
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
            bandwidth_hog_enabled: true,
            hog_rate_bps: 10_000_000,
            hog_sustained_secs: 30,
            daily_quota_bytes: 0,
            version_changes: true,
            proxy_changes: true,
            dns_changes: true,
            rdp_detection: true,
            wel_export: false,
            ask_mode: false,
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
            data_plan: DataPlanSettings::default(),
            virustotal: VtSettings::default(),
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
        self.alerts.hog_rate_bps = self.alerts.hog_rate_bps.clamp(100_000, 10_000_000_000);
        self.alerts.hog_sustained_secs = self.alerts.hog_sustained_secs.clamp(5, 3600);
        // 0 disables the quota; otherwise keep it in a sane range.
        if self.alerts.daily_quota_bytes != 0 {
            self.alerts.daily_quota_bytes = self
                .alerts
                .daily_quota_bytes
                .clamp(100_000_000, 1_000_000_000_000);
        }
        // Same convention for the machine-wide data plan.
        if self.data_plan.quota_bytes != 0 {
            self.data_plan.quota_bytes = self
                .data_plan
                .quota_bytes
                .clamp(100_000_000, 1_000_000_000_000);
        }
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

    #[test]
    fn period_start_aligns_to_utc_boundaries() {
        // Wednesday 2026-12-09 12:34:56.789 UTC (epoch day 20796; day 0 was
        // a Thursday, so weekday = (day + 3) % 7 → 2 = Wednesday).
        let now = 1_796_819_696_789i64;
        let day = period_start_ms(now, DataPlanPeriod::Day);
        assert_eq!(day % 86_400_000, 0);
        assert!(now - day < 86_400_000);
        assert_eq!(day, 20_796 * 86_400_000);

        let week = period_start_ms(now, DataPlanPeriod::Week);
        assert_eq!(
            (week / 86_400_000 + 3).rem_euclid(7),
            0,
            "week start is a Monday"
        );
        // Wednesday: the week started Monday Dec 7, two days back.
        assert_eq!(week, day - 2 * 86_400_000);
        // Thursday 2026-12-03: week started Monday 2026-11-30.
        let thu = 20_790 * 86_400_000 + 3_600_000;
        let week_thu = period_start_ms(thu, DataPlanPeriod::Week);
        assert_eq!(week_thu, (20_790 - 3) * 86_400_000);
        assert_eq!(week_thu + 3 * 86_400_000, thu - 3_600_000);

        let month = period_start_ms(now, DataPlanPeriod::Month);
        // December 2026 started Dec 1 00:00 UTC = epoch day 20788.
        assert_eq!(month, 20_788 * 86_400_000);

        // Tricky boundaries: March after a leap Feb and after a non-leap Feb.
        assert_eq!(
            period_start_ms(11_047 * 86_400_000, DataPlanPeriod::Month), // 2000-03-31
            11_017 * 86_400_000 // Mar 1 2000 (leap year: Jan 31 + Feb 29)
        );
        assert_eq!(
            period_start_ms(1_709_164_800_000, DataPlanPeriod::Month), // 2024-02-29
            19_754 * 86_400_000 // Feb 1 2024 (Jan 1 2024 = day 19723, +31)
        );

        // Consecutive month starts of 2024 chain with correct month lengths.
        let mut prev = period_start_ms(1_704_067_200_000, DataPlanPeriod::Month); // Jan 1 2024
        for len in [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30] {
            let next = prev + len * 86_400_000;
            assert_eq!(
                period_start_ms(next, DataPlanPeriod::Month),
                next,
                "month rollover at {next}"
            );
            prev = next;
        }
    }
}
