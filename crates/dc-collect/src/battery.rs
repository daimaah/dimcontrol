//! Battery / AC power state and system uptime.

use dc_core::BatteryInfo;

#[cfg(windows)]
pub fn sample_battery() -> BatteryInfo {
    use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    let mut st = SYSTEM_POWER_STATUS::default();
    if unsafe { GetSystemPowerStatus(&mut st) }.is_err() {
        return BatteryInfo::default();
    }
    let no_battery = st.BatteryFlag == 128 || st.BatteryFlag == 255;
    BatteryInfo {
        present: !no_battery,
        percent: (st.BatteryLifePercent <= 100).then_some(st.BatteryLifePercent),
        charging: st.BatteryFlag & 8 != 0,
        ac_online: st.ACLineStatus == 1,
        secs_remaining: if st.BatteryLifeTime != u32::MAX && st.BatteryLifeTime > 0 {
            Some(st.BatteryLifeTime as i64)
        } else {
            None
        },
    }
}

#[cfg(not(windows))]
pub fn sample_battery() -> BatteryInfo {
    BatteryInfo::default()
}

pub fn uptime_secs() -> u64 {
    #[cfg(windows)]
    unsafe {
        windows::Win32::System::SystemInformation::GetTickCount64() / 1000
    }
    #[cfg(not(windows))]
    0
}

#[cfg(test)]
mod tests {
    #[test]
    fn battery_sample_never_panics() {
        let b = super::sample_battery();
        let _ = b;
        let _ = super::uptime_secs();
    }
}
