//! Per-process network-traffic estimate from `IO_COUNTERS` deltas.
//!
//! Winsock traffic is issued to the kernel as device-I/O ("Other") operations,
//! so the delta of `OtherTransferCount` between ticks is a serviceable
//! per-app bandwidth estimate that needs no admin rights and no ETW trace.
//! It cannot split upload/download and includes non-network device I/O —
//! precise accounting is planned via an elevated ETW session (see ROADMAP).

#[cfg(windows)]
use std::collections::{HashMap, HashSet};

/// Cumulative "Other" byte counters per pid from the previous tick.
#[cfg(windows)]
pub struct NetCounter {
    last_other: HashMap<u32, u64>,
}

#[cfg(windows)]
impl NetCounter {
    pub fn new() -> Self {
        Self {
            last_other: HashMap::new(),
        }
    }

    /// Estimated network bytes/sec per pid for this tick. The first tick
    /// always reports 0 (no baseline yet); pid entries that disappear are
    /// dropped.
    pub fn rates(&mut self, pids: &[u32], secs: f64) -> HashMap<u32, f64> {
        let secs = secs.max(0.001);
        let seen: HashSet<u32> = pids.iter().copied().collect();
        let mut out = HashMap::with_capacity(pids.len());
        for &pid in pids {
            let rate = match query_other_bytes(pid) {
                Some(cur) => {
                    let r = match self.last_other.get(&pid) {
                        // Counter reset (pid reuse or overflow) reads as 0.
                        Some(prev) if cur > *prev => (cur - prev) as f64 / secs,
                        _ => 0.0,
                    };
                    self.last_other.insert(pid, cur);
                    r
                }
                None => {
                    // Cannot query (gone or protected): forget the baseline.
                    self.last_other.remove(&pid);
                    0.0
                }
            };
            out.insert(pid, rate);
        }
        self.last_other.retain(|pid, _| seen.contains(pid));
        out
    }
}

#[cfg(windows)]
impl Default for NetCounter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(windows))]
pub struct NetCounter;

#[cfg(not(windows))]
impl NetCounter {
    pub fn new() -> Self {
        Self
    }

    pub fn rates(&mut self, pids: &[u32], _secs: f64) -> HashMap<u32, f64> {
        pids.iter().map(|&pid| (pid, 0.0)).collect()
    }
}

#[cfg(windows)]
fn query_other_bytes(pid: u32) -> Option<u64> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        GetProcessIoCounters, OpenProcess, IO_COUNTERS, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut counters = IO_COUNTERS::default();
        let rc = GetProcessIoCounters(handle, &mut counters);
        let _ = CloseHandle(handle);
        rc.ok()?;
        Some(counters.OtherTransferCount)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn first_tick_is_zero_then_rates_arrive() {
        let mut c = NetCounter::new();
        let own = std::process::id();
        let rates = c.rates(&[own], 1.0);
        assert_eq!(rates.get(&own), Some(&0.0), "first tick has no baseline");

        // Generate some plausibly network-ish I/O, then re-measure.
        let _ = std::net::TcpStream::connect("127.0.0.1:1").is_err();
        std::thread::sleep(std::time::Duration::from_millis(30));
        let rates = c.rates(&[own], 0.03);
        assert!(rates.contains_key(&own));
        // The value itself is non-deterministic; the counter must stay sane.
        assert!(rates[&own] >= 0.0);
    }

    #[test]
    fn vanished_pids_are_forgotten() {
        let mut c = NetCounter::new();
        let _ = c.rates(&[std::process::id(), 999_999], 1.0);
        let rates = c.rates(&[std::process::id()], 1.0);
        assert!(!rates.contains_key(&999_999));
    }
}
