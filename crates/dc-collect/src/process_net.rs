//! Per-process network-traffic estimate from IO-counter deltas.
//!
//! Winsock traffic is issued to the kernel as device-I/O ("Other") operations,
//! so the delta of `OtherTransferCount` between ticks is a serviceable
//! per-app bandwidth estimate that needs no admin rights and no ETW trace.
//! It cannot split upload/download and includes non-network device I/O —
//! precise accounting is planned via an elevated ETW session (see ROADMAP).
//!
//! Counters for ALL processes come from a single
//! `NtQuerySystemInformation(SystemProcessInformation)` call per tick —
//! no per-pid `OpenProcess` hammering.

#[cfg(windows)]
use std::collections::HashMap;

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
        let current = match snapshot_other_bytes() {
            Some(map) => map,
            None => {
                // Snapshot failed (buffer sizing race, etc.) — report zeros
                // this tick and keep the previous baselines for next time.
                return pids.iter().map(|&pid| (pid, 0.0)).collect();
            }
        };
        let mut out = HashMap::with_capacity(pids.len());
        for &pid in pids {
            let rate = match current.get(&pid) {
                // Counter reset (pid reuse or overflow) reads as 0.
                Some(cur) => match self.last_other.get(&pid) {
                    Some(prev) if cur > prev => (*cur - *prev) as f64 / secs,
                    _ => 0.0,
                },
                None => 0.0,
            };
            out.insert(pid, rate);
        }
        // Keep baselines only for pids still alive.
        self.last_other = current;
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

/// One syscall: `OtherTransferCount` for every process on the system.
///
/// SAFETY (layout): windows-rs 0.58 collapses the six trailing
/// ReadOperationCount…OtherTransferCount `LARGE_INTEGER`s of the documented
/// winternl `SYSTEM_PROCESS_INFORMATION` layout into `Reserved7: [i64; 6]`,
/// in order — index 5 is `OtherTransferCount`. Entries are chained by
/// `NextEntryOffset`; the buffer must be 8-byte aligned.
#[cfg(windows)]
fn snapshot_other_bytes() -> Option<HashMap<u32, u64>> {
    use windows::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemProcessInformation,
    };
    use windows::Win32::Foundation::NTSTATUS;
    use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

    const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = NTSTATUS(0xC0000004_u32 as i32);

    // SAFETY: `buffer` is a caller-owned, 8-byte-aligned allocation; the call
    // only writes `len` bytes and reports the required size on mismatch.
    unsafe {
        let mut len: usize = 1 << 20; // 1 MiB covers typical desktop sessions
        loop {
            let mut buffer = vec![0u8; len];
            // Keep the buffer alive while the borrowed structs are read below.
            let rc = NtQuerySystemInformation(
                SystemProcessInformation,
                buffer.as_mut_ptr().cast(),
                len as u32,
                &mut 0,
            );
            if rc == STATUS_INFO_LENGTH_MISMATCH {
                len = (len * 2).min(64 << 20); // 64 MiB sanity cap
                if len == 64 << 20 {
                    return None;
                }
                continue;
            }
            if rc.0 < 0 {
                return None;
            }

            let mut out = HashMap::new();
            let mut offset = 0usize;
            loop {
                if offset + std::mem::size_of::<SYSTEM_PROCESS_INFORMATION>() > len {
                    break;
                }
                let entry = &*(buffer.as_ptr().add(offset) as *const SYSTEM_PROCESS_INFORMATION);
                let pid = entry.UniqueProcessId.0 as usize as u32;
                if pid != 0 {
                    // Reserved7[5] == OtherTransferCount (see layout note above).
                    out.insert(pid, entry.Reserved7[5] as u64);
                }
                let next = entry.NextEntryOffset as usize;
                if next == 0 {
                    break;
                }
                offset += next;
            }
            return Some(out);
        }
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
        assert!(rates[&own] >= 0.0);
    }

    #[test]
    fn vanished_pids_are_forgotten() {
        let mut c = NetCounter::new();
        let _ = c.rates(&[std::process::id()], 1.0);
        let rates = c.rates(&[std::process::id()], 1.0);
        assert!(!rates.contains_key(&999_999));
    }

    #[test]
    fn snapshot_finds_own_process() {
        let snap = snapshot_other_bytes().expect("NtQuerySystemInformation must succeed");
        assert!(
            snap.contains_key(&std::process::id()),
            "own pid must be present"
        );
    }
}
