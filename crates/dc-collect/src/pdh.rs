//! Windows Performance Data Helper (PDH) wrappers.
//!
//! Supplies commit charge, physical disk throughput/activity, and
//! vendor-agnostic GPU engine counters (utilization + process memory).
//!
//! Note: in `windows` 0.58 the PDH handle types are plain `isize`.

use windows::core::PCWSTR;
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
    PdhGetFormattedCounterValue, PdhOpenQueryW, PDH_FMT_COUNTERVALUE, PDH_FMT_COUNTERVALUE_ITEM_W,
    PDH_FMT_DOUBLE,
};

const PDH_ERROR_SUCCESS: u32 = 0;
const PDH_MORE_DATA: u32 = 0x8000_07D2;

pub struct PdhQuery {
    query: isize,
}

impl PdhQuery {
    pub fn open() -> Option<Self> {
        let mut query: isize = 0;
        let rc = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) };
        if rc != PDH_ERROR_SUCCESS {
            return None;
        }
        Some(Self { query })
    }

    pub fn add_english_counter(&self, path: &str) -> Option<isize> {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut counter: isize = 0;
        let rc =
            unsafe { PdhAddEnglishCounterW(self.query, PCWSTR(wide.as_ptr()), 0, &mut counter) };
        if rc == PDH_ERROR_SUCCESS {
            Some(counter)
        } else {
            None
        }
    }

    pub fn collect(&self) -> bool {
        unsafe { PdhCollectQueryData(self.query) == PDH_ERROR_SUCCESS }
    }

    /// Single-instance counter value.
    pub fn scalar(&self, counter: isize) -> Option<f64> {
        let mut value = PDH_FMT_COUNTERVALUE::default();
        let rc = unsafe { PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, None, &mut value) };
        if rc != PDH_ERROR_SUCCESS {
            return None;
        }
        // SAFETY: reading the double arm of the counter value union.
        Some(unsafe { value.Anonymous.doubleValue })
    }

    /// Wildcard counter → per-instance `(name, value)` pairs.
    pub fn array(&self, counter: isize) -> Vec<(String, f64)> {
        let mut size: u32 = 0;
        let mut count: u32 = 0;
        unsafe {
            let rc =
                PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &mut size, &mut count, None);
            if rc != PDH_MORE_DATA || size == 0 {
                return Vec::new();
            }
            let mut buf = vec![0u8; size as usize];
            let rc = PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_DOUBLE,
                &mut size,
                &mut count,
                Some(buf.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>()),
            );
            if rc != PDH_ERROR_SUCCESS {
                return Vec::new();
            }
            let items = std::slice::from_raw_parts(
                buf.as_ptr() as *const PDH_FMT_COUNTERVALUE_ITEM_W,
                count as usize,
            );
            items
                .iter()
                .filter_map(|item| {
                    let name = item.szName.to_string().ok()?;
                    let v = item.FmtValue.Anonymous.doubleValue;
                    v.is_finite().then_some((name, v))
                })
                .collect()
        }
    }
}

impl Drop for PdhQuery {
    fn drop(&mut self) {
        unsafe { PdhCloseQuery(self.query) };
    }
}

#[derive(Debug, Clone, Default)]
pub struct PdhSample {
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub read_bps: f64,
    pub write_bps: f64,
    pub activity_pct: f32,
    /// Summed across all GPU engine instances, clamped to 100.
    pub gpu_util_sum: Option<f64>,
    pub gpu_mem_used: Option<f64>,
}

/// One PDH query covering everything DimControl needs from performance counters.
pub struct PdhMon {
    q: PdhQuery,
    commit: Option<isize>,
    commit_limit: Option<isize>,
    disk_read: Option<isize>,
    disk_write: Option<isize>,
    disk_time: Option<isize>,
    gpu_util: Option<isize>,
    gpu_mem: Option<isize>,
}

impl PdhMon {
    pub fn new() -> Option<PdhMon> {
        let q = PdhQuery::open()?;
        let commit = q.add_english_counter(r"\Memory\Committed Bytes");
        let commit_limit = q.add_english_counter(r"\Memory\Commit Limit");
        let disk_read = q.add_english_counter(r"\PhysicalDisk(*)\Disk Read Bytes/sec");
        let disk_write = q.add_english_counter(r"\PhysicalDisk(*)\Disk Write Bytes/sec");
        let disk_time = q.add_english_counter(r"\PhysicalDisk(*)\% Disk Time");
        let gpu_util = q.add_english_counter(r"\GPU Engine(*)\Utilization Percentage");
        let gpu_mem = q.add_english_counter(r"\GPU Process Memory(*)\Local Usage");
        let mon = Self {
            q,
            commit,
            commit_limit,
            disk_read,
            disk_write,
            disk_time,
            gpu_util,
            gpu_mem,
        };
        // Seed the counters so the first real sample has rate data.
        mon.q.collect();
        Some(mon)
    }

    pub fn sample(&self) -> PdhSample {
        if !self.q.collect() {
            return PdhSample::default();
        }
        let scalar = |c: Option<isize>| c.and_then(|c| self.q.scalar(c));
        let sum = |c: Option<isize>| -> Option<f64> {
            c.map(|c| self.q.array(c))
                .map(|items| items.iter().map(|(_, v)| *v).sum())
        };
        PdhSample {
            commit_total_bytes: scalar(self.commit).unwrap_or(0.0).max(0.0) as u64,
            commit_limit_bytes: scalar(self.commit_limit).unwrap_or(0.0).max(0.0) as u64,
            read_bps: sum(self.disk_read).unwrap_or(0.0).max(0.0),
            write_bps: sum(self.disk_write).unwrap_or(0.0).max(0.0),
            activity_pct: sum(self.disk_time).unwrap_or(0.0).clamp(0.0, 100.0) as f32,
            gpu_util_sum: sum(self.gpu_util).map(|v| v.clamp(0.0, 100.0)),
            gpu_mem_used: sum(self.gpu_mem).map(|v| v.max(0.0)),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pdh_mon_opens_or_none() {
        // On CI/locked-down systems PDH can be unavailable; either outcome is fine.
        let mon = super::PdhMon::new();
        if let Some(mon) = mon {
            let s = mon.sample();
            // commit limit is a static-ish gauge available since the seed collect
            assert!(s.gpu_util_sum.is_none() || s.gpu_util_sum.unwrap() >= 0.0);
        }
    }
}
