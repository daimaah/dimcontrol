//! CPU / memory / disks / network / process collector built on `sysinfo`.
//!
//! Split into a light refresh (system-wide counters, every tick) and a heavy
//! refresh (full process table, every other tick at the default cadence —
//! the UI only consumes processes at 2 s anyway). Per-pid priority reads are
//! cached between refreshes; failed opens are cached as `None` so protected
//! processes are not retried every tick.

use dc_core::{ConnectionList, CpuInfo, DiskInfo, MemoryInfo, NetInfo, PriorityClass, ProcessInfo};
use std::collections::HashMap;
use std::time::Duration;
use sysinfo::{Disks, Networks, ProcessesToUpdate, System};

/// How many heavy refreshes between wholesale priority-cache rebuilds.
const PRIORITY_REFRESH_EVERY: u32 = 10;

pub struct SystemCollector {
    sys: System,
    nets: Networks,
    disks: Disks,
    exe_info: crate::authenticode::ExeInfoCache,
    net_counter: crate::process_net::NetCounter,
    /// pid → priority; `None` = unreadable (protected/system). Rebuilt every
    /// `PRIORITY_REFRESH_EVERY` heavy refreshes, consulted otherwise.
    priority_cache: HashMap<u32, Option<PriorityClass>>,
    priority_until_refresh: u32,
}

impl SystemCollector {
    pub fn new() -> Self {
        Self {
            sys: System::new(),
            nets: Networks::new_with_refreshed_list(),
            disks: Disks::new_with_refreshed_list(),
            exe_info: crate::authenticode::ExeInfoCache::new(),
            net_counter: crate::process_net::NetCounter::new(),
            priority_cache: HashMap::new(),
            priority_until_refresh: 0,
        }
    }

    /// Light refresh: everything except the process table.
    pub fn refresh_system(
        &mut self,
        elapsed: Duration,
    ) -> (CpuInfo, MemoryInfo, Vec<DiskInfo>, NetInfo) {
        self.sys.refresh_cpu_all();
        self.sys.refresh_memory();

        let secs = elapsed.as_secs_f64().max(0.001);

        let cpu = CpuInfo {
            usage: self.sys.global_cpu_usage(),
            per_core: self.sys.cpus().iter().map(|c| c.cpu_usage()).collect(),
            freq_mhz: self.sys.cpus().iter().map(|c| c.frequency()).collect(),
            brand: self
                .sys
                .cpus()
                .first()
                .map(|c| c.brand().trim().to_string())
                .unwrap_or_default(),
            logical_cores: self.sys.cpus().len(),
        };

        let memory = MemoryInfo {
            total_bytes: self.sys.total_memory(),
            used_bytes: self.sys.used_memory(),
            available_bytes: self.sys.available_memory(),
            // Commit charge comes from PDH (see `pdh::PdhMon`).
            commit_total_bytes: 0,
            commit_limit_bytes: 0,
        };

        self.disks.refresh(true);
        let mut disks: Vec<DiskInfo> = self
            .disks
            .list()
            .iter()
            .map(|d| DiskInfo {
                mount: d.mount_point().to_string_lossy().into_owned(),
                total_bytes: d.total_space(),
                free_bytes: d.available_space(),
                kind: d.kind().to_string(),
            })
            .collect();
        // Stable, human-expected ordering (C:\, D:\, …) regardless of the
        // order the mount table reports.
        disks.sort_by_key(|d| d.mount.to_lowercase());

        self.nets.refresh(true);
        let mut rx = 0.0f64;
        let mut tx = 0.0f64;
        for data in self.nets.values() {
            rx += data.received() as f64;
            tx += data.transmitted() as f64;
        }
        let net = NetInfo {
            rx_bps: rx / secs,
            tx_bps: tx / secs,
        };

        (cpu, memory, disks, net)
    }

    /// Heavy refresh: re-enumerate the process table, attach signatures,
    /// priorities, and the network estimate. `secs` is the elapsed time since
    /// the previous refresh, used to convert cumulative deltas to rates.
    pub fn refresh_processes(&mut self, secs: f64) -> Vec<ProcessInfo> {
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        // Refill the signature-verification budget and drain queued executables.
        self.exe_info.begin_tick();
        self.priority_tick();

        let mut procs: Vec<ProcessInfo> = self
            .sys
            .processes()
            .values()
            .map(|p| {
                let du = p.disk_usage();
                let pid = p.pid().as_u32();
                // Signature verdicts are budget-verified and cached per path;
                // "unknown" reads back as None until the queue drains.
                let (signature, publisher) = match p.exe() {
                    Some(exe) => {
                        let (sig, pubr) = self.exe_info.lookup(exe);
                        (sig.map(str::to_string), pubr)
                    }
                    None => (None, None),
                };
                ProcessInfo {
                    pid,
                    name: p.name().to_string_lossy().into_owned(),
                    path: p.exe().map(|e| e.to_string_lossy().into_owned()),
                    cpu_usage: p.cpu_usage(),
                    memory_bytes: p.memory(),
                    disk_read_bps: du.read_bytes as f64 / secs,
                    disk_write_bps: du.written_bytes as f64 / secs,
                    // Priority filled in from the cache below; net estimate
                    // likewise from IO-counter deltas.
                    net_bps: 0.0,
                    connections: ConnectionList::default(),
                    priority_class: None,
                    signature,
                    publisher,
                }
            })
            .collect();

        // Priority: serve from the cache; only brand-new pids cost a read.
        {
            let new_pids: Vec<u32> = procs
                .iter()
                .map(|p| p.pid)
                .filter(|pid| !self.priority_cache.contains_key(pid))
                .collect();
            for pid in new_pids {
                let fresh = crate::process_priority::get(pid);
                self.priority_cache.insert(pid, fresh);
            }
            for p in &mut procs {
                p.priority_class = self.priority_cache.get(&p.pid).copied().flatten();
            }
        }

        let pids: Vec<u32> = procs.iter().map(|p| p.pid).collect();
        let net_rates = self.net_counter.rates(&pids, secs);
        for p in &mut procs {
            p.net_bps = net_rates.get(&p.pid).copied().unwrap_or(0.0);
        }
        procs.sort_by(|a, b| {
            b.cpu_usage
                .partial_cmp(&a.cpu_usage)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.name.cmp(&b.name))
        });
        procs
    }

    /// Cached priority for a pid, refreshing the whole cache periodically and
    /// resolving only brand-new pids in between.
    fn refresh_priority_cache(&mut self, pids: &[u32]) {
        // Drop dead pids, read the survivors (negative results cached too —
        // protected processes fail OpenProcess every time otherwise).
        let alive: std::collections::HashSet<u32> = pids.iter().copied().collect();
        self.priority_cache.retain(|pid, _| alive.contains(pid));
        for pid in pids {
            if !self.priority_cache.contains_key(pid) {
                let fresh = crate::process_priority::get(*pid);
                self.priority_cache.insert(*pid, fresh);
            }
        }
        self.priority_until_refresh = PRIORITY_REFRESH_EVERY;
    }

    /// Countdown driving the wholesale cache rebuild; between rebuilds new
    /// pids are resolved individually by `priority_for`.
    fn priority_tick(&mut self) {
        if self.priority_until_refresh == 0 {
            let pids: Vec<u32> = self.sys.processes().keys().map(|k| k.as_u32()).collect();
            self.refresh_priority_cache(&pids);
        } else {
            self.priority_until_refresh -= 1;
        }
    }
}

impl Default for SystemCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn collector_constructs() {
        let mut c = super::SystemCollector::new();
        let (cpu, mem, _disks, _net) = c.refresh_system(std::time::Duration::from_secs(1));
        assert!(mem.total_bytes > 0, "total memory must be visible");
        assert!(
            (0.0..=100.0).contains(&cpu.usage),
            "usage must be a sane percent"
        );

        let procs = c.refresh_processes(1.0);
        assert!(!procs.is_empty(), "process list must not be empty");
        // Priorities are cached after the first read.
        assert!(!c.priority_cache.is_empty(), "priority cache must populate");
    }
}
