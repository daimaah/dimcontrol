//! CPU / memory / disks / network / process collector built on `sysinfo`.

use dc_core::{CpuInfo, DiskInfo, MemoryInfo, NetInfo, ProcessInfo};
use std::time::Duration;
use sysinfo::{Disks, Networks, ProcessesToUpdate, System};

pub struct SystemCollector {
    sys: System,
    nets: Networks,
    disks: Disks,
    exe_info: crate::authenticode::ExeInfoCache,
    net_counter: crate::process_net::NetCounter,
}

impl SystemCollector {
    pub fn new() -> Self {
        Self {
            sys: System::new(),
            nets: Networks::new_with_refreshed_list(),
            disks: Disks::new_with_refreshed_list(),
            exe_info: crate::authenticode::ExeInfoCache::new(),
            net_counter: crate::process_net::NetCounter::new(),
        }
    }

    /// Refresh everything and produce this tick's view. `elapsed` is the time
    /// since the previous refresh, used to convert cumulative deltas to rates.
    pub fn refresh(
        &mut self,
        elapsed: Duration,
    ) -> (
        CpuInfo,
        MemoryInfo,
        Vec<DiskInfo>,
        NetInfo,
        Vec<ProcessInfo>,
    ) {
        self.sys.refresh_cpu_all();
        self.sys.refresh_memory();
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        // Refill the signature-verification budget and drain queued executables.
        self.exe_info.begin_tick();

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
                    // Filled in from IO-counter deltas below.
                    net_bps: 0.0,
                    connections: Vec::new(),
                    priority_class: crate::process_priority::get(pid),
                    signature,
                    publisher,
                }
            })
            .collect();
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

        (cpu, memory, disks, net, procs)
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
        let (cpu, mem, disks, _net, procs) = c.refresh(std::time::Duration::from_secs(1));
        assert!(mem.total_bytes > 0, "total memory must be visible");
        assert!(
            (0.0..=100.0).contains(&cpu.usage),
            "usage must be a sane percent"
        );
        assert!(!procs.is_empty(), "process list must not be empty");

        let mounts: Vec<&str> = disks.iter().map(|d| d.mount.as_str()).collect();
        let mut sorted = mounts.clone();
        sorted.sort_by_key(|m| m.to_lowercase());
        assert_eq!(mounts, sorted, "disks must be sorted by mount point");
    }
}
