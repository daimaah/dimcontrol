//! Guards the sampler tick path against blocking regressions: a light tick
//! (system-wide counters) and a heavy tick (process table + priorities +
//! IO-counter snapshot + connections) must both stay far under the sampler
//! interval, even when wintrust verification is slow or hung (verification
//! runs on an isolated worker thread — see `dc_collect::authenticode`).
//! Stage timings are printed so performance regressions show up in CI logs.

#[test]
fn five_refreshes_stay_fast() {
    let mut c = dc_collect::system::SystemCollector::new();
    let mut prev = std::time::Instant::now();
    for i in 0..5 {
        let t0 = std::time::Instant::now();
        let (_cpu, _mem, _disks, _net) = c.refresh_system(prev.elapsed());
        let t1 = std::time::Instant::now();
        let procs = c.refresh_processes(t1.duration_since(t0).as_secs_f64().max(0.001));
        let t2 = std::time::Instant::now();
        let conns = dc_collect::netstat::connections_by_pid();
        prev = std::time::Instant::now();

        println!(
            "tick {i}: light={:?} heavy(procs+priority+net-est)={:?} netstat={:?} ({} procs, {} with sockets)",
            t1.duration_since(t0),
            t2.duration_since(t1),
            prev.duration_since(t2),
            procs.len(),
            conns.len(),
        );
        let heavy_total = t0.elapsed();
        assert!(
            heavy_total < std::time::Duration::from_millis(2000),
            "tick {i} took {:?}",
            heavy_total
        );
    }
}
