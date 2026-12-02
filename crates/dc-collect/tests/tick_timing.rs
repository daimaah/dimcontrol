//! Guards the sampler tick path against blocking regressions: a tick must
//! stay fast even when wintrust verification is slow or hung (verification
//! runs on an isolated worker thread — see `dc_collect::authenticode`).

#[test]
fn five_refreshes_stay_fast() {
    let mut c = dc_collect::system::SystemCollector::new();
    let mut prev = std::time::Instant::now();
    for i in 0..5 {
        let t = std::time::Instant::now();
        let (_cpu, _mem, _disks, _net, procs) = c.refresh(prev.elapsed());
        prev = std::time::Instant::now();
        println!("tick {i}: {:?} ({} procs)", t.elapsed(), procs.len());
        assert!(
            t.elapsed() < std::time::Duration::from_secs(5),
            "tick {i} took {:?}",
            t.elapsed()
        );
    }
}
