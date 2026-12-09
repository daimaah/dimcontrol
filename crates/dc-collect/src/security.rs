//! Security monitors that need Windows APIs the alert engine doesn't have:
//! the WinINET proxy configuration, per-adapter DNS servers, and executable
//! file versions (the GlassWire "application-info" monitor's data source).
//!
//! Everything here is read-only and unprivileged. The engine does the
//! baseline/dedup/alerting; these functions only produce comparable state
//! strings and version lookups.

use std::collections::{HashMap, HashSet};

/// Canonical state string of the current user's WinINET proxy configuration
/// (Internet Options → Connections → LAN settings): direct / explicit server
/// / PAC script. `None` = the registry read failed.
pub fn proxy_state() -> Option<String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
    use winreg::RegKey;
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ,
        )
        .ok()?;
    let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
    let server: String = key.get_value("ProxyServer").unwrap_or_default();
    let pac: String = key.get_value("AutoConfigURL").unwrap_or_default();
    let server = server.trim().to_string();
    let pac = pac.trim().to_string();
    Some(if !pac.is_empty() {
        format!("on (PAC: {pac})")
    } else if enabled != 0 && !server.is_empty() {
        format!("on (server: {server})")
    } else if enabled != 0 {
        "on (no server configured)".to_string()
    } else {
        "off".to_string()
    })
}

/// Canonical state string of every up adapter's DNS servers (v4 then v6,
/// adapter order and server lists sorted so cosmetic reorderings never
/// look like a change). `None` = the enumeration failed.
pub fn dns_state() -> Option<String> {
    let mut adapters = dns_servers()?;
    if adapters.is_empty() {
        return Some("no DNS servers configured".to_string());
    }
    adapters.sort();
    Some(
        adapters
            .iter()
            .map(|(name, servers)| format!("{name}: {}", servers.join(",")))
            .collect::<Vec<_>>()
            .join(" | "),
    )
}

/// (adapter friendly name, sorted unique DNS IPs) for every adapter that has
/// DNS servers configured.
fn dns_servers() -> Option<Vec<(String, Vec<String>)>> {
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_UNSPEC, SOCKADDR_INET};

    let mut size = 16 * 1024u32;
    let mut buf;
    // Bounded retries: with volatile adapters (VPN/teredo) the reported
    // size can oscillate between calls, and an unbounded retry loop hangs
    // the caller forever.
    let mut attempts = 0;
    loop {
        attempts += 1;
        buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                GAA_FLAG_INCLUDE_GATEWAYS
                    | GAA_FLAG_SKIP_ANYCAST
                    | GAA_FLAG_SKIP_MULTICAST
                    | GAA_FLAG_SKIP_UNICAST,
                None,
                Some(buf.as_mut_ptr().cast()),
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW.0 && attempts < 3 {
            continue;
        }
        if rc != 0 {
            return None;
        }
        break;
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while let Some(adapter) = unsafe { cur.as_ref() } {
        if adapter.OperStatus == IfOperStatusUp {
            let name = unsafe { adapter.FriendlyName.to_string() }.unwrap_or_default();
            let mut servers: Vec<String> = Vec::new();
            let mut dns = adapter.FirstDnsServerAddress;
            while let Some(row) = unsafe { dns.as_ref() } {
                let sa = unsafe { &*(row.Address.lpSockaddr as *const SOCKADDR_INET) };
                let ip = sock_to_ip(sa);
                if let Some(ip) = ip {
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
                dns = row.Next;
            }
            if !servers.is_empty() {
                servers.sort();
                out.push((name, servers));
            }
        }
        cur = adapter.Next;
        if adapter.Next.is_null() {
            break;
        }
    }
    Some(out)
}

/// SOCKADDR_INET → IP string, both families (union read needs unsafe).
fn sock_to_ip(sa: &windows::Win32::Networking::WinSock::SOCKADDR_INET) -> Option<String> {
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    unsafe {
        if sa.si_family == AF_INET {
            let b = sa.Ipv4.sin_addr.S_un.S_un_b;
            Some(format!("{}.{}.{}.{}", b.s_b1, b.s_b2, b.s_b3, b.s_b4))
        } else if sa.si_family == AF_INET6 {
            let b = sa.Ipv6.sin6_addr.u.Byte;
            let seg = |i: usize| u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
            Some(
                (0..8)
                    .map(|i| format!("{:x}", seg(i)))
                    .collect::<Vec<_>>()
                    .join(":"),
            )
        } else {
            None
        }
    }
}

/// Fixed-file version ("1.2.3.4") from an executable's version resource.
/// `None` = unreadable, non-local, or no VS_FIXEDFILEINFO (string-only
/// resources are deliberately not used — they are locale-dependent).
#[cfg(windows)]
pub fn file_version(path: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
        VS_FIXEDFILEINFO,
    };
    // GetDriveTypeW's DRIVE_FIXED (3) — the constant isn't generated in
    // windows-rs 0.58.
    const DRIVE_FIXED: u32 = 3;
    // Version reads on network/removable paths can block for the full SMB
    // timeout (a dead mapped drive once hung the sampler this fed) — only
    // read from fixed local drives. UNC and malformed paths skip outright.
    let root = windows_root(path)?;
    let root_wide: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(root_wide.as_ptr())) };
    if drive_type != DRIVE_FIXED {
        return None;
    }
    let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(PCWSTR(wide.as_ptr()), 0, size, data.as_mut_ptr().cast()).is_err() {
            return None;
        }
        let mut info: *mut VS_FIXEDFILEINFO = std::ptr::null_mut();
        let mut len = 0u32;
        if !VerQueryValueW(
            data.as_ptr().cast(),
            windows::core::w!("\\"),
            std::ptr::from_mut(&mut info).cast(),
            &mut len,
        )
        .as_bool()
        {
            return None;
        }
        if info.is_null() || len < std::mem::size_of::<VS_FIXEDFILEINFO>() as u32 {
            return None;
        }
        let v = *info;
        Some(format!(
            "{}.{}.{}.{}",
            v.dwFileVersionMS >> 16,
            v.dwFileVersionMS & 0xffff,
            v.dwFileVersionLS >> 16,
            v.dwFileVersionLS & 0xffff
        ))
    }
}

/// "C:" from `C:\...`, lowercased; None for UNC (`\\server\...`) or
/// path-less input.
#[cfg(windows)]
fn windows_root(path: &str) -> Option<String> {
    let p = path.trim_start_matches('"');
    let bytes = p.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(p[..2].to_ascii_lowercase())
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn file_version(_path: &str) -> Option<String> {
    None
}

/// One detected version change: old/new are both Some and differ.
#[derive(Debug, Clone, PartialEq)]
pub struct VersionChange {
    pub path: String,
    pub old: String,
    pub new: String,
}

/// What one [`VersionWatcher::poll`] produced: changes for the alert engine
/// and every fresh (path, version) pair for persistence.
#[derive(Debug, Clone, Default)]
pub struct VersionPoll {
    pub changes: Vec<VersionChange>,
    pub seen: Vec<(String, String)>,
}

/// Tracks executable paths → file version across the sampler's process
/// table. The cache is seeded from the persisted baseline so an update that
/// happened while DimControl was closed alerts on the next sweep.
///
/// Budgeted: at most [`NEW_PATHS_PER_POLL`] first-time version reads and
/// [`RECHECK_PER_POLL`] cache re-reads per poll, walking the cache
/// round-robin, so a process-table burst or a huge cache can't stall ticks.
pub struct VersionWatcher {
    versions: HashMap<String, String>,
    order: Vec<String>,
    in_order: HashSet<String>,
    cursor: usize,
    fresh_seen: HashSet<String>,
}

const NEW_PATHS_PER_POLL: usize = 16;
const RECHECK_PER_POLL: usize = 32;
/// Cap the cache so a pathological process table can't grow it forever.
const CACHE_CAP: usize = 8_192;

impl VersionWatcher {
    pub fn new(seed: HashMap<String, String>) -> Self {
        let order: Vec<String> = seed.keys().cloned().collect();
        let in_order = order.iter().cloned().collect();
        Self {
            versions: seed,
            order,
            in_order,
            cursor: 0,
            fresh_seen: HashSet::new(),
        }
    }

    /// First-seen paths are read and recorded (persisted but silent);
    /// re-checks compare against the cached version and surface changes.
    pub fn poll(&mut self, paths: &[String]) -> VersionPoll {
        let mut out = VersionPoll::default();

        // 1. First sightings (bounded per poll, leftover waits for the next).
        // Only successfully-read paths are marked seen, so protected
        // executables and installers mid-replace retry on a later poll
        // instead of being silently dropped forever.
        let mut attempts = 0;
        for path in paths {
            if attempts >= NEW_PATHS_PER_POLL {
                break;
            }
            let key = path.to_lowercase();
            if self.versions.contains_key(&key) || self.fresh_seen.contains(&key) {
                continue;
            }
            attempts += 1;
            if let Some(v) = file_version(path) {
                self.fresh_seen.insert(key.clone());
                self.record(key.clone(), v.clone());
                out.seen.push((key, v));
            }
        }

        // 2. Round-robin re-check of known paths.
        if !self.order.is_empty() {
            self.cursor %= self.order.len();
            for i in 0..self.order.len().min(RECHECK_PER_POLL) {
                let idx = (self.cursor + i) % self.order.len();
                let key = self.order[idx].clone();
                let Some(path) = paths.iter().find(|p| p.to_lowercase() == key) else {
                    continue;
                };
                let Some(new_v) = file_version(path) else {
                    continue;
                };
                let changed = match self.versions.get(&key) {
                    Some(old) => *old != new_v,
                    None => false,
                };
                if changed {
                    let old = self.versions.get(&key).cloned().unwrap_or_default();
                    out.changes.push(VersionChange {
                        path: path.clone(),
                        old,
                        new: new_v.clone(),
                    });
                    self.record(key.clone(), new_v.clone());
                    out.seen.push((key, new_v));
                }
            }
            self.cursor = (self.cursor + RECHECK_PER_POLL) % self.order.len().max(1);
        }
        out
    }

    fn record(&mut self, key: String, version: String) {
        if !self.in_order.contains(&key) {
            if self.order.len() >= CACHE_CAP {
                // Drop the oldest quarter instead of growing unbounded.
                let drop = self.order.len() / 4;
                for old in self.order.drain(..drop) {
                    self.versions.remove(&old);
                    self.in_order.remove(&old);
                }
            }
            self.order.push(key.clone());
            self.in_order.insert(key.clone());
        }
        self.versions.insert(key, version);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recheck_target() -> String {
        // A real system executable with a version resource on every machine.
        r"C:\Windows\System32\cmd.exe".to_string()
    }

    #[test]
    fn proxy_state_reads_something() {
        // Live read: the value varies by machine, but the read itself must
        // succeed and produce a canonical state.
        let state = proxy_state();
        println!("proxy state: {state:?}");
        assert!(state.is_some());
    }

    #[test]
    fn dns_state_reads_something() {
        let state = dns_state();
        println!("dns state: {:?}", state.as_deref().map(|s| s.len()));
        assert!(state.is_some());
    }

    #[test]
    fn cmd_exe_has_a_fixed_version() {
        let v = file_version(&recheck_target());
        println!("cmd.exe version: {v:?}");
        let v = v.expect("cmd.exe should carry a VS_FIXEDFILEINFO");
        assert!(v.split('.').count() == 4);
    }

    #[test]
    fn watcher_detects_change_and_persists_seen() {
        let path = recheck_target();
        let mut w = VersionWatcher::new(HashMap::new());
        // First poll adopts silently and reports the version as seen.
        let poll = w.poll(std::slice::from_ref(&path));
        assert!(poll.changes.is_empty());
        assert_eq!(poll.seen.len(), 1);
        let v0 = poll.seen[0].1.clone();

        // Same version again: nothing new.
        let poll = w.poll(std::slice::from_ref(&path));
        assert!(poll.changes.is_empty());
        assert!(poll.seen.is_empty());

        // A different cached version + a changed file: change surfaces.
        // Simulate by reseeding the watcher with a stale version.
        let mut w = VersionWatcher::new(HashMap::from([(path.to_lowercase(), "0.0.0.0".into())]));
        let poll = w.poll(std::slice::from_ref(&path));
        assert_eq!(poll.changes.len(), 1);
        assert_eq!(poll.changes[0].old, "0.0.0.0");
        assert_eq!(poll.changes[0].new, v0);
        assert!(poll.seen.contains(&(path.to_lowercase(), v0)));
    }

    #[test]
    fn watcher_adopts_new_paths_bounded() {
        let mut w = VersionWatcher::new(HashMap::new());
        // cmd.exe first (the budget counts attempts): it adopts; the fake
        // paths behind it have no version resource, fail to read, stay
        // unseen and don't crowd the real one out.
        let paths: Vec<String> = [recheck_target()]
            .into_iter()
            .chain(
                (0..NEW_PATHS_PER_POLL + 4).map(|i| format!(r"C:\Windows\System32\notepad{i}.exe")),
            )
            .collect();
        let poll = w.poll(&paths);
        assert_eq!(poll.seen.len(), 1);
        assert!(poll.changes.is_empty());
    }
}
