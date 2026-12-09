//! LAN device discovery for the "Things" inventory: ARP-table enumeration,
//! a UDP-triggered ARP sweep of the local subnet, reverse-DNS hostnames.
//!
//! All of this is user-mode and unprivileged: sending a UDP datagram to an
//! on-link address makes the kernel ARP for it even when nothing listens on
//! the target port, so `GetIpNetTable2` picks up hosts that don't answer any
//! probe. No ICMP echo, no admin, no driver.

use serde::Serialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

/// How long to wait after the sweep for ARP entries to settle.
const SWEEP_WAIT_MS: u64 = 2_000;
/// Cap on hosts probed in one scan (an adapter's /24 slice).
pub const MAX_SWEEP_HOSTS: usize = 254;
/// Reverse-DNS lookups are bounded — resolution can stall on networks with
/// no resolver.
const HOSTNAME_BUDGET: usize = 64;
const HOSTNAME_DEADLINE_MS: u64 = 2_500;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanEntry {
    pub ip: String,
    /// Lowercased `aa:bb:cc:dd:ee:ff`, when the neighbor resolved.
    pub mac: Option<String>,
    /// Reverse-DNS name for the IP, when one resolved.
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LanScan {
    /// "192.168.1.0/24" style summary of the scanned network.
    pub subnet: Option<String>,
    /// This machine's own IPv4 addresses.
    pub local_ips: Vec<String>,
    /// This machine's own adapter MACs.
    pub local_macs: Vec<String>,
    /// Default-gateway addresses (the router).
    pub gateway_ips: Vec<String>,
    /// Discovered neighbors, sorted by IP.
    pub entries: Vec<LanEntry>,
    /// How many addresses the sweep probed.
    pub swept: u32,
    pub duration_ms: u64,
    pub error: Option<String>,
}

/// One adapter's view used to derive the scan scope.
#[derive(Debug, Clone, PartialEq)]
pub struct AdapterView {
    pub ip: Ipv4Addr,
    /// On-link prefix length reported by the OS (capped to /24 for sweeping).
    pub prefix: u8,
    pub mac: Option<String>,
    pub gateway: Option<Ipv4Addr>,
}

/// Run one discovery pass against the best on-link IPv4 adapter.
pub fn scan() -> LanScan {
    let started = Instant::now();
    let mut out = LanScan::default();

    let adapters = adapters();
    if adapters.is_empty() {
        out.error = Some("no IPv4 network adapter found".into());
        out.duration_ms = started.elapsed().as_millis() as u64;
        return out;
    }
    let best = adapters
        .iter()
        .find(|a| a.gateway.is_some())
        .cloned()
        .unwrap_or_else(|| adapters[0].clone());

    out.subnet = Some(format!(
        "{}/{}",
        net_base(best.ip, best.prefix),
        best.prefix
    ));
    out.local_ips = adapters.iter().map(|a| a.ip.to_string()).collect();
    out.local_macs = adapters
        .iter()
        .filter_map(|a| a.mac.clone())
        .collect::<Vec<_>>();
    out.gateway_ips = adapters
        .iter()
        .filter_map(|a| a.gateway.map(|g| g.to_string()))
        .collect::<Vec<_>>();

    // Passive read first (devices talked to recently), sweep, then read again.
    let before = read_arp();
    let targets = sweep_targets(best.ip, best.prefix);
    out.swept = targets.len() as u32;
    probe(&targets);
    std::thread::sleep(Duration::from_millis(SWEEP_WAIT_MS));
    let after = read_arp();

    let mut by_ip: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (ip, mac) in before.iter().chain(after.iter()) {
        by_ip
            .entry(ip.clone())
            .and_modify(|m| {
                if let Some(mac) = mac {
                    *m = Some(mac.clone());
                }
            })
            .or_insert(mac.clone());
    }

    // Hostnames are the slow part — resolve in bounded parallel threads.
    let ips: Vec<String> = by_ip.keys().take(HOSTNAME_BUDGET).cloned().collect();
    let hostnames = reverse_dns(&ips);

    for (ip, mac) in by_ip {
        out.entries.push(LanEntry {
            hostname: hostnames.get(&ip).cloned().flatten(),
            ip,
            mac,
        });
    }
    out.duration_ms = started.elapsed().as_millis() as u64;
    out
}

/// Enumerate IPv4 unicast adapters (with MAC + gateway) in a best-effort way.
fn adapters() -> Vec<AdapterView> {
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

    let mut size = 16 * 1024u32;
    let mut buf;
    // GetAdaptersAddresses is the growable-buffer dance — bounded, because
    // with volatile adapters the reported size can oscillate and an
    // unbounded retry loop hangs the scanner.
    let mut attempts = 0;
    loop {
        attempts += 1;
        buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET.0 as u32,
                GAA_FLAG_INCLUDE_GATEWAYS
                    | GAA_FLAG_SKIP_ANYCAST
                    | GAA_FLAG_SKIP_MULTICAST
                    | GAA_FLAG_SKIP_DNS_SERVER,
                None,
                Some(buf.as_mut_ptr().cast()),
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW.0 && attempts < 3 {
            continue;
        }
        if rc != 0 {
            return Vec::new();
        }
        break;
    }

    let mut out = Vec::new();
    let mut cur = buf
        .as_ptr()
        .cast::<windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH>();
    while let Some(adapter) = unsafe { cur.as_ref() } {
        if adapter.OperStatus == IfOperStatusUp && adapter.PhysicalAddressLength > 0 {
            let mac =
                format_mac(&adapter.PhysicalAddress[..adapter.PhysicalAddressLength as usize]);
            let mut ips: Vec<AdapterView> = Vec::new();
            let mut uni = adapter.FirstUnicastAddress;
            while let Some(u) = unsafe { uni.as_ref() } {
                let sa = unsafe { &*(u.Address.lpSockaddr as *const SOCKADDR_INET) };
                if unsafe { sa.si_family } == AF_INET {
                    let b = unsafe { sa.Ipv4.sin_addr.S_un.S_un_b };
                    let ip = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
                    // Skip loopback + APIPA self-assigned addresses.
                    if !ip.is_loopback() && !ip.is_link_local() {
                        ips.push(AdapterView {
                            ip,
                            prefix: u.OnLinkPrefixLength.min(24),
                            mac: mac.clone(),
                            gateway: None,
                        });
                    }
                }
                uni = u.Next;
            }
            let mut gw: Option<Ipv4Addr> = None;
            let mut g = adapter.FirstGatewayAddress;
            while let Some(gw_row) = unsafe { g.as_ref() } {
                let sa = unsafe { &*(gw_row.Address.lpSockaddr as *const SOCKADDR_INET) };
                if unsafe { sa.si_family } == AF_INET {
                    let b = unsafe { sa.Ipv4.sin_addr.S_un.S_un_b };
                    gw = Some(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4));
                    break;
                }
                g = gw_row.Next;
            }
            // One view per adapter: attach the gateway to its first unicast.
            if let Some(first) = ips.first_mut() {
                first.gateway = gw;
            }
            out.extend(ips);
        }
        cur = adapter.Next;
        if adapter.Next.is_null() {
            break;
        }
    }
    out
}

fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.iter().all(|b| *b == 0) || bytes.iter().all(|b| *b == 0xff) {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// The network base address for display ("192.168.1.0" of a /24).
fn net_base(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let bits = u32::from(ip);
    if prefix == 0 {
        return Ipv4Addr::from(0);
    }
    let mask = u32::MAX << (32 - prefix.min(32));
    Ipv4Addr::from(bits & mask)
}

/// Hosts to probe: the adapter's /24 slice (prefix capped so a /16 network
/// doesn't turn into a 65k-address sweep), minus network and broadcast.
pub fn sweep_targets(ip: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    let base = u32::from(net_base(ip, prefix.max(24)));
    let mut out = Vec::with_capacity(MAX_SWEEP_HOSTS);
    for i in 1..=MAX_SWEEP_HOSTS as u32 {
        out.push(Ipv4Addr::from(base + i));
    }
    out
}

/// Fire a zero-byte UDP datagram at every target: the kernel resolves the
/// neighbor even though nothing listens on the port.
fn probe(targets: &[Ipv4Addr]) {
    let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    let _ = sock.set_nonblocking(true);
    for ip in targets {
        let sa = std::net::SocketAddr::from((std::net::IpAddr::from(*ip), 9u16));
        let _ = sock.send_to(&[], sa);
    }
}

/// (ip, lowercased mac) pairs currently in the kernel neighbor table, v4 only.
fn read_arp() -> Vec<(String, Option<String>)> {
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpNetTable2};
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

    let mut table: *mut windows::Win32::NetworkManagement::IpHelper::MIB_IPNET_TABLE2 =
        std::ptr::null_mut();
    let rc = unsafe { GetIpNetTable2(AF_INET, &mut table) };
    if rc != NO_ERROR || table.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    unsafe {
        let t = &*table;
        for i in 0..t.NumEntries as usize {
            let row = &*t.Table.as_ptr().add(i);
            let sa: &SOCKADDR_INET = &row.Address;
            if sa.si_family != AF_INET {
                continue;
            }
            let b = sa.Ipv4.sin_addr.S_un.S_un_b;
            let ip = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
            // is_broadcast() only catches 255.255.255.255; a /24's subnet
            // broadcast ends in .255 and shows up in ARP with an all-ff MAC.
            let last = ip.octets()[3];
            if ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_link_local()
                || ip.is_multicast()
                || last == 255
            {
                continue;
            }
            let Some(mac) = format_mac(&row.PhysicalAddress[..row.PhysicalAddressLength as usize])
            else {
                continue;
            };
            out.push((ip.to_string(), Some(mac)));
        }
        FreeMibTable(table.cast());
    }
    out
}

/// Reverse-DNS for discovered IPs, in bounded parallel threads with a shared
/// deadline so a resolver-less network can't stall the scan.
fn reverse_dns(ips: &[String]) -> BTreeMap<String, Option<String>> {
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    for ip in ips {
        let Ok(addr): Result<IpAddr, _> = ip.parse() else {
            continue;
        };
        let ip = ip.clone();
        let tx = tx.clone();
        std::thread::Builder::new()
            .name(format!("lan-dns-{ip}"))
            .spawn(move || {
                let name = hostname_for(addr);
                let _ = tx.send((ip, name));
            })
            .ok();
    }
    drop(tx);
    let deadline = Instant::now() + Duration::from_millis(HOSTNAME_DEADLINE_MS);
    let mut out: BTreeMap<String, Option<String>> =
        ips.iter().map(|ip| (ip.clone(), None)).collect();
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok((ip, name)) => {
                out.insert(ip, name);
                if out.values().all(|v| v.is_some()) {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    out
}

/// One blocking reverse lookup (runs on a worker thread).
#[cfg(windows)]
fn hostname_for(addr: IpAddr) -> Option<String> {
    use windows::Win32::Networking::WinSock::{
        getnameinfo, socklen_t, AF_INET, AF_INET6, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };
    match addr {
        IpAddr::V4(ip) => {
            let b = ip.octets();
            let sa = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: windows::Win32::Networking::WinSock::IN_ADDR {
                    S_un: windows::Win32::Networking::WinSock::IN_ADDR_0 {
                        S_un_b: windows::Win32::Networking::WinSock::IN_ADDR_0_0 {
                            s_b1: b[0],
                            s_b2: b[1],
                            s_b3: b[2],
                            s_b4: b[3],
                        },
                    },
                },
                sin_zero: [0; 8],
            };
            let mut host = [0u8; 256];
            let rc = unsafe {
                getnameinfo(
                    &sa as *const SOCKADDR_IN as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            };
            if rc != 0 {
                return None;
            }
            Some(cstr_to_string(&host))
        }
        IpAddr::V6(ip) => {
            let sa = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: windows::Win32::Networking::WinSock::IN6_ADDR {
                    u: windows::Win32::Networking::WinSock::IN6_ADDR_0 { Byte: ip.octets() },
                },
                Anonymous: windows::Win32::Networking::WinSock::SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            };
            let mut host = [0u8; 256];
            let rc = unsafe {
                getnameinfo(
                    &sa as *const SOCKADDR_IN6 as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN6>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            };
            if rc != 0 {
                return None;
            }
            Some(cstr_to_string(&host))
        }
    }
}

#[cfg(not(windows))]
fn hostname_for(_addr: IpAddr) -> Option<String> {
    None
}

fn cstr_to_string(buf: &[u8]) -> String {
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// MACs the store doesn't know yet — the caller alerts on these.
pub fn diff_new_macs(
    known: &std::collections::HashSet<String>,
    macs: &[Option<String>],
) -> Vec<String> {
    let mut out = Vec::new();
    for mac in macs.iter().flatten() {
        if !known.contains(mac) && !out.contains(mac) {
            out.push(mac.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn sweep_targets_cover_the_own_slash24() {
        // A /24 adapter: base .0, sweep .1-.254.
        let t = sweep_targets(Ipv4Addr::new(192, 168, 1, 77), 24);
        assert_eq!(t.len(), 254);
        assert_eq!(t[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(t[253], Ipv4Addr::new(192, 168, 1, 254));

        // A larger /16 network is capped to the /24 the adapter sits in.
        let t = sweep_targets(Ipv4Addr::new(10, 20, 30, 40), 16);
        assert_eq!(t.len(), 254);
        assert_eq!(t[0], Ipv4Addr::new(10, 20, 30, 1));
    }

    #[test]
    fn net_base_masks_the_host_bits() {
        assert_eq!(
            net_base(Ipv4Addr::new(192, 168, 1, 77), 24),
            Ipv4Addr::new(192, 168, 1, 0)
        );
        assert_eq!(
            net_base(Ipv4Addr::new(10, 1, 2, 3), 8),
            Ipv4Addr::new(10, 0, 0, 0)
        );
    }

    /// Live probe: `cargo test -p dc-collect lan -- --ignored --nocapture`.
    /// Runs a real scan and prints what it found (needs a LAN).
    #[test]
    #[ignore]
    fn live_scan_prints_entries() {
        let s = scan();
        println!(
            "subnet={:?} swept={} entries={} dur={}ms err={:?}",
            s.subnet,
            s.swept,
            s.entries.len(),
            s.duration_ms,
            s.error
        );
        for e in s.entries.iter().take(5) {
            println!("  {} mac={:?} host={:?}", e.ip, e.mac, e.hostname);
        }
        assert!(!s.entries.is_empty(), "live scan found no neighbors");
    }

    #[test]
    fn diff_finds_unknown_macs_once() {
        let known: HashSet<String> = ["aa:aa:aa:aa:aa:aa".to_string()].into();
        let macs = vec![
            Some("aa:aa:aa:aa:aa:aa".into()),
            Some("bb:bb:bb:bb:bb:bb".into()),
            None,
            Some("bb:bb:bb:bb:bb:bb".into()),
        ];
        let got = diff_new_macs(&known, &macs);
        assert_eq!(got, vec!["bb:bb:bb:bb:bb:bb"]);
    }
}
