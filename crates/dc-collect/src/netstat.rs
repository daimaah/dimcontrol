//! Per-process TCP/UDP connection tables via `GetExtendedTcpTable` /
//! `GetExtendedUdpTable` (owner-module tables, IPv4 and IPv6).

use dc_core::{ConnectionList, NetConnection, Proto};
use std::collections::HashMap;
use std::sync::Arc;

#[cfg(windows)]
pub fn connections_by_pid() -> HashMap<u32, ConnectionList> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_MODULE,
        MIB_TCPTABLE_OWNER_MODULE, MIB_UDP6TABLE_OWNER_MODULE, MIB_UDPTABLE_OWNER_MODULE,
        TCP_TABLE_CLASS, TCP_TABLE_OWNER_MODULE_ALL, UDP_TABLE_CLASS, UDP_TABLE_OWNER_MODULE,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut map: HashMap<u32, Vec<NetConnection>> = HashMap::new();
    const MAX_TABLE_BYTES: u32 = 64 * 1024 * 1024;

    // windows-rs 0.58 doesn't generate constants for the IPv6 rows of the
    // TCP_TABLE_TYPE / UDP_TABLE_TYPE enums; these are the SDK values:
    // TCP6_TABLE_OWNER_MODULE_ALL = 17, UDP6_TABLE_OWNER_MODULE = 5.
    const TCP6_TABLE_OWNER_MODULE_ALL: TCP_TABLE_CLASS = TCP_TABLE_CLASS(17);
    const UDP6_TABLE_OWNER_MODULE: UDP_TABLE_CLASS = UDP_TABLE_CLASS(5);

    unsafe {
        for &(af, tcp_class, udp_class) in &[
            (
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_MODULE_ALL,
                UDP_TABLE_OWNER_MODULE,
            ),
            (
                AF_INET6.0 as u32,
                TCP6_TABLE_OWNER_MODULE_ALL,
                UDP6_TABLE_OWNER_MODULE,
            ),
        ] {
            let ipv6 = af == AF_INET6.0 as u32;

            let mut size: u32 = 0;
            let _ = GetExtendedTcpTable(None, &mut size, false, af, tcp_class, 0);
            if size > 0 && size < MAX_TABLE_BYTES {
                let mut buf = vec![0u8; size as usize];
                let rc = GetExtendedTcpTable(
                    Some(buf.as_mut_ptr().cast()),
                    &mut size,
                    false,
                    af,
                    tcp_class,
                    0,
                );
                if rc == 0 {
                    if ipv6 {
                        let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_MODULE;
                        let count = (*table).dwNumEntries as usize;
                        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
                        for r in rows {
                            let remote_zero =
                                r.ucRemoteAddr.iter().all(|&b| b == 0) && r.dwRemotePort == 0;
                            map.entry(r.dwOwningPid).or_default().push(NetConnection {
                                proto: Proto::Tcp,
                                local: fmt_v6(&r.ucLocalAddr, r.dwLocalPort),
                                remote: if remote_zero {
                                    None
                                } else {
                                    Some(fmt_v6(&r.ucRemoteAddr, r.dwRemotePort))
                                },
                                state: Some(tcp_state_name(r.dwState)),
                            });
                        }
                    } else {
                        let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_MODULE;
                        let count = (*table).dwNumEntries as usize;
                        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
                        for r in rows {
                            let remote_zero = r.dwRemoteAddr == 0 && r.dwRemotePort == 0;
                            map.entry(r.dwOwningPid).or_default().push(NetConnection {
                                proto: Proto::Tcp,
                                local: fmt_v4(r.dwLocalAddr, r.dwLocalPort),
                                remote: if remote_zero {
                                    None
                                } else {
                                    Some(fmt_v4(r.dwRemoteAddr, r.dwRemotePort))
                                },
                                state: Some(tcp_state_name(r.dwState)),
                            });
                        }
                    }
                }
            }

            let mut size: u32 = 0;
            let _ = GetExtendedUdpTable(None, &mut size, false, af, udp_class, 0);
            if size > 0 && size < MAX_TABLE_BYTES {
                let mut buf = vec![0u8; size as usize];
                let rc = GetExtendedUdpTable(
                    Some(buf.as_mut_ptr().cast()),
                    &mut size,
                    false,
                    af,
                    udp_class,
                    0,
                );
                if rc == 0 {
                    if ipv6 {
                        let table = buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_MODULE;
                        let count = (*table).dwNumEntries as usize;
                        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
                        for r in rows {
                            map.entry(r.dwOwningPid).or_default().push(NetConnection {
                                proto: Proto::Udp,
                                local: fmt_v6(&r.ucLocalAddr, r.dwLocalPort),
                                remote: None,
                                state: None,
                            });
                        }
                    } else {
                        let table = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_MODULE;
                        let count = (*table).dwNumEntries as usize;
                        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
                        for r in rows {
                            map.entry(r.dwOwningPid).or_default().push(NetConnection {
                                proto: Proto::Udp,
                                local: fmt_v4(r.dwLocalAddr, r.dwLocalPort),
                                remote: None,
                                state: None,
                            });
                        }
                    }
                }
            }
        }
    }
    map.into_iter()
        .map(|(pid, conns)| (pid, Arc::new(conns)))
        .collect()
}

#[cfg(not(windows))]
pub fn connections_by_pid() -> HashMap<u32, ConnectionList> {
    HashMap::new()
}

#[cfg(windows)]
fn tcp_state_name(state: u32) -> String {
    let name = match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    };
    name.to_string()
}

/// Format a network-byte-order DWORD address + port as `ip:port`.
fn fmt_v4(addr: u32, port: u32) -> String {
    let ip = std::net::Ipv4Addr::from(u32::from_be(addr));
    let p = ((port & 0xff) << 8) | ((port >> 8) & 0xff);
    format!("{ip}:{}", p & 0xffff)
}

/// Format a 16-byte address + network-byte-order DWORD port as `[ip]:port`.
fn fmt_v6(bytes: &[u8; 16], port: u32) -> String {
    let ip = std::net::Ipv6Addr::from(*bytes);
    let p = ((port & 0xff) << 8) | ((port >> 8) & 0xff);
    format!("[{ip}]:{}", p & 0xffff)
}

#[cfg(test)]
mod tests {
    #[test]
    fn address_formatting() {
        // 127.0.0.1 in network byte order, port 5000 stored byte-swapped.
        let addr = 0x0100_007fu32;
        let s = super::fmt_v4(addr, 0x8813);
        assert_eq!(s, "127.0.0.1:5000");

        // ::1 with port 443 stored byte-swapped.
        let mut v6 = [0u8; 16];
        v6[15] = 1;
        let s = super::fmt_v6(&v6, 0xbb01);
        assert_eq!(s, "[::1]:443");
    }

    #[test]
    fn connection_table_never_panics() {
        let map = super::connections_by_pid();
        let _ = map.len();
    }
}
