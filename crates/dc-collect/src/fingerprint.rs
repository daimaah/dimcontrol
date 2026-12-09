//! Local-network fingerprinting for the Things inventory: mDNS and SSDP
//! discovery, the sources behind GlassWire-style device names
//! ("Living Room TV", "Google-Nest-Mini", printers, routers).
//!
//! Everything here is multicast to the LOCAL network only, sent from an
//! ephemeral port (so mDNS replies come back unicast per RFC 6762 §6.7 and
//! we never fight the OS mDNS responder for port 5353).

use std::collections::HashMap;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

/// One discovered device name, keyed by IP.
#[derive(Debug, Clone, PartialEq)]
pub struct Fingerprint {
    pub ip: String,
    pub name: String,
    /// Which discovery protocol produced the name.
    pub source: &'static str,
}

/// What SSDP learned about one device (headers only; the XML friendlyName
/// is fetched separately).
#[derive(Debug, Clone, PartialEq)]
pub struct SsdpFound {
    pub ip: String,
    pub server: String,
    pub location: Option<String>,
}

/// How long to listen for replies per protocol.
const LISTEN_MS: u64 = 2_500;
/// Cap on SSDP device-description XML fetches per scan.
const XML_FETCH_CAP: usize = 12;
const XML_TIMEOUT_MS: u64 = 2_000;

/// Run both probes with a shared deadline, returning the best name per IP.
pub fn probe() -> Vec<Fingerprint> {
    let (mdns, ssdp) = std::thread::scope(|s| {
        let a = s.spawn(|| mdns_probe(LISTEN_MS));
        let b = s.spawn(|| ssdp_probe(LISTEN_MS));
        (a.join().unwrap_or_default(), b.join().unwrap_or_default())
    });

    // Best name per IP: mDNS names usually beat generic SSDP SERVER strings,
    // but an SSDP friendlyName from the device XML beats both.
    let mut best: HashMap<String, (&'static str, String)> = HashMap::new();
    let mut consider = |ip: &str, source: &'static str, name: String, rank: u8| {
        if name.is_empty() || ip.is_empty() {
            return;
        }
        let entry = best.entry(ip.to_string()).or_insert((source, name.clone()));
        // rank 0 = mDNS/SSDP header, 1 = device-XML friendlyName.
        if rank == 1 || entry.0.is_empty() {
            *entry = (source, name);
        }
    };
    for f in &mdns {
        consider(&f.ip, f.source, f.name.clone(), 0);
    }
    for f in &ssdp {
        let name = if f.server.is_empty() {
            "UPnP device".to_string()
        } else {
            f.server.clone()
        };
        consider(&f.ip, "SSDP", name, 0);
    }
    // XML fetches only for IPs SSDP saw (the LOCATION URLs live there).
    let mut locations: Vec<(String, String)> = Vec::new(); // ip, location url
    for f in &ssdp {
        if let Some(loc) = &f.location {
            if !locations.iter().any(|(ip, _)| ip == &f.ip) && locations.len() < XML_FETCH_CAP {
                locations.push((f.ip.clone(), loc.clone()));
            }
        }
    }
    for (ip, name) in fetch_friendly_names(&locations) {
        consider(&ip, "SSDP", name, 1);
    }

    let mut out: Vec<Fingerprint> = best
        .into_iter()
        .map(|(ip, (source, name))| Fingerprint { ip, name, source })
        .collect();
    out.sort_by(|a, b| a.ip.cmp(&b.ip));
    out
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SsdpReply {
    /// The SERVER header (e.g. "Linux/3.x UPnP/1.0 VirginMedia/Router").
    pub server: String,
    /// The LOCATION header (device-description XML URL) when present.
    pub xml_location: Option<String>,
}

/// mDNS + SSDP discovery, best-effort: any failure (no socket, no replies)
/// just yields an empty list.
pub fn mdns_probe(listen_ms: u64) -> Vec<Fingerprint> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
    // Standard service-discovery PTR queries; replies carry the device's
    // record names (and usually an A record with its address).
    let queries = [
        "_services._dns-sd._udp.local",
        "_workstation._tcp.local",
        "_googlecast._tcp.local",
        "_airplay._tcp.local",
        "_ipp._tcp.local",
        "_smb._tcp.local",
    ];
    for q in queries {
        let packet = build_mdns_query(q);
        let _ = sock.send_to(&packet, "224.0.0.251:5353");
    }

    let deadline = Instant::now() + Duration::from_millis(listen_ms);
    let mut buf = [0u8; 4096];
    let mut names: HashMap<String, String> = HashMap::new(); // ip → display name
    while Instant::now() < deadline {
        let Ok((n, src)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let ip = src.ip().to_string();
        if ip.starts_with("127.") {
            continue;
        }
        for record in parse_mdns_packet(&buf[..n]) {
            // An A record ties a display name to this responder's address;
            // non-A records still name the device but never override an
            // already-recorded A-backed name.
            let is_a_record = record.ipv4.is_some();
            let name = display_mdns_name(&record.name);
            if is_a_record || !names.contains_key(&ip) {
                names.insert(ip.clone(), name);
            }
        }
        let _ = n;
    }
    names
        .into_iter()
        .map(|(ip, name)| Fingerprint {
            ip,
            name,
            source: "mDNS",
        })
        .collect()
}

pub fn ssdp_probe(listen_ms: u64) -> Vec<SsdpFound> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
    let msearch = "M-SEARCH * HTTP/1.1\r\n\
                   HOST: 239.255.255.255:1900\r\n\
                   MAN: \"ssdp:discover\"\r\n\
                   MX: 2\r\n\
                   ST: ssdp:all\r\n\r\n";
    let _ = sock.send_to(msearch.as_bytes(), "239.255.255.255:1900");
    // A second burst near the end covers devices that only answer after MX.
    std::thread::sleep(Duration::from_millis(listen_ms / 2));
    let _ = sock.send_to(msearch.as_bytes(), "239.255.255.255:1900");

    let deadline = Instant::now() + Duration::from_millis(listen_ms);
    let mut buf = [0u8; 8192];
    let mut out: HashMap<String, SsdpReply> = HashMap::new();
    while Instant::now() < deadline {
        let Ok((n, src)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let ip = src.ip().to_string();
        if ip.starts_with("127.") || ip.starts_with("239.") {
            continue;
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        if let Some(reply) = parse_ssdp_response(&text) {
            out.entry(ip.clone()).or_insert(reply);
        }
    }
    out.into_iter()
        .map(|(ip, reply)| SsdpFound {
            ip,
            server: reply.server,
            location: reply.xml_location,
        })
        .collect()
}

/// One parsed DNS resource record (only what fingerprinting needs).
#[derive(Debug, Clone, PartialEq)]
pub struct MdnsRecord {
    /// Decompressed record name, labels joined with dots.
    pub name: String,
    /// IPv4 address for A records, else None.
    pub ipv4: Option<std::net::Ipv4Addr>,
}

/// Parse a DNS/mDNS packet, returning its resource records (questions are
/// skipped — only answers/additionals carry useful names). Handles RFC 1035
/// name compression pointers. Truncated or malformed packets yield what was
/// parsed so far.
pub fn parse_mdns_packet(buf: &[u8]) -> Vec<MdnsRecord> {
    let mut out = Vec::new();
    if buf.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let ns = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let mut off = 12usize;
    // Skip questions (they carry the query name, not the responder's).
    for _ in 0..qd {
        let (_, next) = parse_name(buf, off);
        if next == 0 {
            return out;
        }
        off = next + 4; // QTYPE + QCLASS
        if off > buf.len() {
            return out;
        }
    }
    for _ in 0..(an + ns) {
        let (name, next) = parse_name(buf, off);
        if next == 0 || next + 10 > buf.len() {
            break;
        }
        off = next;
        let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        let rdata = off + 10;
        if rdata + rdlen > buf.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(MdnsRecord {
                name,
                ipv4: Some(std::net::Ipv4Addr::new(
                    buf[rdata],
                    buf[rdata + 1],
                    buf[rdata + 2],
                    buf[rdata + 3],
                )),
            });
        } else {
            out.push(MdnsRecord { name, ipv4: None });
        }
        off = rdata + rdlen;
    }
    out
}

/// Decompress a DNS name at `off`. Returns (dotted name, offset AFTER the
/// name in the packet) — or (empty, 0) on malformed input.
fn parse_name(buf: &[u8], mut off: usize) -> (String, usize) {
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut next = 0usize;
    let mut hops = 0usize;
    loop {
        hops += 1;
        if hops > 64 || off >= buf.len() {
            return (String::new(), 0);
        }
        let len = buf[off] as usize;
        if len & 0xC0 == 0xC0 {
            // Compression pointer: 14-bit offset into the packet.
            if off + 1 >= buf.len() {
                return (String::new(), 0);
            }
            let ptr = ((len & 0x3F) << 8) | buf[off + 1] as usize;
            if !jumped {
                next = off + 2;
                jumped = true;
            }
            off = ptr;
            continue;
        }
        if len == 0 {
            if !jumped {
                next = off + 1;
            }
            break;
        }
        if len > 63 || off + 1 + len > buf.len() {
            return (String::new(), 0);
        }
        labels.push(String::from_utf8_lossy(&buf[off + 1..off + 1 + len]).into_owned());
        off += 1 + len;
    }
    (labels.join("."), next)
}

/// Build a minimal unicast-response DNS PTR query packet.
pub fn build_mdns_query(name: &str) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    // ID=0, flags=0 (standard query), QDCOUNT=1.
    out[5] = 1;
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // root
    out.extend_from_slice(&12u16.to_be_bytes()); // QTYPE = PTR
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    out
}

/// "Kitchen-Speaker._googlecast._tcp.local" → "Kitchen-Speaker";
/// plain "mytv.local" → "mytv". Returns "" for service-type names.
pub fn display_mdns_name(full: &str) -> String {
    let first = full.split('.').next().unwrap_or("");
    // Service instance names look like "Name._service._tcp.local"; a bare
    // label beginning with '_' is a service TYPE, not a device name.
    if first.starts_with('_') || first.is_empty() {
        return String::new();
    }
    first.to_string()
}

/// Parse the interesting headers out of an SSDP HTTP response.
pub fn parse_ssdp_response(text: &str) -> Option<SsdpReply> {
    if !text.to_ascii_uppercase().starts_with("HTTP/1.") {
        return None;
    }
    let mut server = String::new();
    let mut location = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_uppercase();
        let value = value.trim();
        if key == "SERVER" {
            server = value.to_string();
        } else if key == "LOCATION" {
            location = Some(value.to_string());
        }
    }
    if server.is_empty() && location.is_none() {
        return None;
    }
    Some(SsdpReply {
        server,
        xml_location: location,
    })
}

/// First `<friendlyName>` out of a UPnP device-description XML, XML-escaped
/// entities decoded. None when the tag is absent or empty.
pub fn parse_device_xml(xml: &str) -> Option<String> {
    let open = xml.find("<friendlyName>")? + "<friendlyName>".len();
    let close = xml[open..].find("</friendlyName>")? + open;
    let raw = xml[open..close].trim();
    if raw.is_empty() {
        return None;
    }
    Some(
        raw.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'"),
    )
}

/// Fetch device-description XML for (ip, url) pairs in bounded parallel
/// threads; returns the friendlyNames that resolved.
fn fetch_friendly_names(locations: &[(String, String)]) -> Vec<(String, String)> {
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    for (ip, url) in locations {
        let ip = ip.clone();
        let url = url.clone();
        let tx = tx.clone();
        std::thread::Builder::new()
            .name(format!("ssdp-xml-{ip}"))
            .spawn(move || {
                let name = fetch_one_friendly(&url);
                let _ = tx.send((ip, name));
            })
            .ok();
    }
    drop(tx);
    let deadline = Instant::now() + Duration::from_millis(XML_TIMEOUT_MS);
    let mut out = Vec::new();
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok((ip, Some(name))) => out.push((ip, name)),
            Ok((_ip, None)) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    out
}

fn fetch_one_friendly(url: &str) -> Option<String> {
    // Only fetch from the local network — never route these anywhere else.
    if !url.starts_with("http://") {
        return None;
    }
    let host_end = url["http://".len()..].find('/')?;
    let host = &url["http://".len().."http://".len() + host_end];
    let host_ip = host.split(':').next()?;
    let ok = host_ip
        .parse::<std::net::IpAddr>()
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
            std::net::IpAddr::V6(_) => true, // IPv6 device descriptions are on-link by construction
        })
        .unwrap_or(false);
    if !ok {
        return None;
    }
    let resp = ureq::get(url)
        .timeout(Duration::from_millis(XML_TIMEOUT_MS))
        .call()
        .ok()?;
    if resp.status() != 200 {
        return None;
    }
    let mut text = String::new();
    use std::io::Read;
    resp.into_reader()
        .take(256 * 1024)
        .read_to_string(&mut text)
        .ok()?;
    parse_device_xml(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdns_query_packet_shape() {
        let p = build_mdns_query("_workstation._tcp.local");
        assert_eq!(&p[4..6], &[0, 1], "QDCOUNT=1");
        let tail = String::from_utf8_lossy(&p[12..]);
        assert!(tail.contains("_workstation"));
        // Last four bytes: QTYPE=12 (PTR), QCLASS=1 (IN).
        assert_eq!(&p[p.len() - 4..], &[0, 12, 0, 1]);
    }

    #[test]
    fn mdns_response_parses_names_and_a_records() {
        // Crafted reply: one question, one A answer with a compressed name.
        let mut p = vec![0u8; 12];
        p[5] = 1; // QDCOUNT
        p[7] = 1; // ANCOUNT
        let q = build_mdns_query("mytv.local");
        p.extend_from_slice(&q[12..]); // question section
                                       // Answer: pointer to offset 12 (the question name), A record.
        p.extend_from_slice(&[0xC0, 0x0C]);
        p.extend_from_slice(&[0, 1]); // A
        p.extend_from_slice(&[0, 1]); // IN
        p.extend_from_slice(&[0, 0, 0, 120]); // TTL 120
        p.extend_from_slice(&[0, 4]); // RDLENGTH 4
        p.extend_from_slice(&[192, 168, 1, 77]);
        let records = parse_mdns_packet(&p);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "mytv.local");
        assert_eq!(
            records[0].ipv4.map(|a| a.to_string()),
            Some("192.168.1.77".into())
        );
    }

    #[test]
    fn truncated_packets_do_not_panic() {
        let junk = vec![0u8; 5];
        assert!(parse_mdns_packet(&junk).is_empty());
        // Header claims records but the body is missing.
        let mut p = vec![0u8; 12];
        p[7] = 9; // ANCOUNT=9
        assert!(parse_mdns_packet(&p).is_empty());
        // Pointer loop (points at itself) terminates.
        let mut p2 = vec![0u8; 12];
        p2[7] = 1;
        p2.extend_from_slice(&[0xC0, 0x0C]);
        p2.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4]);
        let _ = parse_mdns_packet(&p2);
    }

    #[test]
    fn display_names_strip_service_suffixes() {
        assert_eq!(
            display_mdns_name("Kitchen-Speaker._googlecast._tcp.local"),
            "Kitchen-Speaker"
        );
        assert_eq!(display_mdns_name("mytv.local"), "mytv");
        assert_eq!(display_mdns_name("_ipp._tcp.local"), "");
        assert_eq!(display_mdns_name(""), "");
    }

    #[test]
    fn ssdp_headers_parse() {
        let resp = "HTTP/1.1 200 OK\r\n\
                    CACHE-CONTROL: max-age=1800\r\n\
                    LOCATION: http://192.168.1.1:49152/description.xml\r\n\
                    SERVER: Linux/3.4 UPnP/1.0 Igd/2.0\r\n\
                    ST: urn:schemas-upnp-org:device:WANDevice:1\r\n\
                    USN: uuid::urn:schemas-upnp-org\r\n\r\n";
        let r = parse_ssdp_response(resp).unwrap();
        assert_eq!(r.server, "Linux/3.4 UPnP/1.0 Igd/2.0");
        assert_eq!(
            r.xml_location.as_deref(),
            Some("http://192.168.1.1:49152/description.xml")
        );
        assert!(parse_ssdp_response("NOT HTTP").is_none());
        assert!(parse_ssdp_response("HTTP/1.1 200 OK\r\n\r\n").is_none());
    }

    #[test]
    fn device_xml_friendly_name_and_escapes() {
        let xml = r#"<?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
            <friendlyName>Living Room &amp; TV</friendlyName>
            <manufacturer>Samsung</manufacturer>
          </device>
        </root>"#;
        assert_eq!(parse_device_xml(xml).as_deref(), Some("Living Room & TV"));
        assert_eq!(parse_device_xml("<root><other/></root>"), None);
        assert_eq!(parse_device_xml("<friendlyName>  </friendlyName>"), None);
    }

    /// Live probe: `cargo test -p dc-collect fingerprint -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_probe_prints_devices() {
        std::thread::sleep(Duration::from_secs(1));
        let found = probe();
        println!("{} fingerprinted devices:", found.len());
        for f in &found {
            println!("  {} → {} ({})", f.ip, f.name, f.source);
        }
    }
}
