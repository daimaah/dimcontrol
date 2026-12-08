//! MAC-vendor (OUI) lookup for the Things inventory.
//!
//! The first three octets of a MAC identify the vendor. A tiny built-in table
//! covers the most common lab/IoT vendors so names work offline; the real
//! source is the IEEE OUI text file (opt-in download in the app layer, ~2 MB)
//! parsed into a `prefix -> vendor` map.

use std::collections::HashMap;

/// Prefixes I'm confident enough to hard-code (six lowercase hex digits →
/// vendor). The downloaded IEEE database supersedes these.
const BUILTIN: &[(&str, &str)] = &[
    ("b827eb", "Raspberry Pi Foundation"),
    ("dca632", "Raspberry Pi Trading"),
    ("e45f01", "Raspberry Pi Trading"),
    ("d83add", "Raspberry Pi Trading"),
    ("00155d", "Microsoft"),
    ("005056", "VMware"),
    ("000c29", "VMware"),
    ("080027", "VirtualBox"),
    ("525400", "QEMU / KVM"),
    ("5ccf7f", "Espressif"),
    ("240ac4", "Espressif"),
    ("ecfabc", "Espressif"),
    ("001a11", "Google"),
    ("f4f5d8", "Google"),
];

/// Normalize a MAC to the lowercase colon form used everywhere ("AA-BB-CC..."
/// and "aabbcc..." both normalize the same way).
pub fn normalize_mac(mac: &str) -> String {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return mac.to_ascii_lowercase();
    }
    let bytes = hex
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_ascii_lowercase())
        .collect::<Vec<_>>();
    bytes.join(":")
}

/// Vendor for a MAC: the downloaded table first, then the built-in fallback.
pub fn lookup(mac: &str, table: Option<&HashMap<String, String>>) -> Option<String> {
    let norm = normalize_mac(mac);
    let prefix: String = norm.chars().take(8).collect(); // "aa:bb:cc"
    if let Some(t) = table {
        if let Some(v) = t.get(&prefix) {
            return Some(v.clone());
        }
    }
    let tight: String = prefix.chars().filter(|c| *c != ':').collect();
    for (p, v) in BUILTIN {
        if *p == tight {
            return Some(v.to_string());
        }
    }
    None
}

/// Parse the IEEE `oui.txt` format into (prefix, vendor) pairs.
/// Relevant lines look like `   0024E7     (hex)<tabs>Sony Corporation`.
/// (older files also space the prefix as `00 00 0C` — the parser strips
/// everything non-hex before the marker and requires exactly six digits).
pub fn parse_oui_txt(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(hex_pos) = line.find("(hex)") else {
            continue;
        };
        let hex: String = line[..hex_pos]
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        if hex.len() != 6 {
            continue;
        }
        let vendor = line[hex_pos + 5..].trim();
        if vendor.is_empty() {
            continue;
        }
        let p = hex.to_ascii_lowercase();
        let prefixed = format!("{}:{}:{}", &p[0..2], &p[2..4], &p[4..6]);
        out.push((prefixed, vendor.to_string()));
    }
    out
}

/// Build the lookup map from parsed IEEE rows.
pub fn build_table(rows: Vec<(String, String)>) -> HashMap<String, String> {
    rows.into_iter().collect()
}

/// Parse the Wireshark `manuf` format (the nightly IEEE derivative at
/// wireshark.org/download/automated/data/manuf): tab-separated
/// `PREFIX<TAB>short<TAB>long name`. Only 24-bit prefixes are kept — masked
/// /28+/36 blocks have shorter prefix tokens and are skipped.
pub fn parse_manuf(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let Some(prefix) = cols.next() else { continue };
        let prefix = prefix.trim();
        if prefix.len() != 8 || prefix.as_bytes()[2] != b':' || prefix.as_bytes()[5] != b':' {
            continue;
        }
        if !prefix.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
            continue;
        }
        let names: Vec<&str> = cols.map(str::trim).filter(|s| !s.is_empty()).collect();
        // Long name (last column) reads best; fall back to the short name.
        let Some(vendor) = names.last() else { continue };
        if vendor.is_empty() {
            continue;
        }
        out.push((prefix.to_ascii_lowercase(), vendor.to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_handles_common_spellings() {
        assert_eq!(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("AABBCCDDEEFF"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("aa:bb:cc:dd:ee:ff"), "aa:bb:cc:dd:ee:ff");
    }

    #[test]
    fn builtin_lookup_by_prefix() {
        assert_eq!(
            lookup("B8:27:EB:12:34:56", None),
            Some("Raspberry Pi Foundation".into())
        );
        assert_eq!(lookup("12:34:56:78:9a:bc", None), None);
    }

    #[test]
    fn parsed_table_wins_over_builtin() {
        let table = build_table(vec![(
            "b8:27:eb".into(),
            " raspberry pi trading".trim().into(),
        )]);
        assert_eq!(
            lookup("b8:27:eb:12:34:56", Some(&table)),
            Some("raspberry pi trading".into())
        );
    }

    #[test]
    fn parses_ieee_lines() {
        let text = "\
   0024E7     (hex)\t\tSony Corporation
   DC-A6-32   (hex)\t\tRaspberry Pi Trading Ltd
garbage line without hex marker
   00000C  (hex)\tWrong spacing is fine too
";
        let rows = parse_oui_txt(text);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], ("00:24:e7".into(), "Sony Corporation".into()));
        assert_eq!(
            rows[1],
            ("dc:a6:32".into(), "Raspberry Pi Trading Ltd".into())
        );
        assert_eq!(rows[2].0, "00:00:0c");
    }

    #[test]
    fn parses_wireshark_manuf_lines() {
        let text = "\
# comment header
00:00:01        \tXerox       \tXerox Corporation
B8:27:EB        \tRaspberryPiF\tRaspberry Pi Foundation
00:53:00/28     \tLocallyAdmin\tLocally administered (masked block — skipped)
c8:63:84:0:0/36 NotARealLine \tmasked too
";
        let rows = parse_manuf(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], ("00:00:01".into(), "Xerox Corporation".into()));
        assert_eq!(
            rows[1],
            ("b8:27:eb".into(), "Raspberry Pi Foundation".into())
        );
    }
}
