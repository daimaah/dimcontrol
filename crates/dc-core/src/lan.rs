//! LAN device inventory types (the "Things" page).

use serde::{Deserialize, Serialize};

/// One known LAN device, keyed by MAC address and persisted across scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDevice {
    pub mac: String,
    /// All IPs this MAC was seen with (usually one).
    pub ips: Vec<String>,
    /// Reverse-DNS / mDNS name when one resolved.
    pub hostname: Option<String>,
    /// MAC-vendor (OUI) name, filled in when the vendor database is present.
    pub vendor: Option<String>,
    /// mDNS/SSDP fingerprint (friendly device name, e.g. "Living Room TV"),
    /// collected by the local-network probes when fingerprinting is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    /// One of this machine's own adapters.
    pub is_local: bool,
    /// The default gateway (usually the router).
    pub is_gateway: bool,
}
