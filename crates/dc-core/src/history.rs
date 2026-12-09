use serde::{Deserialize, Serialize};

/// One minute-bucket aggregate persisted to SQLite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MinuteRow {
    /// Minute boundary in epoch milliseconds (`ts / 60_000 * 60_000`).
    pub ts_minute: i64,
    pub metric: String,
    pub min: f64,
    pub avg: f64,
    pub max: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Point {
    pub t_ms: i64,
    pub value: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeriesResponse {
    pub points: Vec<Point>,
    /// Query bucket size in seconds.
    pub step_secs: i64,
}

/// Per-app network bytes accumulated over one minute (always-on IO-counter
/// estimate, combined directions). Flushed by the sampler every minute.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppTrafficRow {
    /// Epoch MINUTE index (`ts / 60_000`) — the stored unit in SQLite.
    pub ts_minute: i64,
    /// Executable basename the traffic is attributed to (e.g. "chrome.exe").
    pub app: String,
    /// Estimated bytes transferred during the minute.
    pub bytes: u64,
    /// Which bucket the bytes belong to (estimate vs exact ETW split).
    #[serde(default)]
    pub scope: TrafficScope,
}

/// Which accounting source a traffic row came from. `total` rows are the
/// always-on IO-counter estimate; `lan`/`wan` rows are exact per-direction
/// bytes from the elevated ETW session, split by remote-host class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficScope {
    #[default]
    Total,
    Lan,
    Wan,
}

impl TrafficScope {
    pub fn as_str(self) -> &'static str {
        match self {
            TrafficScope::Total => "total",
            TrafficScope::Lan => "lan",
            TrafficScope::Wan => "wan",
        }
    }

    pub fn parse_scope(s: &str) -> Option<Self> {
        match s {
            "total" => Some(TrafficScope::Total),
            "lan" => Some(TrafficScope::Lan),
            "wan" => Some(TrafficScope::Wan),
            _ => None,
        }
    }
}

/// Classify a remote host: private/link-local/loopback/ULA/multicast addresses
/// count as LAN traffic, everything routed is WAN. Unparseable hosts are
/// counted as WAN (they are at least not obviously on-link).
pub fn ip_scope(ip: &str) -> TrafficScope {
    let Ok(ip) = ip.trim().parse::<std::net::IpAddr>() else {
        return TrafficScope::Wan;
    };
    let lan = match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_private()
                || v4.is_unspecified()
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        }
    };
    if lan {
        TrafficScope::Lan
    } else {
        TrafficScope::Wan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn point_is_camel_case() {
        let json = serde_json::to_string(&Point {
            t_ms: 1,
            value: 2.0,
        })
        .unwrap();
        assert!(json.contains("tMs"));
    }

    #[test]
    fn ip_scope_splits_lan_from_wan() {
        for lan in [
            "192.168.1.50",
            "10.0.0.2",
            "172.16.4.4",
            "172.31.255.255",
            "127.0.0.1",
            "169.254.1.2",
            "239.255.255.250",
            "255.255.255.255",
            "fe80::1",
            "::1",
            "fd00::5",
            "ff02::fb",
        ] {
            assert_eq!(ip_scope(lan), TrafficScope::Lan, "{lan} should be LAN");
        }
        for wan in [
            "1.2.3.4",
            "8.8.8.8",
            "172.32.0.1",
            "100.64.0.1", // CGNAT range: not private, counts as routed
            "2606:4700::6810:85e5",
        ] {
            assert_eq!(ip_scope(wan), TrafficScope::Wan, "{wan} should be WAN");
        }
        // Garbage is treated as routed traffic, never silently dropped.
        assert_eq!(ip_scope("not-an-ip"), TrafficScope::Wan);
    }

    #[test]
    fn scope_roundtrip_and_default() {
        assert_eq!(
            TrafficScope::parse_scope("total"),
            Some(TrafficScope::Total)
        );
        assert_eq!(TrafficScope::parse_scope("lan"), Some(TrafficScope::Lan));
        assert_eq!(TrafficScope::parse_scope("wan"), Some(TrafficScope::Wan));
        assert_eq!(TrafficScope::parse_scope("nope"), None);
        assert_eq!(TrafficScope::default(), TrafficScope::Total);
        assert_eq!(TrafficScope::Lan.as_str(), "lan");
    }
}
