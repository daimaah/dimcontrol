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
}
