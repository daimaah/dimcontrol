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
