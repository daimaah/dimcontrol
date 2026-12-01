//! Startup whitelist types.

use serde::{Deserialize, Serialize};

/// One whitelisted autostart executable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhitelistEntry {
    pub app_path: String,
    pub added_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_entry_roundtrip() {
        let e = WhitelistEntry {
            app_path: r"C:\x\y.exe".into(),
            added_ms: 42,
        };
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("appPath"));
        let back: WhitelistEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(e, back);
    }
}
