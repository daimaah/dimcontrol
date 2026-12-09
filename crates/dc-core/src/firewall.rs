//! Firewall rule model (Phase 2).
//!
//! One rule per executable: blocking is unconditional for both directions
//! (v4 + v6). The source of truth is the SQLite `firewall_rules` table;
//! [`RuleFile`] is the wire format between the app and the elevated helper
//! that installs the WFP filters.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    /// Full path to the executable. WFP matches on the canonical app-ID
    /// form derived from this path at apply time.
    pub app_path: String,
    pub blocked: bool,
    /// Epoch ms when the rule was created/last changed.
    pub updated_ms: i64,
    /// Epoch ms when the executable was last observed running (0 = never
    /// since activity tracking exists) — the rule-cleanup signal.
    #[serde(default)]
    pub last_active_ms: i64,
}

/// Payload handed to the elevated helper: the complete desired set of
/// blocked executables. The helper reconciles live filters against it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleFile {
    /// Version of this format, for forward compatibility.
    pub version: u32,
    pub blocked_apps: Vec<String>,
}

pub const RULE_FILE_VERSION: u32 = 1;

impl RuleFile {
    pub fn from_paths(paths: &[String]) -> Self {
        Self {
            version: RULE_FILE_VERSION,
            blocked_apps: paths.to_vec(),
        }
    }

    pub fn load(path: &std::path::Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).expect("rule file serialize");
        std::fs::write(path, json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_file_roundtrip() {
        let f = RuleFile::from_paths(&[r"C:\apps\evil.exe".into(), r"C:\apps\bad.exe".into()]);
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains("blockedApps"));
        let back: RuleFile = serde_json::from_str(&json).unwrap();
        assert_eq!(f, back);
    }

    #[test]
    fn rule_file_via_disk() {
        let dir = std::env::temp_dir().join("dc-core-test-firewall");
        let path = dir.join("rules.json");
        RuleFile::from_paths(&[r"C:\x\y.exe".into()])
            .save(&path)
            .unwrap();
        let loaded = RuleFile::load(&path).unwrap();
        assert_eq!(loaded.blocked_apps, vec![r"C:\x\y.exe".to_string()]);
        std::fs::remove_file(&path).ok();
    }
}
