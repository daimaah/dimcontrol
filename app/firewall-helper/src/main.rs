//! Elevated firewall helper.
//!
//! Usage: `dimcontrol-firewall-helper.exe --apply <rules.json>`
//!
//! The rules file is a `dc_core::RuleFile`. The helper reconciles the live
//! WFP state with it (requires administrator rights; the main app launches it
//! through a `runas` shell elevation, which shows the UAC prompt).
//!
//! Exit codes:
//! - 0 — filters applied successfully
//! - 1 — a WFP operation failed
//! - 2 — administrator rights were refused (not elevated)
//! - 3 — bad arguments or unreadable rules file
//!
//! A `<rules>.result.json` file is written next to the input with the same
//! outcome, so the (hidden) caller can report errors verbatim.

#![windows_subsystem = "windows"]

use dc_core::RuleFile;
use serde::Serialize;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let outcome = run(&args);

    let (exit, ok, error) = match &outcome {
        Ok(()) => (0u32, true, None),
        Err(e) => {
            let code = match e {
                ApplyError::AccessDenied => 2u32,
                ApplyError::Wfp(_) | ApplyError::Io(_) => 1u32,
            };
            (code, false, Some(e.to_string()))
        }
    };

    // Best-effort result file: <rules>.result.json
    if let Some(rules_path) = args.get(2) {
        let result = ResultFile {
            ok,
            error: error.clone(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&result) {
            let path = PathBuf::from(rules_path).with_extension("result.json");
            let _ = std::fs::write(path, json);
        }
    }

    std::process::exit(exit as i32);
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultFile {
    ok: bool,
    error: Option<String>,
}

enum ApplyError {
    AccessDenied,
    Wfp(String),
    Io(String),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApplyError::AccessDenied => write!(f, "administrator rights required"),
            ApplyError::Wfp(msg) => write!(f, "{msg}"),
            ApplyError::Io(msg) => write!(f, "{msg}"),
        }
    }
}

fn run(args: &[String]) -> Result<(), ApplyError> {
    if args.len() != 3 || args[1] != "--apply" {
        return Err(ApplyError::Io(
            "usage: dimcontrol-firewall-helper.exe --apply <rules.json>".into(),
        ));
    }
    let rules_path = &args[2];
    let rules = RuleFile::load(std::path::Path::new(rules_path))
        .ok_or_else(|| ApplyError::Io(format!("cannot read rules file {rules_path}")))?;

    dc_firewall::apply_block_rules(&rules.blocked_apps).map_err(|e| match e {
        dc_firewall::FirewallError::AccessDenied => ApplyError::AccessDenied,
        other => ApplyError::Wfp(other.to_string()),
    })
}
