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
//!
//! Security: the helper runs elevated, so the path argument is confined
//! before any I/O — it must canonicalize to a file inside
//! `<APPDATA>\app.dimcontrol.desktop`. All other paths (result file, status
//! snapshot) are derived from that validated path.

#![windows_subsystem = "windows"]

use dc_core::RuleFile;
use serde::Serialize;
use std::path::{Path, PathBuf};

mod traffic_session;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Traffic-session mode: `--traffic-session <snapshot.json> <stop.json>`.
    // Long-running (until the stop file appears), so it exits by itself and
    // never writes the one-shot result file.
    if args.len() == 2 && args[1] == "--traffic-session" {
        std::process::exit(traffic_session::run_traffic_session());
    }

    // Event-log source registration: `--register-event-source` (no
    // arguments, nothing user-supplied). Writes the HKLM message-formatting
    // entry so Event Viewer renders DimControl's WEL export verbatim.
    if args.len() == 2 && args[1] == "--register-event-source" {
        std::process::exit(register_event_source());
    }

    // Validate the argument path BEFORE any I/O derives from it. On invalid
    // args there is no trusted path to write to — stderr is invisible in a
    // hidden window, so report via exit code 3 only.
    let paths = match validate_args(&args) {
        Ok(paths) => paths,
        Err(msg) => {
            let _ = std::fs::write(
                std::env::temp_dir().join("dimcontrol-firewall-helper.last-error.txt"),
                format!("{msg}\n"),
            );
            std::process::exit(3);
        }
    };

    let outcome = run(&paths);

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

    // Result file derived from the validated rules path.
    let result = ResultFile {
        ok,
        error: error.clone(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&result) {
        let _ = std::fs::write(&paths.result, json);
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

struct HelperPaths {
    rules: PathBuf,
    result: PathBuf,
    status: PathBuf,
}

/// Parse + confine the argument path: it must canonicalize to a file inside
/// `<APPDATA>\app.dimcontrol.desktop`. All other paths (result file, status
/// snapshot) derive from the validated path, so nothing downstream can escape.
fn validate_args(args: &[String]) -> Result<HelperPaths, String> {
    if args.len() != 3 || args[1] != "--apply" {
        return Err("usage: dimcontrol-firewall-helper.exe --apply <rules.json>".into());
    }
    let allowed_dir = std::env::var_os("APPDATA")
        .map(|a| PathBuf::from(a).join("app.dimcontrol.desktop"))
        .ok_or("APPDATA is not set")?;
    let allowed = allowed_dir
        .canonicalize()
        .map_err(|e| format!("app data dir missing: {e}"))?;
    let rules = Path::new(&args[2])
        .canonicalize()
        .map_err(|e| format!("cannot resolve rules path: {e}"))?;
    if !rules.starts_with(&allowed) {
        return Err(format!("rules file must live inside {}", allowed.display()));
    }
    Ok(HelperPaths {
        result: rules.with_extension("result.json"),
        status: rules.with_file_name("firewall-status.json"),
        rules,
    })
}

fn run(paths: &HelperPaths) -> Result<(), ApplyError> {
    let rules = RuleFile::load(&paths.rules).ok_or_else(|| {
        ApplyError::Io(format!("cannot read rules file {}", paths.rules.display()))
    })?;

    dc_firewall::apply_block_rules(&rules.blocked_apps).map_err(|e| match e {
        dc_firewall::FirewallError::AccessDenied => ApplyError::AccessDenied,
        other => ApplyError::Wfp(other.to_string()),
    })?;

    // Elevated: write a live-status snapshot so the non-elevated app can show
    // "active in WFP" without its own (admin-only) enumeration.
    let snapshot = StatusSnapshot {
        updated_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64,
        blocked_apps: rules.blocked_apps.clone(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&snapshot) {
        let _ = std::fs::write(&paths.status, json);
    }
    Ok(())
}

/// Register the "DimControl" Application-log source so Event Viewer renders
/// our WEL-export events verbatim (EventMessageFile → .NET's
/// EventLogMessages.dll, whose messages are plain "%1" templates).
/// Returns the process exit code; nothing user-supplied is involved.
fn register_event_source() -> i32 {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let key_path = r"SYSTEM\CurrentControlSet\Services\EventLog\Application\DimControl";
    let hklm = match RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(key_path) {
        Ok((k, _)) => k,
        Err(e) => {
            eprintln!("event-source: cannot create {key_path}: {e}");
            return 1;
        }
    };
    // Present on every Windows install with .NET Framework 4.x (Win10/11).
    let msg_dll = r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";
    if let Err(e) = hklm.set_value("EventMessageFile", &msg_dll) {
        eprintln!("event-source: cannot set EventMessageFile: {e}");
        return 1;
    }
    // 7 = Informational | Warning | Error.
    if let Err(e) = hklm.set_value("TypesSupported", &7u32) {
        eprintln!("event-source: cannot set TypesSupported: {e}");
        return 1;
    }
    0
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusSnapshot {
    updated_ms: i64,
    blocked_apps: Vec<String>,
}
