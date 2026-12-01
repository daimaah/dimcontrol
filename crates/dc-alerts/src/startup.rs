//! Startup item enumeration: registry Run/RunOnce keys + startup folders.

use std::path::PathBuf;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::RegKey;

const SEPARATOR: char = '\u{1f}';

/// Enumerate all startup items as stable identity strings
/// (`tag<sep>name<sep>value`), sorted.
pub fn scan() -> Vec<String> {
    let mut items = Vec::new();
    let places = [
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "HKCU Run",
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKCU RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "HKLM Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM RunOnce",
        ),
    ];
    for (hive, subkey, tag) in places {
        if let Ok(key) = RegKey::predef(hive).open_subkey(subkey) {
            for (name, value) in key.enum_values().flatten() {
                let val = value.to_string();
                items.push(format!("{tag}{SEPARATOR}{name}{SEPARATOR}{val}"));
            }
        }
    }
    for (dir, tag) in [
        (startup_folder(false), "User Startup"),
        (startup_folder(true), "Common Startup"),
    ] {
        let Some(dir) = dir else { continue };
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                items.push(format!("{tag}{SEPARATOR}{name}{SEPARATOR}"));
            }
        }
    }
    items.sort();
    items.dedup();
    items
}

/// Human-readable rendering of an identity string for alert messages.
pub fn display(item: &str) -> String {
    let parts: Vec<&str> = item.split(SEPARATOR).collect();
    match parts.as_slice() {
        [tag, name, ""] => format!("{name} ({tag})"),
        [tag, name, value] => format!("{name} ({tag}): {value}"),
        _ => item.to_string(),
    }
}

/// Best-effort extraction of the executable path from a startup item's
/// command line (registry value or startup-folder file name). Returns `None`
/// for empty values and non-executable entries.
pub fn extract_exe(item: &str) -> Option<String> {
    let value = item.split(SEPARATOR).nth(2)?.trim();
    if value.is_empty() {
        return None;
    }
    let token = if let Some(rest) = value.strip_prefix('"') {
        rest.split('"').next()?.to_string()
    } else {
        value.split_whitespace().next()?.to_string()
    };
    let lower = token.to_lowercase();
    let executable = [
        ".exe", ".bat", ".cmd", ".vbs", ".ps1", ".scr", ".lnk", ".jar", ".hta",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext));
    executable.then_some(token)
}

fn startup_folder(common: bool) -> Option<PathBuf> {
    let base = if common {
        std::env::var("ProgramData").ok()?
    } else {
        std::env::var("APPDATA").ok()?
    };
    Some(PathBuf::from(base).join(r"Microsoft\Windows\Start Menu\Programs\Startup"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn display_formats_items() {
        let plain = super::display("User Startup\u{1f}notepad.lnk\u{1f}");
        assert_eq!(plain, "notepad.lnk (User Startup)");
        let valued = super::display("HKCU Run\u{1f}OneDrive\u{1f}C:\\od.exe");
        assert_eq!(valued, "OneDrive (HKCU Run): C:\\od.exe");
    }

    #[test]
    fn extract_exe_handles_quoted_and_bare_paths() {
        let quoted = super::extract_exe(
            "HKCU Run\u{1f}OneDrive\u{1f}\"C:\\Program Files\\od.exe\" /background",
        );
        assert_eq!(quoted.as_deref(), Some(r"C:\Program Files\od.exe"));
        let bare = super::extract_exe("HKLM Run\u{1f}X\u{1f}C:\\tools\\tool.exe -q");
        assert_eq!(bare.as_deref(), Some(r"C:\tools\tool.exe"));
        // Folder items only give us a .lnk name whose target we cannot resolve
        // cheaply — None means the alert treats them as unknown (safe).
        let lnk = super::extract_exe("User Startup\u{1f}app.lnk\u{1f}");
        assert_eq!(lnk, None);
        let empty = super::extract_exe("Common Startup\u{1f}file.txt\u{1f}");
        assert_eq!(empty, None);
    }
}
