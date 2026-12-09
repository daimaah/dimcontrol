//! Windows Event Log export (GlassWire's "send alerts to the Windows Event
//! Log"): every alert can be mirrored into the classic Application log as
//! an event from the "DimControl" source.
//!
//! Reporting needs no elevation (`RegisterEventSourceW` on the Application
//! log is unprivileged). The message-formatting registry entry under HKLM
//! does need admin — the elevated helper's `--register-event-source` writes
//! it (pointing EventMessageFile at .NET's EventLogMessages.dll, which
//! renders "%1" insertion strings verbatim). Without that entry the events
//! still appear; Event Viewer just prefixes them with a formatting warning.

use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
    EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE,
};

const SOURCE_NAME: &str = "DimControl";

fn wide0(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Mirror one alert into the Application event log. Best-effort: failures
/// are logged, never surfaced (monitoring must not depend on the log).
pub fn write_alert(severity: dc_core::Severity, title: &str, message: &str) {
    let source_wide = wide0(SOURCE_NAME);
    let handle: HANDLE = match unsafe { RegisterEventSourceW(None, PCWSTR(source_wide.as_ptr())) } {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!("event log: RegisterEventSourceW failed: {e}");
            return;
        }
    };
    let kind: REPORT_EVENT_TYPE = match severity {
        dc_core::Severity::Info => EVENTLOG_INFORMATION_TYPE,
        dc_core::Severity::Warning => EVENTLOG_WARNING_TYPE,
        dc_core::Severity::Critical => EVENTLOG_ERROR_TYPE,
    };
    let text = wide0(&format!("{title} — {message}"));
    // LPCWSTR array of insertion strings; event id 1 maps to "%1" in
    // EventLogMessages.dll, rendering `text` verbatim.
    let strings = [PCWSTR(text.as_ptr())];
    if let Err(e) = unsafe {
        ReportEventW(
            handle,
            kind,
            0,    // event category
            1,    // event id (matches EventLogMessages.dll's "%1")
            None, // user SID
            0,    // raw data size
            Some(strings.as_slice()),
            None,
        )
    } {
        tracing::warn!("event log: ReportEventW failed: {e}");
    }
    if let Err(e) = unsafe { DeregisterEventSource(handle) } {
        tracing::warn!("event log: DeregisterEventSource failed: {e}");
    }
}

/// Best-effort registration probe: is the message-formatting entry present
/// (HKLM\...\EventLog\Application\DimControl)? Only affects how nicely
/// Event Viewer renders our events, never whether they are written.
#[cfg(windows)]
pub fn source_registered() -> bool {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Services\EventLog\Application\DimControl",
            KEY_READ,
        )
        .is_ok()
}
