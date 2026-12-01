//! Per-process Windows priority class read/write.

use dc_core::PriorityClass;

#[cfg(windows)]
pub fn get(pid: u32) -> Option<PriorityClass> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        GetPriorityClass, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let raw = GetPriorityClass(handle);
        let _ = CloseHandle(handle);
        class_from_raw(raw)
    }
}

/// Sets the priority class; returns an error message on failure (e.g. the
/// process is protected or runs elevated while DimControl does not).
pub fn set(pid: u32, class: PriorityClass) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            OpenProcess, SetPriorityClass, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SET_INFORMATION,
        };
        unsafe {
            let desired =
                windows::Win32::System::Threading::PROCESS_CREATION_FLAGS(raw_class(class));
            let handle = OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
            .map_err(|e| format!("OpenProcess({pid}): {e}"))?;
            let rc = SetPriorityClass(handle, desired);
            let _ = CloseHandle(handle);
            if rc.is_err() {
                return Err(format!(
                    "SetPriorityClass({pid}) failed — the process may run elevated"
                ));
            }
            // Verify the class actually stuck; some system processes accept
            // the call but ignore the change.
            match get(pid) {
                Some(actual) if actual == class => Ok(()),
                Some(actual) => Err(format!("priority did not stick (still {})", actual.label())),
                None => Ok(()), // cannot verify; assume success
            }
        }
    }
    #[cfg(not(windows))]
    Err("priority control is Windows-only".into())
}

#[cfg(windows)]
fn class_from_raw(raw: u32) -> Option<PriorityClass> {
    match raw {
        0x0040 => Some(PriorityClass::Idle),
        0x4000 => Some(PriorityClass::BelowNormal),
        0x0020 => Some(PriorityClass::Normal),
        0x8000 => Some(PriorityClass::AboveNormal),
        0x0080 => Some(PriorityClass::High),
        0x0100 => Some(PriorityClass::Realtime),
        _ => None,
    }
}

#[cfg(windows)]
fn raw_class(class: PriorityClass) -> u32 {
    match class {
        PriorityClass::Idle => 0x0040,
        PriorityClass::BelowNormal => 0x4000,
        PriorityClass::Normal => 0x0020,
        PriorityClass::AboveNormal => 0x8000,
        PriorityClass::High => 0x0080,
        PriorityClass::Realtime => 0x0100,
    }
}

#[cfg(not(windows))]
pub fn get(_pid: u32) -> Option<PriorityClass> {
    None
}
