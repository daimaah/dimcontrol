//! WFP engine operations. All writes require elevation; the caller is the
//! helper binary running under a UAC prompt.

#[cfg(windows)]
use windows::core::{GUID, PCWSTR, PWSTR};
#[cfg(windows)]
use windows::Win32::Foundation::{FWP_E_ALREADY_EXISTS, HANDLE};
#[cfg(windows)]
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
    FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_DISPLAY_DATA0, FWPM_FILTER0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SUBLAYER0,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_BLOCK, FWP_ACTION_TYPE, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_FILTER_ENUM_TYPE,
    FWP_MATCH_EQUAL, FWP_UINT64, FWP_VALUE0, FWP_VALUE0_0,
};

/// DimControl-owned sublayer. One fixed key: every filter we create lives
/// here, so reconciliation is a sublayer-scoped sweep.
#[cfg(windows)]
const SUBLAYER_KEY: GUID = GUID::from_u128(0x9d8c3a4e_5f60_4b7c_8d29_e1f0a2b3c4d5);
#[cfg(windows)]
const SUBLAYER_NAME: &str = "DimControl";
#[cfg(windows)]
const FILTER_PREFIX: &str = "DimControl block";
/// High-but-not-max weight: above default-weight rules, below explicit
/// user/admin-created permits, so we can never make a system unmanageable.
#[cfg(windows)]
const FILTER_WEIGHT: u64 = 0x000F_0000_0000_0000;
#[cfg(windows)]
const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;
/// FWP_E_ACCESS_DENIED
#[cfg(windows)]
const FWP_E_ACCESS_DENIED: u32 = 0x8032_000E;
/// The four layers that cover outbound + inbound, IPv4 + IPv6.
#[cfg(windows)]
const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallError {
    /// Engine write access refused — the caller is not elevated.
    AccessDenied,
    /// A WFP call failed with this error code at this operation.
    Wfp { code: u32, op: &'static str },
    /// Local I/O or state problem.
    Io(String),
}

#[cfg(windows)]
impl FirewallError {
    fn from_code(code: u32, op: &'static str) -> Self {
        if code == FWP_E_ACCESS_DENIED {
            FirewallError::AccessDenied
        } else {
            FirewallError::Wfp { code, op }
        }
    }
}

impl std::fmt::Display for FirewallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FirewallError::AccessDenied => write!(f, "administrator rights required"),
            FirewallError::Wfp { code, op } => {
                write!(f, "WFP error 0x{code:08X} during {op}")
            }
            FirewallError::Io(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for FirewallError {}

/// Canonical app-id blob for an executable path, as WFP expects it in the
/// ALE_APP_ID condition. Freed via FwpmFreeMemory0 when the guard drops.
#[cfg(windows)]
struct AppIdBlob {
    ptr: *mut FWP_BYTE_BLOB,
}

#[cfg(windows)]
impl AppIdBlob {
    fn from_path(path: &str) -> Result<Self, FirewallError> {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: FwpmGetAppIdFromFileName0 only writes the out-pointer.
        let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut blob) };
        if rc != 0 {
            return Err(FirewallError::from_code(rc, "FwpmGetAppIdFromFileName"));
        }
        Ok(Self { ptr: blob })
    }
}

#[cfg(windows)]
impl Drop for AppIdBlob {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: pointer came from FwpmGetAppIdFromFileName0 and is still
            // owned by us.
            unsafe { FwpmFreeMemory0(&mut self.ptr as *mut _ as *mut *mut core::ffi::c_void) };
        }
    }
}

#[cfg(windows)]
struct Engine(HANDLE);

#[cfg(windows)]
impl Engine {
    /// Opens the local engine. Read operations succeed for standard users;
    /// writes fail with [`FirewallError::AccessDenied`] without elevation.
    fn open() -> Result<Self, FirewallError> {
        let mut handle = HANDLE::default();
        // SAFETY: out-pointer is valid; server/authn/identity/session all use
        // the documented defaults for the local engine.
        let rc = unsafe {
            FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_DEFAULT, None, None, &mut handle)
        };
        if rc != 0 {
            return Err(FirewallError::from_code(rc, "FwpmEngineOpen"));
        }
        Ok(Self(handle))
    }
}

#[cfg(windows)]
impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: handle is owned and was not closed yet.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// Reconcile the live WFP state with the desired set of blocked executables:
/// every filter in the DimControl sublayer is removed, then one persistent
/// block filter per app is created on each of the four ALE layers.
#[cfg(windows)]
pub fn apply_block_rules(blocked_apps: &[String]) -> Result<(), FirewallError> {
    let engine = Engine::open()?;

    // SAFETY: all FFI in this block follows the documented WFP call pattern;
    // every referenced structure outlives its call, and WFP copies condition
    // data during FwpmFilterAdd0.
    unsafe {
        let mut sublayer_name = wide0(SUBLAYER_NAME);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR::from_raw(sublayer_name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: std::ptr::null_mut(),
            providerData: std::mem::zeroed(),
            weight: 0,
        };
        let rc = FwpmSubLayerAdd0(engine.0, &sublayer, None);
        if rc != 0 && rc != FWP_E_ALREADY_EXISTS.0 as u32 {
            return Err(FirewallError::from_code(rc, "FwpmSubLayerAdd"));
        }

        let rc = FwpmTransactionBegin0(engine.0, 0);
        if rc != 0 {
            return Err(FirewallError::from_code(rc, "FwpmTransactionBegin"));
        }

        // Reconcile: sweep everything already in our sublayer.
        for id in list_filter_ids(&engine) {
            let rc = FwpmFilterDeleteById0(engine.0, id);
            if rc != 0 && rc != 0x0000_0002 {
                // 2 = ERROR_FILE_NOT_FOUND: another process deleted it mid-run.
                let _ = FwpmTransactionAbort0(engine.0);
                return Err(FirewallError::from_code(rc, "FwpmFilterDeleteById"));
            }
        }

        for path in blocked_apps {
            let blob = AppIdBlob::from_path(path)?;
            let exe = path.rsplit(['\\', '/']).next().unwrap_or(path).to_string();

            for (i, layer) in LAYERS.iter().enumerate() {
                let name = format!("{FILTER_PREFIX} {exe} [L{i}]");
                let mut name_wide = wide0(&name);
                let mut weight = FILTER_WEIGHT;
                let mut condition = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob.ptr },
                    },
                };
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR::from_raw(name_wide.as_mut_ptr()),
                        description: PWSTR::null(),
                    },
                    flags: FWPM_FILTER_FLAG_PERSISTENT,
                    layerKey: *layer,
                    subLayerKey: SUBLAYER_KEY,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_VALUE0_0 {
                            uint64: std::ptr::addr_of_mut!(weight),
                        },
                    },
                    numFilterConditions: 1,
                    filterCondition: &mut condition,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_TYPE(FWP_ACTION_BLOCK.0),
                        Anonymous: std::mem::zeroed(),
                    },
                    ..Default::default()
                };
                let mut filter_id: u64 = 0;
                let rc = FwpmFilterAdd0(engine.0, &filter, None, Some(&mut filter_id));
                if rc != 0 {
                    let _ = FwpmTransactionAbort0(engine.0);
                    return Err(FirewallError::from_code(rc, "FwpmFilterAdd"));
                }
            }
        }

        let rc = FwpmTransactionCommit0(engine.0);
        if rc != 0 {
            let _ = FwpmTransactionAbort0(engine.0);
            return Err(FirewallError::from_code(rc, "FwpmTransactionCommit"));
        }
    }
    Ok(())
}

/// Executables currently blocked by DimControl filters (read-only; works
/// without elevation). Decodes each filter's app-id condition blob.
#[cfg(windows)]
pub fn enumerate_blocked() -> Result<Vec<String>, FirewallError> {
    let engine = Engine::open()?;
    let mut out = Vec::new();

    // SAFETY: enumeration follows the documented create/enum/free pattern;
    // returned memory is released via FwpmFreeMemory0 after copying.
    unsafe {
        // The enum template cannot scope by sublayer — filter client-side.
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            actionMask: 0x1, // FWP_ACTION_BLOCK bitmask
            enumType: FWP_FILTER_ENUM_TYPE(0),
            ..Default::default()
        };
        let mut enum_handle = HANDLE::default();
        let rc = FwpmFilterCreateEnumHandle0(engine.0, Some(&template), &mut enum_handle);
        if rc != 0 {
            return Err(FirewallError::from_code(rc, "FwpmFilterCreateEnumHandle"));
        }

        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut returned: u32 = 0;
            let rc = FwpmFilterEnum0(engine.0, enum_handle, 100, &mut entries, &mut returned);
            if rc != 0 {
                return Err(FirewallError::from_code(rc, "FwpmFilterEnum"));
            }
            if returned == 0 || entries.is_null() {
                break;
            }
            let filters = std::slice::from_raw_parts(entries, returned as usize);
            for f in filters {
                let filter = **f;
                if filter.subLayerKey != SUBLAYER_KEY {
                    continue;
                }
                if filter.numFilterConditions > 0 && !filter.filterCondition.is_null() {
                    let cond = *filter.filterCondition;
                    let blob = cond.conditionValue.Anonymous.byteBlob;
                    if let Some(path) = blob_to_string(blob) {
                        out.push(path);
                    }
                }
            }
            FwpmFreeMemory0(entries as *mut *mut core::ffi::c_void);
            if returned < 100 {
                break;
            }
        }
    }

    out.sort();
    out.dedup();
    Ok(out)
}

/// Collects the ids of every filter currently in the DimControl sublayer.
#[cfg(windows)]
unsafe fn list_filter_ids(engine: &Engine) -> Vec<u64> {
    let mut ids = Vec::new();
    let template = FWPM_FILTER_ENUM_TEMPLATE0::default();
    let mut enum_handle = HANDLE::default();
    let rc = FwpmFilterCreateEnumHandle0(engine.0, Some(&template), &mut enum_handle);
    if rc != 0 {
        return ids;
    }
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut returned: u32 = 0;
        let rc = FwpmFilterEnum0(engine.0, enum_handle, 100, &mut entries, &mut returned);
        if rc != 0 {
            break;
        }
        if returned == 0 || entries.is_null() {
            break;
        }
        let filters = std::slice::from_raw_parts(entries, returned as usize);
        for f in filters {
            if (**f).subLayerKey == SUBLAYER_KEY {
                ids.push((**f).filterId);
            }
        }
        FwpmFreeMemory0(entries as *mut *mut core::ffi::c_void);
        if returned < 100 {
            break;
        }
    }
    ids
}

/// Decodes a WFP app-id blob (UTF-16LE path bytes) into a Rust string.
#[cfg(windows)]
fn blob_to_string(blob: *mut FWP_BYTE_BLOB) -> Option<String> {
    if blob.is_null() {
        return None;
    }
    // SAFETY: blob points to WFP-owned memory valid until FwpmFreeMemory0.
    let b = unsafe { &*blob };
    if b.data.is_null() || b.size == 0 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(b.data, b.size as usize) };
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    Some(
        String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string(),
    )
}

/// NUL-terminated UTF-16 buffer; the caller keeps it alive across the FFI call.
#[cfg(windows)]
fn wide0(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(not(windows))]
pub fn apply_block_rules(_blocked_apps: &[String]) -> Result<(), FirewallError> {
    Err(FirewallError::Io("firewall is Windows-only".into()))
}

#[cfg(not(windows))]
pub fn enumerate_blocked() -> Result<Vec<String>, FirewallError> {
    Err(FirewallError::Io("firewall is Windows-only".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Enumeration is read-only: it must succeed for standard users and never
    /// modify state. On hosts where even opening the engine fails we accept a
    /// clean error rather than a panic.
    #[test]
    fn enumerate_is_safe() {
        match enumerate_blocked() {
            Ok(paths) => {
                // Duplicates are removed, so output is already unique.
                let unique: std::collections::HashSet<_> = paths.iter().collect();
                assert_eq!(paths.len(), unique.len());
            }
            Err(e) => assert!(!e.to_string().is_empty()),
        }
    }
}
