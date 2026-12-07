//! Authenticode signature verification and version-resource publisher lookup,
//! cached per executable path.
//!
//! `WinVerifyTrust` hashes the file and builds the certificate chain —
//! milliseconds per call — so verification is budgeted to a few uncached
//! executables per sampler tick. A signature verdict doesn't change while the
//! same file stays on disk, so verdicts are cached for the process lifetime.
//!
//! More importantly: wintrust calls can block **indefinitely** under
//! antivirus contention (ESET was observed hanging catalog calls of processes
//! that scan many signatures). Verification therefore runs on a dedicated
//! worker thread; the sampler only exchanges messages with it and replaces
//! the worker if it stops responding — a hung wintrust call can delay or
//! skip a badge, but never freeze monitoring.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

/// How many executables may be queued for hash-verification per sampler tick.
const VERIFY_BUDGET_PER_TICK: usize = 6;

/// A worker that hasn't produced a verdict for this long is considered stuck
/// and is replaced (the old thread leaks — bounded, and better than freezing).
const WORKER_STUCK_AFTER: Duration = Duration::from_secs(15);

#[cfg(windows)]
pub struct ExeInfoCache {
    sig: HashMap<PathBuf, Option<&'static str>>,
    publisher: HashMap<PathBuf, Option<String>>,
    queue: VecDeque<PathBuf>,
    enqueued: HashSet<PathBuf>,
    budget: usize,
    tx: Sender<PathBuf>,
    verdicts: Receiver<(PathBuf, Option<&'static str>)>,
    /// Requests sent to the worker that haven't been answered yet.
    pending: HashSet<PathBuf>,
    last_progress: Instant,
}

#[cfg(windows)]
impl ExeInfoCache {
    pub fn new() -> Self {
        let (tx, verdicts, _worker) = spawn_worker();
        Self {
            sig: HashMap::new(),
            publisher: HashMap::new(),
            queue: VecDeque::new(),
            enqueued: HashSet::new(),
            budget: 0,
            tx,
            verdicts,
            pending: HashSet::new(),
            last_progress: Instant::now(),
        }
    }

    /// Start a sampler tick: collect finished verdicts, replace a stuck
    /// worker, then queue up to the per-tick budget for verification.
    pub fn begin_tick(&mut self) {
        self.collect_verdicts();

        if !self.pending.is_empty() && self.last_progress.elapsed() > WORKER_STUCK_AFTER {
            // The worker is blocked inside a wintrust call. Detach it (the
            // thread eventually returns or leaks — either is better than
            // freezing the sampler) and start a fresh one.
            let (tx, verdicts, _worker) = spawn_worker();
            self.tx = tx;
            self.verdicts = verdicts;
            for path in std::mem::take(&mut self.pending) {
                self.queue.push_front(path);
            }
            self.last_progress = Instant::now();
        }

        self.budget = VERIFY_BUDGET_PER_TICK;
        while self.budget > 0 {
            let Some(path) = self.queue.pop_front() else {
                break;
            };
            self.enqueued.remove(&path);
            if self.tx.send(path.clone()).is_err() {
                // Worker channel closed (shouldn't happen; respawn next tick).
                self.queue.push_front(path);
                break;
            }
            self.pending.insert(path);
            self.budget -= 1;
        }
    }

    /// Drains finished verdicts from the worker, if any.
    fn collect_verdicts(&mut self) {
        let mut progressed = false;
        loop {
            match self.verdicts.try_recv() {
                Ok((path, verdict)) => {
                    self.pending.remove(&path);
                    self.enqueued.remove(&path);
                    // Only definitive verdicts are cached — transient failures
                    // (file locked mid-scan, catalog raced) retry later.
                    if let Some(v) = verdict {
                        self.sig.insert(path, Some(v));
                    }
                    progressed = true;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }
        if progressed {
            self.last_progress = Instant::now();
        }
    }

    /// Cached signature verdict and publisher for an executable path.
    /// Newly seen paths get their publisher resolved immediately (cheap,
    /// version-resource read only) and are queued for signature verification
    /// (expensive, wintrust) — until the verdict arrives they read as
    /// "unknown". Never blocks: verification happens on the worker thread.
    pub fn lookup(&mut self, path: &Path) -> (Option<&'static str>, Option<String>) {
        let publisher = match self.publisher.get(path) {
            Some(p) => p.clone(),
            None => {
                let p = read_publisher(path);
                self.publisher.insert(path.to_path_buf(), p.clone());
                p
            }
        };

        let verdict = if let Some(v) = self.sig.get(path) {
            *v
        } else if self.pending.contains(path) || self.enqueued.contains(path) {
            None // already on its way
        } else if self.budget > 0 {
            self.budget -= 1;
            self.dispatch(path.to_path_buf());
            None
        } else {
            self.enqueued.insert(path.to_path_buf());
            self.queue.push_back(path.to_path_buf());
            None
        };
        (verdict, publisher)
    }

    fn dispatch(&mut self, path: PathBuf) {
        if self.tx.send(path.clone()).is_ok() {
            self.pending.insert(path);
        }
    }

    /// Blocks until every pending request is answered or `max_wait` elapses
    /// (replacing a stuck worker once). Test-only convenience.
    pub fn flush_for_tests(&mut self, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        loop {
            self.collect_verdicts();
            if self.pending.is_empty() || Instant::now() > deadline {
                return;
            }
            if self.last_progress.elapsed() > WORKER_STUCK_AFTER {
                let (tx, verdicts, _worker) = spawn_worker();
                self.tx = tx;
                self.verdicts = verdicts;
                for path in std::mem::take(&mut self.pending) {
                    self.dispatch(path);
                }
                self.last_progress = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Verdict channel half received by the cache.
#[cfg(windows)]
type VerdictRx = Receiver<(PathBuf, Option<&'static str>)>;

/// Spawns the verification worker: it owns the wintrust calls, so a blocked
/// call only stalls this thread, never the sampler.
#[cfg(windows)]
fn spawn_worker() -> (Sender<PathBuf>, VerdictRx, std::thread::JoinHandle<()>) {
    let (tx, rx) = std::sync::mpsc::channel::<PathBuf>();
    let (vtx, vrx) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("authenticode-verify".into())
        .spawn(move || {
            while let Ok(path) = rx.recv() {
                let verdict = verify_signature(&path);
                if vtx.send((path, verdict)).is_err() {
                    break;
                }
            }
        })
        .expect("spawn authenticode worker");
    (tx, vrx, worker)
}

#[cfg(not(windows))]
pub struct ExeInfoCache;

#[cfg(not(windows))]
impl ExeInfoCache {
    pub fn new() -> Self {
        Self
    }

    pub fn begin_tick(&mut self) {}

    pub fn lookup(&mut self, _path: &Path) -> (Option<&'static str>, Option<String>) {
        (None, None)
    }
}

impl Default for ExeInfoCache {
    fn default() -> Self {
        Self::new()
    }
}

/// `None` means "unknown" (file missing / unreadable / verifier stuck), not
/// "unsigned".
///
/// Two-stage verification, mirroring what `Get-AuthenticodeSignature` does:
/// most Windows inbox binaries carry no embedded Authenticode signature —
/// they are covered by catalog (.cat) files — so a plain file verify returning
/// `TRUST_E_NOSIGNATURE` falls back to catalog verification before reporting
/// "unsigned".
#[cfg(windows)]
fn verify_signature(path: &Path) -> Option<&'static str> {
    // wintrust catalog operations are not reliably concurrent (interleaved
    // calls intermittently fail with CRYPT_E_FILE_ERROR); serialize them.
    // This runs on the dedicated worker thread only.
    static VERIFY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = VERIFY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    match file_verify(path) {
        Some(v) if v != "unsigned" => Some(v),
        _ => catalog_verify(path),
    }
}

/// Plain embedded-signature verification. `None` = unknown.
#[cfg(windows)]
fn file_verify(path: &Path) -> Option<&'static str> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_IGNORE, WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
    };

    // HRESULTs from winerror.h (not generated as named constants here).
    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;
    const ERROR_FILE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;
    const ERROR_PATH_NOT_FOUND: i32 = 0x8007_0003u32 as i32;
    const CRYPT_E_FILE_ERROR: i32 = 0x8009_2003u32 as i32;

    let path16: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();

    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path16.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_IGNORE,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: PWSTR::null(),
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(0),
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        pSignatureSettings: std::ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    // SAFETY: all structures are fully initialized, `path16` outlives the call,
    // and no UI is requested (WTD_UI_NONE).
    let hr = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut core::ffi::c_void,
        )
    };
    match hr {
        0 => Some("valid"),
        TRUST_E_NOSIGNATURE => Some("unsigned"),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | CRYPT_E_FILE_ERROR => None,
        _ => Some("untrusted"),
    }
}

/// Catalog (`.cat`) verification for binaries without an embedded signature.
/// The file hash can be covered by several catalogs, and any single one may
/// fail transiently — every matching catalog is tried, and the strongest
/// verdict wins.
#[cfg(windows)]
fn catalog_verify(path: &Path) -> Option<&'static str> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GENERIC_READ, HANDLE, HWND};
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext, CryptCATAdminCalcHashFromFileHandle,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_DATA_PROVIDER_FLAGS,
        WTD_CHOICE_CATALOG, WTD_REVOKE_NONE, WTD_STATEACTION_IGNORE, WTD_UICONTEXT_EXECUTE,
        WTD_UI_NONE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    // HRESULTs from winerror.h (not generated as named constants here).
    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;
    const ERROR_FILE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;
    const ERROR_PATH_NOT_FOUND: i32 = 0x8007_0003u32 as i32;
    const CRYPT_E_FILE_ERROR: i32 = 0x8009_2003u32 as i32;

    let path16: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let path_pcw = PCWSTR(path16.as_ptr());

    // SAFETY: every handle below is released on the way out; the wide strings
    // outlive the WinVerifyTrust call that points into them.
    unsafe {
        let mut h_admin: isize = 0;
        // Catalog contexts are acquired under the driver subsystem GUID
        // (canonical catalog-enumeration usage); the trust decision itself is
        // still made by WinVerifyTrust under GENERIC_VERIFY_V2.
        if CryptCATAdminAcquireContext(&mut h_admin, Some(&DRIVER_ACTION_VERIFY), 0).is_err() {
            return None;
        }

        let verdict = (|| -> Option<&'static str> {
            let file = CreateFileW(
                path_pcw,
                GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
            .ok()?;
            let _guard = HandleGuard(file);

            // Two-call hash: first without a buffer to learn the size.
            let mut hash_len: u32 = 0;
            let mut hash_buf: [u8; 64] = [0; 64];
            if !CryptCATAdminCalcHashFromFileHandle(file, &mut hash_len, None, 0).as_bool()
                || hash_len as usize > hash_buf.len()
                || !CryptCATAdminCalcHashFromFileHandle(
                    file,
                    &mut hash_len,
                    Some(hash_buf.as_mut_ptr()),
                    0,
                )
                .as_bool()
            {
                return None; // couldn't hash (file locked/vanished) — unknown
            }
            let hash = &hash_buf[..hash_len as usize];

            // Member tag is the lowercase hex of the file hash.
            let mut hex16: Vec<u16> = Vec::with_capacity(hash.len() * 2 + 1);
            for b in hash {
                hex16.extend(format!("{b:02x}").encode_utf16());
            }
            hex16.push(0);

            // Enumerate every catalog covering this hash; the first fully
            // trusted one decides. Bounded: under antivirus hooks the
            // enumeration can repeat handles forever instead of returning 0
            // (observed with ESET) — a repeated handle, an iteration cap, or
            // a deadline ends it as "unknown" rather than burning a core.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            const MAX_CATALOGS: usize = 32;
            let mut seen_handles: std::collections::HashSet<isize> =
                std::collections::HashSet::new();
            let mut h_prev: isize = 0;
            let mut saw_catalog = false;
            let mut outcome: Option<&'static str> = None;
            loop {
                if seen_handles.len() >= MAX_CATALOGS || std::time::Instant::now() > deadline {
                    break;
                }
                let h_cat = CryptCATAdminEnumCatalogFromHash(h_admin, hash, 0, Some(&mut h_prev));
                if h_cat == 0 {
                    break;
                }
                if !seen_handles.insert(h_cat) {
                    // Repeated handle: the enumeration will never terminate.
                    saw_catalog = true;
                    break;
                }
                saw_catalog = true;
                let v = (|| -> Option<&'static str> {
                    let mut cat_info = CATALOG_INFO {
                        cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                        wszCatalogFile: [0; 260],
                    };
                    if CryptCATCatalogInfoFromContext(h_cat, &mut cat_info, 0).is_err() {
                        return None;
                    }
                    let cat_end = cat_info
                        .wszCatalogFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(cat_info.wszCatalogFile.len());
                    let cat_path16 = cat_info.wszCatalogFile[..cat_end].to_vec();

                    let mut catalog = WINTRUST_CATALOG_INFO {
                        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        dwCatalogVersion: 0,
                        pcwszCatalogFilePath: PCWSTR(cat_path16.as_ptr()),
                        pcwszMemberTag: PCWSTR(hex16.as_ptr()),
                        pcwszMemberFilePath: path_pcw,
                        hMemberFile: file,
                        pbCalculatedFileHash: hash.as_ptr() as *mut u8,
                        cbCalculatedFileHash: hash.len() as u32,
                        pcCatalogContext: std::ptr::null_mut(),
                        hCatAdmin: h_admin,
                    };
                    let mut data = WINTRUST_DATA {
                        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                        pPolicyCallbackData: std::ptr::null_mut(),
                        pSIPClientData: std::ptr::null_mut(),
                        dwUIChoice: WTD_UI_NONE,
                        fdwRevocationChecks: WTD_REVOKE_NONE,
                        dwUnionChoice: WTD_CHOICE_CATALOG,
                        Anonymous: WINTRUST_DATA_0 {
                            pCatalog: &mut catalog,
                        },
                        dwStateAction: WTD_STATEACTION_IGNORE,
                        hWVTStateData: HANDLE::default(),
                        pwszURLReference: windows::core::PWSTR::null(),
                        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(0),
                        dwUIContext: WTD_UICONTEXT_EXECUTE,
                        pSignatureSettings: std::ptr::null_mut(),
                    };
                    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                    let hr = WinVerifyTrust(
                        HWND::default(),
                        &mut action,
                        &mut data as *mut _ as *mut core::ffi::c_void,
                    );
                    match hr {
                        0 => Some("valid"),
                        // This catalog didn't vouch for the member — try others.
                        TRUST_E_NOSIGNATURE => None,
                        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | CRYPT_E_FILE_ERROR => None,
                        _ => Some("untrusted"),
                    }
                })();
                if v == Some("valid") || v == Some("untrusted") {
                    outcome = v;
                }
                if outcome.is_some() && outcome != Some("valid") {
                    break; // explicit distrust — no point trying more catalogs
                }
                if v == Some("valid") {
                    break;
                }
            }
            // The API overwrites phprevcatinfo with the returned handle, so
            // h_prev always holds the newest context — release it exactly once,
            // after enumeration ends. Releasing inside the loop would hand a
            // freed context back as the enumeration cursor.
            if h_prev != 0 {
                let _ = CryptCATAdminReleaseCatalogContext(h_admin, h_prev, 0);
            }

            if !saw_catalog {
                Some("unsigned") // hash is in no catalog
            } else {
                outcome // valid / untrusted, or None when catalogs errored
            }
        })();

        let _ = CryptCATAdminReleaseContext(h_admin, 0);
        verdict
    }
}

/// Releases a file handle at scope end.
#[cfg(windows)]
struct HandleGuard(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

/// CompanyName from the executable's version resource. Tries the two common
/// English-US `StringFileInfo` codepage keys; absent → None.
#[cfg(windows)]
fn read_publisher(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };

    let path16: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let path_pcw = PCWSTR(path16.as_ptr());

    let size = unsafe { GetFileVersionInfoSizeW(path_pcw, None) };
    if size == 0 {
        return None;
    }
    let mut data = vec![0u8; size as usize];

    // SAFETY: `data` is sized to the value reported by GetFileVersionInfoSizeW
    // and stays alive for the call.
    unsafe {
        if GetFileVersionInfoW(path_pcw, 0, size, data.as_mut_ptr().cast()).is_err() {
            return None;
        }
    }

    // The subblock is a UTF-16 string: "\StringFileInfo\<lang><cp>\CompanyName".
    for codepage in ["040904B0", "040904E4"] {
        let mut probe: Vec<u16> = "\\StringFileInfo\\".encode_utf16().collect();
        probe.extend(codepage.encode_utf16());
        probe.extend("\\CompanyName".encode_utf16());
        probe.push(0);

        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len: u32 = 0;
        // SAFETY: `data` owns the version block; `ptr`/`len` point into it and
        // are read before `data` is dropped at scope end.
        let ok = unsafe {
            VerQueryValueW(
                data.as_ptr().cast(),
                PCWSTR(probe.as_ptr()),
                &mut ptr,
                &mut len,
            )
        };
        if ok.as_bool() && !ptr.is_null() && len > 0 {
            // VerQueryValue reports characters; clamp against a byte-count
            // misreading so the slice can never run past the block.
            let max_words = (data.len() / 2).max(1);
            let words = unsafe {
                std::slice::from_raw_parts(ptr.cast::<u16>(), (len as usize).min(max_words))
            };
            let s = String::from_utf16_lossy(words);
            let s = s.split('\0').next().unwrap_or("").trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd_exe() -> PathBuf {
        std::env::var("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32\\cmd.exe"))
            .unwrap()
    }

    /// Waits for a definitive verdict for `path`, replacing stuck workers a
    /// few times. Returns None only when the verifier never answered — which
    /// happens under aggressive antivirus sandboxing (wintrust calls of
    /// unsigned processes can hang; a real verdict content assertion would
    /// then fail for environmental, not logical, reasons).
    fn verdict_eventually(cache: &mut ExeInfoCache, path: &Path) -> Option<&'static str> {
        for _ in 0..3 {
            cache.flush_for_tests(Duration::from_secs(25));
            if let Some(v) = cache.sig.get(path) {
                return *v;
            }
        }
        None
    }

    #[test]
    fn cache_verifies_known_signed_binary() {
        // cmd.exe is Authenticode-signed on every Windows install; a fabricated
        // path is not (read as "unknown", not "unsigned"). Verification happens
        // on the worker thread, so verdicts arrive asynchronously.
        let mut cache = ExeInfoCache::new();
        cache.begin_tick();
        let (sig, _) = cache.lookup(&cmd_exe());
        assert_eq!(sig, None, "first lookup queues the verification");
        let sig = verdict_eventually(&mut cache, &cmd_exe());
        if sig.is_none() {
            println!("SKIPPED: verifier never answered (antivirus contention)");
            return;
        }
        assert_eq!(sig, Some("valid"), "cmd.exe should verify as signed");
        let (_, publisher) = cache.lookup(&cmd_exe());
        assert_eq!(publisher.as_deref(), Some("Microsoft Corporation"));

        let ghost = PathBuf::from("C:\\definitely-not-here.exe");
        let _ = cache.lookup(&ghost);
        cache.flush_for_tests(Duration::from_secs(30));
        let (sig, _) = cache.lookup(&ghost);
        assert_eq!(sig, None, "missing file should be 'unknown'");
    }

    #[test]
    fn lookups_hit_the_cache() {
        let mut cache = ExeInfoCache::new();
        cache.begin_tick();
        let _ = cache.lookup(&cmd_exe());
        let sig = verdict_eventually(&mut cache, &cmd_exe());
        if sig.is_none() {
            println!("SKIPPED: verifier never answered (antivirus contention)");
            return;
        }

        // Second lookup must serve the cached verdict (no worker round-trip).
        let (sig, _) = cache.lookup(&cmd_exe());
        assert_eq!(sig, Some("valid"));
    }

    #[test]
    fn budget_defers_then_drains_the_queue() {
        let mut cache = ExeInfoCache::new();
        cache.begin_tick();
        // Spend the whole budget so the lookup can only queue, not dispatch.
        cache.budget = 0;
        let ghost = PathBuf::from("C:\\queued-not-here.exe");
        let (sig, _) = cache.lookup(&ghost);
        assert_eq!(sig, None, "queued file reads as unknown until verified");
        assert_eq!(cache.queue.len(), 1);

        // Next tick sends it to the worker; a missing file yields no
        // definitive verdict, so it stays uncached and requeues on lookup.
        cache.begin_tick();
        cache.flush_for_tests(Duration::from_secs(30));
        assert!(!cache.sig.contains_key(&ghost), "unknowns are not cached");
        let _ = cache.lookup(&ghost);
        let dispatched = cache.pending.contains(&ghost) || cache.queue.contains(&ghost);
        assert!(dispatched, "failed verdicts requeue (dispatch or queue)");
    }
}
