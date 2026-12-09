//! LAN device inventory ("Things" page): periodic scans from a background
//! thread, first-seen persistence, new-device alerts, and the IPC surface.
//!
//! The scanner never takes paths from callers — everything anchors to the
//! app data dir by name, same confinement rule as the elevated helper.

use crate::state::{persist_event, toast, AppState};
use dc_collect::lan as collect;
use dc_collect::oui as vendor;
use dc_core::{AlertEvent, AlertKind, LanDevice, Severity};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager, State};

const OUI_URL: &str = "https://standards-oui.ieee.org/oui/oui.txt";
/// IEEE's WAF fingerprints TLS stacks and 418s rustls clients; Wireshark's
/// nightly IEEE derivative is the fallback that always works.
const OUI_FALLBACK_URL: &str = "https://www.wireshark.org/download/automated/data/manuf";
/// First scan runs shortly after startup so the app's first seconds aren't
/// spent ARP-sweeping.
const FIRST_SCAN_DELAY_MS: u64 = 20_000;
/// How often the scanner thread re-reads settings.
const TICK_MS: u64 = 15_000;

pub struct LanState {
    /// A scan is in flight (the thread or an explicit scan-now).
    scanning: AtomicBool,
    /// Explicit scan_now requests observed by the background thread.
    wake: AtomicBool,
    /// Result of the most recent scan for the status card.
    last_scan: Mutex<Option<ScanMeta>>,
    /// Downloaded IEEE OUI map, kept hot for list enrichment.
    oui: Mutex<Option<Arc<HashMap<String, String>>>>,
    /// Known gateway IP → MAC map from the previous scan. A gateway IP
    /// resolving to a DIFFERENT MAC between scans is the ARP-spoofing
    /// signature. None until the first scan adopts silently.
    gateways: Mutex<Option<HashMap<String, String>>>,
    /// mDNS/SSDP fingerprint names by IP from the latest scan (last
    /// fingerprinting pass; reused when a scan runs with probes disabled).
    last_fingerprints: Mutex<Option<HashMap<String, String>>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanMeta {
    pub at_ms: i64,
    pub duration_ms: u64,
    pub subnet: Option<String>,
    pub swept: u32,
    pub device_count: usize,
    pub error: Option<String>,
}

impl LanState {
    pub fn new() -> Self {
        Self {
            scanning: AtomicBool::new(false),
            wake: AtomicBool::new(false),
            last_scan: Mutex::new(None),
            oui: Mutex::new(None),
            gateways: Mutex::new(None),
            last_fingerprints: Mutex::new(None),
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn oui_path() -> std::path::PathBuf {
    crate::geo::data_dir().join("oui.json")
}

fn oui_status_inner() -> OuiStatus {
    let path = oui_path();
    let meta = std::fs::metadata(&path).ok();
    let downloaded = meta.as_ref().map(|m| m.len() > 0).unwrap_or(false);
    OuiStatus {
        downloaded,
        size_bytes: meta.map(|m| m.len()),
        entries: None,
    }
}

/// Load the downloaded OUI map (once) into the state cache.
fn load_oui(state: &AppState) -> Option<Arc<HashMap<String, String>>> {
    if let Some(hit) = state.lan.oui.lock().ok().and_then(|g| g.clone()) {
        return Some(hit);
    }
    let bytes = std::fs::read(oui_path()).ok()?;
    let rows: Vec<(String, String)> = serde_json::from_slice(&bytes).ok()?;
    let map = Arc::new(vendor::build_table(rows));
    if let Ok(mut guard) = state.lan.oui.lock() {
        *guard = Some(map.clone());
    }
    Some(map)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OuiStatus {
    pub downloaded: bool,
    pub size_bytes: Option<u64>,
    pub entries: Option<usize>,
}

#[tauri::command]
pub fn oui_status(state: State<AppState>) -> OuiStatus {
    let mut s = oui_status_inner();
    if s.downloaded {
        if let Some(map) = load_oui(state.inner()) {
            s.entries = Some(map.len());
        }
    }
    s
}

/// One downloadable vendor-database source: URL + its line-format parser.
type OuiSource<'a> = (&'a str, fn(&str) -> Vec<(String, String)>);

/// Download + parse a vendor database (IEEE canonical first, Wireshark
/// fallback). Blocking network I/O, like the geo database download.
#[tauri::command]
pub fn oui_download(state: State<AppState>) -> Result<OuiStatus, String> {
    let mut last_err = String::from("no source succeeded");
    let sources: [OuiSource<'_>; 2] = [
        (OUI_URL, vendor::parse_oui_txt),
        (OUI_FALLBACK_URL, vendor::parse_manuf),
    ];
    for (url, parse) in sources {
        match download_oui_from(url, parse) {
            Ok(rows) => {
                let path = oui_path();
                std::fs::write(&path, serde_json::to_vec(&rows).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("write oui db: {e}"))?;
                if let Ok(mut guard) = state.lan.oui.lock() {
                    *guard = Some(Arc::new(vendor::build_table(rows)));
                }
                let mut s = oui_status_inner();
                if let Some(map) = state.lan.oui.lock().ok().and_then(|g| g.clone()) {
                    s.entries = Some(map.len());
                }
                return Ok(s);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn download_oui_from(
    url: &str,
    parse: fn(&str) -> Vec<(String, String)>,
) -> Result<Vec<(String, String)>, String> {
    let resp = ureq::get(url).call().map_err(|e| e.to_string())?;
    if resp.status() != 200 {
        return Err(format!("{url}: HTTP {}", resp.status()));
    }
    let mut text = String::new();
    resp.into_reader()
        .take(32 * 1024 * 1024)
        .read_to_string(&mut text)
        .map_err(|e| format!("read {url}: {e}"))?;
    let rows = parse(&text);
    if rows.len() < 1_000 {
        // A truncated or reformat-failed download is worse than none.
        return Err(format!(
            "{url}: suspiciously small OUI parse ({})",
            rows.len()
        ));
    }
    Ok(rows)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThingsStatus {
    pub enabled: bool,
    pub interval_min: u32,
    pub scanning: bool,
    pub last_scan: Option<ScanMeta>,
}

#[tauri::command]
pub fn things_status(state: State<AppState>) -> ThingsStatus {
    let (enabled, interval_min) = state
        .settings
        .read()
        .map(|s| (s.lan.enabled, s.lan.scan_interval_min))
        .unwrap_or((false, 10));
    ThingsStatus {
        enabled,
        interval_min,
        scanning: state.lan.scanning.load(Ordering::Relaxed),
        last_scan: state.lan.last_scan.lock().ok().and_then(|g| g.clone()),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThingsList {
    pub devices: Vec<LanDevice>,
    pub scanning: bool,
    pub last_scan: Option<ScanMeta>,
    pub vendor_db: bool,
}

/// Persisted devices, enriched with vendor names the store may not have yet.
#[tauri::command]
pub fn things_list(state: State<AppState>) -> ThingsList {
    let devices = state
        .store
        .lock()
        .ok()
        .map(|guard| guard.lan_all().unwrap_or_default())
        .unwrap_or_default();
    let oui = load_oui(state.inner());
    let devices = enrich(state.inner(), devices, oui.as_deref());
    ThingsList {
        devices,
        scanning: state.lan.scanning.load(Ordering::Relaxed),
        last_scan: state.lan.last_scan.lock().ok().and_then(|g| g.clone()),
        vendor_db: oui.is_some(),
    }
}

/// Fill missing vendor names from the hot OUI map.
fn enrich(
    state: &AppState,
    devices: Vec<LanDevice>,
    oui: Option<&HashMap<String, String>>,
) -> Vec<LanDevice> {
    let Some(oui) = oui else { return devices };
    let mut d = devices;
    let needs = d.iter().any(|x| x.vendor.is_none());
    if !needs {
        return d;
    }
    // The store keeps first-seen stable; fill vendors in memory for display
    // and persist the enriched rows so they survive restarts.
    let store = state.store.clone();
    if let Ok(guard) = store.lock() {
        for dev in &mut d {
            if dev.vendor.is_none() {
                dev.vendor = vendor::lookup(&dev.mac, Some(oui));
                let _ = guard.lan_upsert(dev);
            }
        }
    }
    d
}

/// Run one scan now (the Rescan button). Returns the refreshed list.
#[tauri::command]
pub async fn things_scan_now(
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<ThingsList, String> {
    run_scan(&state, &app).await?;
    Ok(things_list(state.clone()))
}

/// One full discovery pass: collect, persist, alert on new MACs.
pub(crate) async fn run_scan(
    state: &State<'_, AppState>,
    app: &AppHandle,
) -> Result<ScanMeta, String> {
    if state
        .lan
        .scanning
        .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return Err("scan already in progress".into());
    }
    // mDNS/SSDP probes overlap the ARP sweep (both take ~3 s on their own).
    let fingerprinting = state
        .settings
        .read()
        .map(|s| s.lan.fingerprinting)
        .unwrap_or(true);
    let fp_handle = if fingerprinting {
        Some(std::thread::spawn(dc_collect::fingerprint::probe))
    } else {
        None
    };
    let result = tauri::async_runtime::spawn_blocking(collect::scan)
        .await
        .map_err(|e| e.to_string())?;
    // The probe finished alongside the sweep — collect its ip→name map.
    store_fingerprints(state, fp_handle);

    let alerts_enabled = state
        .settings
        .read()
        .map(|s| s.lan.alert_new_devices)
        .unwrap_or(true);
    let now = now_ms();
    let known: std::collections::HashSet<String> = state
        .store
        .lock()
        .map(|guard| guard.lan_macs().unwrap_or_default().into_iter().collect())
        .unwrap_or_default();
    let baseline = known.is_empty();
    let oui = load_oui(state.inner());

    // mDNS/SSDP fingerprint names by IP (probes already ran during the ARP
    // sweep window when enabled — see the overlapped spawn below).
    let fingerprints: HashMap<String, String> = state
        .lan
        .last_fingerprints
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default();

    let mut devices: Vec<LanDevice> = Vec::new();
    let mut new_events: Vec<AlertEvent> = Vec::new();
    let mut upsert_error: Option<String> = None;
    for entry in &result.entries {
        let Some(mac) = &entry.mac else { continue };
        let is_local = result.local_macs.iter().any(|m| m == mac);
        let is_gateway = result.gateway_ips.iter().any(|g| g == &entry.ip);
        let dev = LanDevice {
            mac: mac.clone(),
            ips: vec![entry.ip.clone()],
            hostname: entry.hostname.clone(),
            vendor: vendor::lookup(mac, oui.as_deref()),
            fingerprint: fingerprints.get(&entry.ip).cloned(),
            first_seen_ms: now,
            last_seen_ms: now,
            is_local,
            is_gateway,
        };
        let upsert = state.store.lock().ok().and_then(|guard| {
            let r = guard.lan_upsert(&dev);
            if let Err(e) = &r {
                if upsert_error.is_none() {
                    upsert_error = Some(format!("lan_upsert: {e}"));
                }
            }
            r.ok()
        });
        let is_new = upsert.unwrap_or(false);
        if is_new && !baseline && !is_local && alerts_enabled {
            let name = dev
                .hostname
                .clone()
                .or_else(|| dev.vendor.clone())
                .unwrap_or_else(|| format!("device {mac}"));
            new_events.push(AlertEvent {
                id: 0,
                timestamp_ms: now,
                kind: AlertKind::NewDevice,
                severity: Severity::Warning,
                title: "New device on the network".into(),
                message: format!("{} joined the LAN with IP {}.", name, entry.ip),
                acknowledged: false,
                app_path: None,
            });
        }
        devices.push(dev);
    }

    // New-device alerts go through the same persist + emit + toast path as
    // sampler alerts.
    for ev in new_events {
        let ev = persist_event(app, state.store.clone(), ev).await;
        let _ = app.emit("alert", &ev);
        toast(app, &ev);
    }

    // ARP-spoofing watch: a default-gateway IP that starts resolving to a
    // different MAC between scans means someone is answering ARP for the
    // router (or the router hardware genuinely changed — the alert says
    // which, so the user can judge). First scan adopts silently.
    {
        let current: HashMap<String, String> = result
            .entries
            .iter()
            .filter_map(|e| {
                let mac = e.mac.as_ref()?;
                result
                    .gateway_ips
                    .iter()
                    .any(|g| g == &e.ip)
                    .then(|| (e.ip.clone(), mac.clone()))
            })
            .collect();
        let alerts_enabled = state
            .settings
            .read()
            .map(|s| s.lan.alert_arp_spoofing)
            .unwrap_or(true);
        let mut spoof_events: Vec<AlertEvent> = Vec::new();
        if let Ok(mut known) = state.lan.gateways.lock() {
            if let Some(prev) = known.as_ref() {
                for (ip, mac) in &current {
                    if let Some(old_mac) = prev.get(ip) {
                        if old_mac != mac && alerts_enabled {
                            spoof_events.push(AlertEvent {
                                id: 0,
                                timestamp_ms: now,
                                kind: AlertKind::ArpSpoof,
                                severity: Severity::Critical,
                                title: "Possible ARP spoofing".into(),
                                message: format!(
                                    "The gateway {ip} changed MAC address from {old_mac} to {mac}. If you did not replace your router, someone on this network may be intercepting traffic."
                                ),
                                acknowledged: false,
                                app_path: None,
                            });
                        }
                    }
                }
                // Adopt the newest map either way so each change alerts once.
                if !current.is_empty() {
                    *known = Some(current);
                }
            } else if !current.is_empty() {
                *known = Some(current);
            }
        }
        for ev in spoof_events {
            let ev = persist_event(app, state.store.clone(), ev).await;
            let _ = app.emit("alert", &ev);
            toast(app, &ev);
        }
    }

    let meta = ScanMeta {
        at_ms: now,
        duration_ms: result.duration_ms,
        subnet: result.subnet.clone(),
        swept: result.swept,
        device_count: devices.len(),
        error: result.error.clone().or(upsert_error),
    };
    if let Ok(mut guard) = state.lan.last_scan.lock() {
        *guard = Some(meta.clone());
    }
    state.lan.scanning.store(false, Ordering::Relaxed);
    Ok(meta)
}

/// Join the fingerprint probe handle and cache the ip→name map for the next
/// device pass (called right after the scan's device loop).
fn store_fingerprints(
    state: &State<'_, AppState>,
    handle: Option<std::thread::JoinHandle<Vec<dc_collect::fingerprint::Fingerprint>>>,
) {
    let Some(handle) = handle else {
        return;
    };
    let found = handle.join().unwrap_or_default();
    let map: HashMap<String, String> = found.into_iter().map(|f| (f.ip, f.name)).collect();
    if let Ok(mut guard) = state.lan.last_fingerprints.lock() {
        *guard = Some(map);
    }
}

/// Background scanner: honors settings (enabled + interval) and explicit
/// scan-now requests from the UI.
pub fn spawn_scanner(app: AppHandle) {
    std::thread::Builder::new()
        .name("lan-scanner".into())
        .spawn(move || {
            std::thread::sleep(Duration::from_millis(FIRST_SCAN_DELAY_MS));
            let mut next_due_ms = now_ms();
            loop {
                let (enabled, interval_min) = {
                    let st = app.state::<AppState>();
                    st.settings
                        .read()
                        .map(|s| (s.lan.enabled, s.lan.scan_interval_min))
                        .unwrap_or((false, 10))
                };
                let requested = {
                    let st = app.state::<AppState>();
                    st.lan.wake.swap(false, Ordering::Relaxed)
                };
                if enabled && (requested || now_ms() >= next_due_ms) {
                    if !requested {
                        next_due_ms = now_ms() + (interval_min as i64) * 60_000;
                    } else {
                        // An explicit rescan re-arms the schedule from now.
                        next_due_ms = now_ms() + (interval_min as i64) * 60_000;
                    }
                    let st = app.state::<AppState>();
                    if let Ok(meta) = tauri::async_runtime::block_on(run_scan(&st, &app)) {
                        tracing::info!(
                            subnet = meta.subnet.as_deref().unwrap_or(""),
                            devices = meta.device_count,
                            ms = meta.duration_ms,
                            "lan scan finished"
                        );
                    }
                }
                std::thread::sleep(Duration::from_millis(TICK_MS));
            }
        })
        .expect("spawn lan scanner");
}
