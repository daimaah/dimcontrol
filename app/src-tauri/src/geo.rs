//! GeoIP support for the world map: downloads the free DB-IP country-lite
//! database (CC BY 4.0, ~4 MB, opt-in once) into the app data dir and
//! resolves remote hosts to countries for the traffic map.

use crate::state::AppState;
use crate::traffic;
use serde::Serialize;
use std::net::IpAddr;
use std::path::PathBuf;
use tauri::State;

const DOWNLOAD_BASE: &str = "https://download.db-ip.com/free";

pub(crate) fn data_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(|d| std::path::PathBuf::from(d).join("app.dimcontrol.desktop"))
        .unwrap_or_default()
}

fn geo_dir() -> PathBuf {
    let dir = data_dir().join("geo");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn geo_db_path() -> PathBuf {
    geo_dir().join("dbip-country-lite.mmdb")
}

fn current_month() -> String {
    // YYYY-MM in UTC; enough for the free DB-IP monthly files.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = secs / 86_400;
    // Civil-from-days (Howard Hinnant's algorithm), UTC.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year}-{m:02}")
}

fn previous_month(ym: &str) -> Result<String, String> {
    let (y, m) = ym.split_once('-').ok_or_else(|| "bad month".to_string())?;
    let y: i64 = y.parse().map_err(|_| "bad year".to_string())?;
    let m: u32 = m.parse().map_err(|_| "bad month".to_string())?;
    let (y, m) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    Ok(format!("{y}-{m:02}"))
}

fn download_urls() -> Vec<String> {
    let this_month = current_month();
    let mut urls = vec![format!(
        "{DOWNLOAD_BASE}/dbip-country-lite-{this_month}.mmdb.gz"
    )];
    if let Ok(prev) = previous_month(&this_month) {
        urls.push(format!("{DOWNLOAD_BASE}/dbip-country-lite-{prev}.mmdb.gz"));
    }
    urls
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoStatus {
    pub downloaded: bool,
    pub size_bytes: Option<u64>,
}

#[tauri::command]
pub fn geo_status() -> GeoStatus {
    let path = geo_db_path();
    let meta = std::fs::metadata(&path).ok();
    GeoStatus {
        downloaded: meta.as_ref().map(|m| m.len() > 0).unwrap_or(false),
        size_bytes: meta.map(|m| m.len()),
    }
}

/// Downloads and gunzips the country database. Blocking network I/O — this
/// runs on Tauri's command thread pool and the UI shows progress.
#[tauri::command]
pub fn geo_download() -> Result<GeoStatus, String> {
    let gz_path = geo_dir().join("dbip-country-lite.mmdb.gz");
    let mut last_err = String::from("no download URL succeeded");
    for url in download_urls() {
        match download_to(&url, &gz_path) {
            Ok(()) => {
                last_err = String::new();
                break;
            }
            Err(e) => last_err = format!("{url}: {e}"),
        }
    }
    if !last_err.is_empty() {
        return Err(format!("download failed — {last_err}"));
    }

    // Gunzip in place: .gz -> mmdb.
    let db_path = geo_db_path();
    let gz = std::fs::read(&gz_path).map_err(|e| format!("read gz: {e}"))?;
    let mut decoder = flate2::read::GzDecoder::new(&gz[..]);
    let mut mmdb = Vec::new();
    std::io::Read::read_to_end(&mut decoder, &mut mmdb).map_err(|e| format!("gunzip: {e}"))?;
    std::fs::write(&db_path, &mmdb).map_err(|e| format!("write db: {e}"))?;
    let _ = std::fs::remove_file(&gz_path);

    Ok(geo_status())
}

fn download_to(url: &str, target: &std::path::Path) -> Result<(), String> {
    let resp = ureq::get(url).call().map_err(|e| e.to_string())?;
    if resp.status() != 200 {
        return Err(format!("HTTP {}", resp.status()));
    }
    let mut reader = resp.into_reader();
    let mut out = std::fs::File::create(target).map_err(|e| e.to_string())?;
    std::io::copy(&mut reader, &mut out).map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(serde::Deserialize, Debug)]
struct CountryRecord {
    #[serde(rename = "country")]
    country: Option<CountryIso>,
}

#[derive(serde::Deserialize, Debug)]
struct CountryIso {
    #[serde(rename = "iso_code")]
    iso_code: Option<String>,
}

fn country_for(reader: &maxminddb::Reader<Vec<u8>>, ip: &str) -> Option<String> {
    let ip: IpAddr = ip.parse().ok()?;
    let record: CountryRecord = reader.lookup(ip).ok()?;
    record.country?.iso_code
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MapHost {
    pub ip: String,
    pub sent: u64,
    pub recv: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MapCountry {
    pub iso2: String,
    pub sent: u64,
    pub recv: u64,
    pub host_count: usize,
    pub hosts: Vec<MapHost>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MapTraffic {
    pub active: bool,
    pub session_registered: Option<bool>,
    pub geo_ready: bool,
    pub countries: Vec<MapCountry>,
    pub unresolved: u64,
}

/// Aggregates the traffic session's per-host bytes per country.
#[tauri::command]
pub fn map_traffic(_state: State<AppState>) -> MapTraffic {
    let geo_ready = geo_status().downloaded;
    let empty = MapTraffic {
        active: false,
        session_registered: None,
        geo_ready,
        countries: Vec::new(),
        unresolved: 0,
    };
    let Some(snapshot) = traffic::read_snapshot() else {
        return empty;
    };
    let active = (0..15_000).contains(&(now_ms() - snapshot.updated_ms));
    if snapshot.processes.is_empty() || !geo_ready {
        return MapTraffic { active, ..empty };
    }

    let Ok(reader) = maxminddb::Reader::open_readfile(geo_db_path()) else {
        return empty;
    };

    // Aggregate host -> [sent, recv] across all pids first.
    let mut hosts: std::collections::HashMap<String, [u64; 2]> = std::collections::HashMap::new();
    for t in snapshot.processes.values() {
        for (ip, [sent, recv]) in &t.hosts {
            let slot = hosts.entry(ip.clone()).or_insert([0u64; 2]);
            slot[0] += sent;
            slot[1] += recv;
        }
    }

    let mut countries: std::collections::HashMap<String, MapCountry> =
        std::collections::HashMap::new();
    let mut unresolved = 0u64;
    for (ip, [sent, recv]) in hosts {
        let Some(iso2) = country_for(&reader, &ip) else {
            unresolved += sent + recv;
            continue;
        };
        let entry = countries.entry(iso2.clone()).or_insert_with(|| MapCountry {
            iso2,
            sent: 0,
            recv: 0,
            host_count: 0,
            hosts: Vec::new(),
        });
        entry.sent += sent;
        entry.recv += recv;
        entry.host_count += 1;
        entry.hosts.push(MapHost { ip, sent, recv });
    }

    let mut list: Vec<MapCountry> = countries.into_values().collect();
    for c in &mut list {
        c.hosts.sort_by_key(|h| std::cmp::Reverse(h.sent + h.recv));
        c.hosts.truncate(16);
    }
    list.sort_by_key(|c| std::cmp::Reverse(c.sent + c.recv));

    MapTraffic {
        active,
        session_registered: traffic::read_session_registered(),
        geo_ready,
        countries: list,
        unresolved,
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
