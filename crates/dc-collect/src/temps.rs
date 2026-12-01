//! Temperature collector: WMI thermal zones (where firmware exposes them),
//! cached for 30 s between queries. NVIDIA GPU temps come via NVML in
//! `gpu.rs` and are merged in the sampler.

use dc_core::TempSample;
use serde::Deserialize;

#[derive(Deserialize, Debug)]
#[allow(non_snake_case)]
struct ThermalZone {
    #[serde(rename = "InstanceName")]
    instance_name: String,
    #[serde(rename = "CurrentTemperature")]
    current_temperature: Option<u32>,
}

pub struct TempCollector {
    last: Vec<TempSample>,
    last_refresh_ms: i64,
}

impl TempCollector {
    pub fn new() -> Self {
        Self {
            last: Vec::new(),
            last_refresh_ms: 0,
        }
    }

    pub async fn sample(&mut self, now_ms: i64) -> Vec<TempSample> {
        if now_ms - self.last_refresh_ms >= 30_000 {
            self.last_refresh_ms = now_ms;
            if let Ok(samples) = tokio::task::spawn_blocking(query_wmi).await {
                self.last = samples;
            }
        }
        self.last.clone()
    }
}

impl Default for TempCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn query_wmi() -> Vec<TempSample> {
    #[cfg(windows)]
    {
        let com = match wmi::COMLibrary::new() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let con = match wmi::WMIConnection::new(com) {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let zones: Vec<ThermalZone> = match con
            .raw_query("SELECT InstanceName, CurrentTemperature FROM MSAcpi_ThermalZoneTemperature")
        {
            Ok(z) => z,
            Err(_) => return Vec::new(),
        };
        zones
            .iter()
            .filter_map(|z| {
                let tenths_kelvin = z.current_temperature?;
                let celsius = tenths_kelvin as f32 / 10.0 - 273.15;
                if !(-20.0..=150.0).contains(&celsius) {
                    return None;
                }
                let label = z
                    .instance_name
                    .rsplit(['\\'])
                    .next()
                    .unwrap_or(&z.instance_name)
                    .to_string();
                Some(TempSample {
                    label,
                    celsius,
                    source: "wmi".into(),
                })
            })
            .collect()
    }
    #[cfg(not(windows))]
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wmi_query_degrades_to_empty() {
        let samples = query_wmi();
        // Either real thermal zones or an empty list; must not panic.
        for s in &samples {
            assert!((-20.0..=150.0).contains(&s.celsius));
        }
    }

    #[tokio::test]
    async fn collector_caches_between_refreshes() {
        let mut c = TempCollector::new();
        let a = c.sample(0).await;
        let b = c.sample(1).await; // 1 ms later → cached
        assert_eq!(a.len(), b.len());
    }
}
