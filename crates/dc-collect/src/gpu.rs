//! GPU collector: NVML for NVIDIA, PDH GPU-engine counters + DXGI adapter
//! names as the vendor-agnostic fallback.

use dc_core::GpuInfo;

pub struct GpuCollector {
    nvml: Option<nvml_wrapper::Nvml>,
    /// (name, dedicated video memory) from DXGI, best-effort.
    adapters: Vec<(String, u64)>,
}

impl GpuCollector {
    pub fn new() -> Self {
        let nvml = nvml_wrapper::Nvml::init().ok();
        Self {
            nvml,
            adapters: enumerate_adapters(),
        }
    }

    /// `pdh_gpu` carries the aggregated GPU-engine counters when available.
    pub fn collect(&mut self, pdh_gpu: Option<(Option<f64>, Option<f64>)>) -> Vec<GpuInfo> {
        let mut out = Vec::new();
        if let Some(nvml) = &self.nvml {
            if let Ok(count) = nvml.device_count() {
                for i in 0..count {
                    if let Ok(dev) = nvml.device_by_index(i) {
                        let name = dev.name().unwrap_or_else(|_| format!("NVIDIA GPU {i}"));
                        let mem = dev.memory_info().ok();
                        let util = dev.utilization_rates().ok().map(|u| u.gpu as f32);
                        let temp = dev
                            .temperature(
                                nvml_wrapper::enum_wrappers::device::TemperatureSensor::Gpu,
                            )
                            .ok()
                            .map(|t| t as f32);
                        out.push(GpuInfo {
                            index: i,
                            name,
                            utilization: util,
                            memory_used_bytes: mem.as_ref().map(|m| m.used),
                            memory_total_bytes: mem.as_ref().map(|m| m.total),
                            temperature_c: temp,
                            source: "nvml".into(),
                        });
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }

        // Fallback: a single aggregated entry from PDH/DXGI.
        let (util, mem) = pdh_gpu.unwrap_or((None, None));
        let adapter = self.adapters.first().cloned();
        let has_activity = util.is_some_and(|u| u > 0.0) || mem.is_some_and(|m| m > 0.0);
        if let Some((name, total)) = adapter {
            if has_activity {
                out.push(GpuInfo {
                    index: 0,
                    name,
                    utilization: util.map(|u| u as f32),
                    memory_used_bytes: mem.map(|m| m as u64),
                    memory_total_bytes: (total > 0).then_some(total),
                    temperature_c: None,
                    source: "pdh".into(),
                });
            } else if total > 0 {
                // At minimum we can name the adapter and show its VRAM size.
                out.push(GpuInfo {
                    index: 0,
                    name,
                    utilization: None,
                    memory_used_bytes: None,
                    memory_total_bytes: Some(total),
                    temperature_c: None,
                    source: "dxgi".into(),
                });
            }
        }
        out
    }
}

impl Default for GpuCollector {
    fn default() -> Self {
        Self::new()
    }
}

/// Enumerate display adapters via DXGI (name + dedicated VRAM).
fn enumerate_adapters() -> Vec<(String, u64)> {
    #[cfg(windows)]
    {
        use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory1};
        let mut out = Vec::new();
        unsafe {
            let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() else {
                return out;
            };
            let mut index = 0u32;
            while let Ok(adapter) = factory.EnumAdapters1(index) {
                if let Ok(desc) = adapter.GetDesc1() {
                    let name = String::from_utf16_lossy(&desc.Description);
                    out.push((
                        name.trim_end_matches('\0').trim().to_string(),
                        desc.DedicatedVideoMemory as u64,
                    ));
                }
                index += 1;
            }
        }
        out
    }
    #[cfg(not(windows))]
    Vec::new()
}

#[cfg(test)]
mod tests {
    #[test]
    fn collector_constructs_and_collects_something() {
        let mut g = super::GpuCollector::new();
        let gpus = g.collect(None);
        // No assertions: machines may have no GPU telemetry; must not panic.
        let _ = gpus;
    }
}
