use serde::{Deserialize, Serialize};

/// Unit a metric is measured in; drives chart formatting in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetricUnit {
    Percent,
    Bytes,
    BytesPerSec,
    Celsius,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricDef {
    pub key: &'static str,
    pub label: &'static str,
    pub unit: MetricUnit,
}

const fn def(key: &'static str, label: &'static str, unit: MetricUnit) -> MetricDef {
    MetricDef { key, label, unit }
}

/// Fixed catalog of system metrics. GPU and temperature metrics are dynamic
/// (`gpu.{index}.{util|mem|temp}`, `temp.{label}`) — see [`gpu_key`]/[`temp_key`].
pub const METRICS: &[MetricDef] = &[
    def("cpu.usage", "CPU usage", MetricUnit::Percent),
    def("mem.used", "Memory used", MetricUnit::Bytes),
    def("mem.available", "Memory available", MetricUnit::Bytes),
    def("mem.commit", "Commit charge", MetricUnit::Bytes),
    def("io.read", "Disk read rate", MetricUnit::BytesPerSec),
    def("io.write", "Disk write rate", MetricUnit::BytesPerSec),
    def("net.rx", "Network down", MetricUnit::BytesPerSec),
    def("net.tx", "Network up", MetricUnit::BytesPerSec),
    def("battery.percent", "Battery charge", MetricUnit::Percent),
];

pub fn metric_def(key: &str) -> Option<&'static MetricDef> {
    METRICS.iter().find(|m| m.key == key)
}

pub fn gpu_key(index: u32, suffix: &str) -> String {
    format!("gpu.{index}.{suffix}")
}

pub fn temp_key(label: &str) -> String {
    format!("temp.{label}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_static_defs() {
        assert_eq!(metric_def("cpu.usage").unwrap().unit, MetricUnit::Percent);
        assert!(metric_def("nope.nope").is_none());
    }

    #[test]
    fn dynamic_keys_format() {
        assert_eq!(gpu_key(0, "util"), "gpu.0.util");
        assert_eq!(temp_key("CPU"), "temp.CPU");
    }
}
