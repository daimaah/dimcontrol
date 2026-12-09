use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertKind {
    NewConnection,
    StartupChange,
    HostsFileChange,
    Temperature,
    Resource,
    /// An executable ran that was never seen before on this machine.
    FirstRun,
    /// A MAC address never seen before appeared on the LAN.
    NewDevice,
    /// Sustained high transfer rate or daily data quota reached.
    Bandwidth,
    /// Firewall rule changed, or a blocked app attempted to connect.
    Firewall,
    /// An application's file version changed (update detected).
    AppVersionChange,
    /// System-wide proxy configuration changed.
    ProxyChange,
    /// Adapter DNS server configuration changed.
    DnsChange,
    /// An established Remote Desktop session was observed.
    Rdp,
    /// The default gateway's MAC address changed — possible ARP spoofing.
    ArpSpoof,
    /// The machine-wide data plan quota was reached for the period.
    DataPlan,
    /// A VirusTotal lookup flagged an executable (opt-in, hash-only).
    VirusTotal,
    /// Firewall ask-mode: a brand-new app started using the network and is
    /// neither blocked nor explicitly allowed — the user decides.
    AskBlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertEvent {
    /// 0 until persisted; the store assigns real ids.
    pub id: u64,
    pub timestamp_ms: i64,
    pub kind: AlertKind,
    pub severity: Severity,
    pub title: String,
    pub message: String,
    pub acknowledged: bool,
    /// Executable path the alert is about, when there is one — lets the UI
    /// offer one-click actions (e.g. "whitelist this startup item").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<String>,
}
