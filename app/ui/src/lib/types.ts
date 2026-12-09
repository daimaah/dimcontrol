// Mirrors dc-core serde types (camelCase).

export type Proto = "tcp" | "udp";

export type PriorityClass =
  | "idle"
  | "below-normal"
  | "normal"
  | "above-normal"
  | "high"
  | "realtime";

export const PRIORITY_CLASSES: { value: PriorityClass; label: string }[] = [
  { value: "idle", label: "Idle" },
  { value: "below-normal", label: "Below normal" },
  { value: "normal", label: "Normal" },
  { value: "above-normal", label: "Above normal" },
  { value: "high", label: "High" },
  { value: "realtime", label: "Realtime" },
];

export interface NetConnection {
  proto: Proto;
  local: string;
  remote: string | null;
  state: string | null;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  path: string | null;
  cpuUsage: number;
  memoryBytes: number;
  diskReadBps: number;
  diskWriteBps: number;
  /** Estimated network bytes/sec (IO-counter deltas; 0 until second tick). */
  netBps: number;
  /** Omitted on the wire when the process owns no sockets. */
  connections?: NetConnection[];
  priorityClass: PriorityClass | null;
  /** Authenticode status of the executable: valid / unsigned / untrusted. */
  signature: string | null;
  /** CompanyName from the executable's version resource. */
  publisher: string | null;
}

export interface PriorityRule {
  appPath: string;
  priority: PriorityClass;
  updatedMs: number;
}

export interface CpuInfo {
  usage: number;
  perCore: number[];
  freqMhz: number[];
  brand: string;
  logicalCores: number;
}

export interface MemoryInfo {
  totalBytes: number;
  usedBytes: number;
  availableBytes: number;
  commitTotalBytes: number;
  commitLimitBytes: number;
}

export interface GpuInfo {
  index: number;
  name: string;
  utilization: number | null;
  memoryUsedBytes: number | null;
  memoryTotalBytes: number | null;
  temperatureC: number | null;
  source: string;
}

export interface DiskInfo {
  mount: string;
  totalBytes: number;
  freeBytes: number;
  kind: string;
}

export interface IoInfo {
  readBps: number;
  writeBps: number;
  activityPct: number;
}

export interface NetInfo {
  rxBps: number;
  txBps: number;
}

export interface BatteryInfo {
  present: boolean;
  percent: number | null;
  charging: boolean;
  acOnline: boolean;
  secsRemaining: number | null;
}

export interface TempSample {
  label: string;
  celsius: number;
  source: string;
}

export interface Snapshot {
  timestampMs: number;
  uptimeSecs: number;
  cpu: CpuInfo;
  memory: MemoryInfo;
  gpus: GpuInfo[];
  disks: DiskInfo[];
  io: IoInfo;
  net: NetInfo;
  battery: BatteryInfo;
  temps: TempSample[];
}

export interface Tick {
  snapshot: Snapshot;
  processes: ProcessInfo[];
  generation: number;
  paused: boolean;
}

export type AlertKind =
  | "new-connection"
  | "startup-change"
  | "hosts-file-change"
  | "temperature"
  | "resource"
  | "first-run"
  | "new-device"
  | "bandwidth"
  | "firewall"
  | "app-version-change"
  | "proxy-change"
  | "dns-change"
  | "rdp"
  | "arp-spoof"
  | "data-plan"
  | "virustotal"
  | "ask-block";

export type Severity = "info" | "warning" | "critical";

export interface AlertEvent {
  id: number;
  timestampMs: number;
  kind: AlertKind;
  severity: Severity;
  title: string;
  message: string;
  acknowledged: boolean;
  /** Present on startup alerts and connection alerts (may be null). */
  appPath?: string | null;
}

export type MetricUnit = "percent" | "bytes" | "bytespersec" | "celsius";

export interface MetricDef {
  key: string;
  label: string;
  unit: MetricUnit;
}

export interface Point {
  tMs: number;
  value: number;
}

export interface SeriesResponse {
  points: Point[];
  stepSecs: number;
}

export interface AlertSettings {
  newConnections: boolean;
  startupChanges: boolean;
  hostsFileChanges: boolean;
  firstRuns: boolean;
  temperatureThresholdC: number;
  cpuThresholdPct: number;
  memoryThresholdPct: number;
  sustainedSecs: number;
  /** Sustained per-app transfer rate alert (IO-counter estimate). */
  bandwidthHogEnabled: boolean;
  hogRateBps: number;
  hogSustainedSecs: number;
  /** Per-app estimated bytes per UTC day; 0 disables. */
  dailyQuotaBytes: number;
  /** Application version-change monitor. */
  versionChanges: boolean;
  /** System proxy configuration monitor. */
  proxyChanges: boolean;
  /** Adapter DNS server monitor. */
  dnsChanges: boolean;
  /** Inbound Remote Desktop session detection. */
  rdpDetection: boolean;
  /** Mirror every alert into the Windows Event Log (Application). */
  welExport: boolean;
  /** Ask to allow/block when a brand-new app uses the network. */
  askMode: boolean;
}

export interface Settings {
  sampleIntervalMs: number;
  historyRetentionDays: number;
  startMinimized: boolean;
  closeToTray: boolean;
  launchOnStartup: boolean;
  alerts: AlertSettings;
  lan: LanSettings;
  dataPlan: DataPlanSettings;
  virustotal: VtSettings;
}

export interface LanSettings {
  /** Periodic ARP scans of the local subnet. */
  enabled: boolean;
  scanIntervalMin: number;
  alertNewDevices: boolean;
  /** Alert when a gateway IP starts resolving to a different MAC. */
  alertArpSpoofing: boolean;
  /** mDNS/SSDP friendly-name probes of the local network. */
  fingerprinting: boolean;
}

export interface WhitelistEntry {
  appPath: string;
  addedMs: number;
}

export interface FirewallRule {
  appPath: string;
  blocked: boolean;
  updatedMs: number;
  /** Epoch ms the executable was last seen running (0 = never tracked). */
  lastActiveMs: number;
}

export interface VtVerdict {
  verdict: "clean" | "suspicious" | "malicious" | "unknown" | string;
  positives: number;
  total: number;
}

export interface FirewallActivity {
  appPath: string;
  blocked: boolean;
  /** Last 60 per-minute traffic estimates, oldest first. */
  sparkline: number[];
  inCount: number;
  outCount: number;
  status: "active" | "idle" | "uninstalled";
  verdict: VtVerdict | null;
}

export interface VtStatus {
  keySet: boolean;
  autoScan: boolean;
  cached: number;
}

export type DataPlanPeriod = "day" | "week" | "month";

export interface DataPlanSettings {
  quotaBytes: number;
  period: DataPlanPeriod;
  excludeLan: boolean;
}

export interface VtSettings {
  apiKey: string;
  autoScan: boolean;
}

export interface FirewallStatus {
  rules: FirewallRule[];
  activeBlocked: string[];
  statusUpdatedMs: number | null;
  helperFound: boolean;
}

export interface TrafficStatus {
  active: boolean;
  helperFound: boolean;
  sessionStartMs: number | null;
  updatedMs: number | null;
  pidCount: number | null;
}

export interface UsageHost {
  host: string;
  sent: number;
  recv: number;
}

export interface UsageApp {
  name: string;
  path: string;
  sent: number;
  recv: number;
  hosts: UsageHost[];
}

export interface UsageResponse {
  active: boolean;
  sessionStartMs: number | null;
  updatedMs: number | null;
  apps: UsageApp[];
}

export interface MapHost {
  ip: string;
  sent: number;
  recv: number;
}

export interface MapCountry {
  iso2: string;
  sent: number;
  recv: number;
  hostCount: number;
  hosts: MapHost[];
}

export interface MapTrafficResponse {
  active: boolean;
  sessionRegistered: boolean | null;
  geoReady: boolean;
  countries: MapCountry[];
  unresolved: number;
}

export interface LanDevice {
  mac: string;
  ips: string[];
  hostname: string | null;
  vendor: string | null;
  /** mDNS/SSDP friendly name (e.g. "Living Room TV") when discovered. */
  fingerprint?: string | null;
  firstSeenMs: number;
  lastSeenMs: number;
  isLocal: boolean;
  isGateway: boolean;
}

export interface LanScanMeta {
  atMs: number;
  durationMs: number;
  subnet: string | null;
  swept: number;
  deviceCount: number;
  error: string | null;
}

export interface ThingsStatus {
  enabled: boolean;
  intervalMin: number;
  scanning: boolean;
  lastScan: LanScanMeta | null;
}

export interface ThingsList {
  devices: LanDevice[];
  scanning: boolean;
  lastScan: LanScanMeta | null;
  vendorDb: boolean;
}

export interface OuiStatus {
  downloaded: boolean;
  sizeBytes: number | null;
  entries: number | null;
}

export interface TrafficAppTotal {
  app: string;
  bytes: number;
}

export type TrafficSource = "estimate" | "exact";

export interface TrafficHistoryResponse {
  /** Estimate source: aggregated transfer rate (B/s per bucket). */
  series: SeriesResponse;
  /** Exact source: LAN-side rate series. */
  lan?: SeriesResponse | null;
  /** Exact source: WAN-side rate series. */
  wan?: SeriesResponse | null;
  apps: TrafficAppTotal[];
  stepSecs: number;
}

export interface AwayDigest {
  sinceMs: number;
  total: number;
  /** Kebab-case alert kind → count, largest first. */
  byKind: [string, number][];
}
