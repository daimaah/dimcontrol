// Browser mock backend: lets the UI run standalone (npm run dev in a plain
// browser, Playwright screenshots) without the Tauri shell.

import type {
  AlertEvent,
  FirewallStatus,
  MetricDef,
  OuiStatus,
  PriorityClass,
  PriorityRule,
  ProcessInfo,
  SeriesResponse,
  Settings,
  Snapshot,
  ThingsList,
  ThingsStatus,
  TrafficHistoryResponse,
  WhitelistEntry,
} from "./types";

const rand = (min: number, max: number) => min + Math.random() * (max - min);

const mockSettings: Settings = {
  sampleIntervalMs: 1000,
  historyRetentionDays: 30,
  startMinimized: false,
  closeToTray: true,
  launchOnStartup: false,
  alerts: {
    newConnections: true,
    startupChanges: true,
    hostsFileChanges: true,
    firstRuns: true,
    temperatureThresholdC: 85,
    cpuThresholdPct: 0,
    memoryThresholdPct: 0,
    sustainedSecs: 60,
    bandwidthHogEnabled: true,
    hogRateBps: 10_000_000,
    hogSustainedSecs: 30,
    dailyQuotaBytes: 0,
    versionChanges: true,
    proxyChanges: true,
    dnsChanges: true,
    rdpDetection: true,
    welExport: false,
    askMode: false,
  },
  lan: {
    enabled: true,
    scanIntervalMin: 10,
    alertNewDevices: true,
    alertArpSpoofing: true,
    fingerprinting: true,
  },
  dataPlan: {
    quotaBytes: 0,
    period: "month",
    excludeLan: false,
  },
  virustotal: {
    apiKey: "",
    autoScan: true,
  },
};

const mockMetrics: MetricDef[] = [
  { key: "cpu.usage", label: "CPU usage", unit: "percent" },
  { key: "mem.used", label: "Memory used", unit: "bytes" },
  { key: "mem.available", label: "Memory available", unit: "bytes" },
  { key: "mem.commit", label: "Commit charge", unit: "bytes" },
  { key: "io.read", label: "Disk read rate", unit: "bytespersec" },
  { key: "io.write", label: "Disk write rate", unit: "bytespersec" },
  { key: "net.rx", label: "Network down", unit: "bytespersec" },
  { key: "net.tx", label: "Network up", unit: "bytespersec" },
  { key: "gpu.0.util", label: "GPU 0 utilization", unit: "percent" },
  { key: "gpu.0.mem", label: "GPU 0 memory used", unit: "bytes" },
  { key: "temp.CPU", label: "Temperature CPU", unit: "celsius" },
  { key: "battery.percent", label: "Battery charge", unit: "percent" },
];

const processNames: [string, number, number][] = [
  ["chrome.exe", 8, 512],
  ["Code.exe", 4, 768],
  ["explorer.exe", 0.5, 128],
  ["discord.exe", 2, 350],
  ["svchost.exe", 0.3, 96],
  ["steam.exe", 1, 240],
  ["DimControl.exe", 0.4, 80],
  ["MsMpEng.exe", 1.5, 200],
];

const hosts = ["142.250.74.14", "20.42.65.90", "104.16.132.229", "13.107.42.14"];
const v6hosts = ["[2607:f8b0:4006:81a::200e]:443", "[20a11:9001:100::6]:443"];

const publishers: [string, string | null][] = [
  ["chrome.exe", "Google LLC"],
  ["Code.exe", "Microsoft Corporation"],
  ["explorer.exe", "Microsoft Corporation"],
  ["discord.exe", "Discord Inc."],
  ["svchost.exe", "Microsoft Corporation"],
  ["steam.exe", "Valve Corporation"],
  ["DimControl.exe", null], // unsigned dev build
  ["MsMpEng.exe", "Microsoft Corporation"],
];

const signatures: (string | null)[] = [
  "valid",
  "valid",
  "valid",
  "valid",
  "valid",
  "valid",
  "unsigned",
  "valid",
];

function mockSnapshot(t: number): Snapshot {
  const wave = (Math.sin(t / 9000) + 1) / 2;
  const cpu = 12 + wave * 45 + rand(-4, 4);
  const memTotal = 33_600_000_000;
  const memUsed = memTotal * (0.42 + 0.1 * Math.sin(t / 21000) + rand(-0.01, 0.01));
  return {
    timestampMs: Date.now(),
    uptimeSecs: Math.floor((Date.now() - 1700000000000) / 1000),
    cpu: {
      usage: Math.max(1, cpu),
      perCore: Array.from({ length: 16 }, () => Math.max(0, cpu + rand(-12, 12))),
      freqMhz: Array.from({ length: 16 }, () => 3500 + rand(-200, 300)),
      brand: "Mock Ryzen 9 7950X",
      logicalCores: 16,
    },
    memory: {
      totalBytes: memTotal,
      usedBytes: memUsed,
      availableBytes: memTotal - memUsed,
      commitTotalBytes: memUsed * 1.2,
      commitLimitBytes: memTotal * 1.6,
    },
    gpus: [
      {
        index: 0,
        name: "Mock RTX 4080 (nvml)",
        utilization: 30 + 50 * Math.abs(Math.sin(t / 5000)),
        memoryUsedBytes: 4_500_000_000,
        memoryTotalBytes: 16_000_000_000,
        temperatureC: 55 + 10 * Math.sin(t / 8000),
        source: "nvml",
      },
    ],
    disks: [
      { mount: "C:\\", totalBytes: 1_000_000_000_000, freeBytes: 310_000_000_000, kind: "SSD" },
      { mount: "D:\\", totalBytes: 4_000_000_000_000, freeBytes: 1_200_000_000_000, kind: "HDD" },
    ],
    io: { readBps: Math.max(0, 2_000_000 * Math.sin(t / 7000) + rand(0, 400_000)), writeBps: rand(0, 1_500_000), activityPct: rand(0, 30) },
    net: { rxBps: Math.max(0, 3_000_000 * Math.abs(Math.sin(t / 11000)) + rand(0, 500_000)), txBps: rand(0, 800_000) },
    battery: { present: true, percent: 78, charging: true, acOnline: true, secsRemaining: null },
    temps: [
      { label: "CPU", celsius: 62 + 6 * Math.sin(t / 6000), source: "wmi" },
      { label: "TZ0", celsius: 48, source: "wmi" },
    ],
  };
}

function mockProcesses(_snap: Snapshot): ProcessInfo[] {
  return processNames.map(([name, cpu, mem], i) => ({
    pid: 1000 + i * 7,
    name,
    path: `C:\\Program Files\\mock\\${name}`,
    cpuUsage: Math.max(0, cpu * (0.5 + Math.random())),
    memoryBytes: mem * 1024 * 1024,
    diskReadBps: rand(0, 300_000),
    diskWriteBps: rand(0, 200_000),
    netBps: rand(0, 2_500_000),
    connections:
      i % 3 === 0
        ? [
            {
              proto: "tcp" as const,
              local: "10.0.0.5:51000",
              remote: `${hosts[i % hosts.length]}:443`,
              state: "ESTABLISHED",
            },
            ...(i % 6 === 0
              ? [
                  {
                    proto: "tcp" as const,
                    local: "[fe80::5]:51000",
                    remote: v6hosts[i % v6hosts.length],
                    state: "ESTABLISHED",
                  },
                ]
              : []),
          ]
        : [],
    priorityClass: (i % 4 === 0 ? "above-normal" : "normal") as PriorityClass,
    signature: signatures[i % signatures.length],
    publisher: publishers[i % publishers.length]?.[1] ?? null,
  }));
}

const mockPriorityRules: PriorityRule[] = [
  {
    appPath: "C:\\Program Files\\mock\\chrome.exe",
    priority: "high",
    updatedMs: Date.now() - 120_000,
  },
];

function mockSeries(metric: string, fromMs: number, toMs: number): SeriesResponse {
  const points = [];
  const step = 60_000;
  for (let t = fromMs; t <= toMs; t += step) {
    const wave = (Math.sin(t / 900_000) + 1) / 2;
    let value = 20 + 60 * wave;
    if (metric.startsWith("mem")) value = 14_000_000_000 * (0.4 + 0.2 * wave);
    else if (metric.startsWith("net") || metric.startsWith("io")) value = 5_000_000 * wave;
    else if (metric.startsWith("gpu")) value = 40 * wave;
    else if (metric.startsWith("temp")) value = 55 + 15 * wave;
    else if (metric.startsWith("battery")) value = 60 + 20 * wave;
    points.push({ tMs: t, value });
  }
  return { points, stepSecs: 60 };
}

let paused = false;
let alertTimer: ReturnType<typeof setTimeout> | null = null;

const mockFirewallRules: FirewallStatus["rules"] = [
  {
    appPath: "C:\\Program Files\\sketchy\\toolbar.exe",
    blocked: true,
    updatedMs: Date.now() - 600_000,
    lastActiveMs: Date.now() - 600_000,
  },
];

function mockFirewallStatus(): FirewallStatus {
  return {
    rules: mockFirewallRules,
    activeBlocked: mockFirewallRules
      .filter((r) => r.blocked)
      .map((r) => r.appPath),
    statusUpdatedMs: Date.now() - 30_000,
    helperFound: true,
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function mockCmd(name: string, args?: Record<string, any>): Promise<any> {
  switch (name) {
    case "settings_get":
      return Promise.resolve(mockSettings);
    case "is_paused":
      return Promise.resolve(paused);
    case "snapshot":
      return Promise.resolve(mockSnapshot(Date.now()));
    case "processes":
      return Promise.resolve(mockProcesses(mockSnapshot(Date.now())));
    case "metrics_catalog":
      return Promise.resolve(mockMetrics);
    case "events_list":
      return Promise.resolve([
        {
          id: 2,
          timestampMs: Date.now() - 400_000,
          kind: "new-connection",
          severity: "info",
          title: "New network connection",
          message: "chrome.exe connected to 142.250.74.14",
          acknowledged: false,
        },
        {
          id: 1,
          timestampMs: Date.now() - 900_000,
          kind: "temperature",
          severity: "warning",
          title: "High temperature",
          message: "CPU is running at 87 °C",
          acknowledged: false,
        },
      ] satisfies AlertEvent[]);
    case "history_range":
      return Promise.resolve(mockSeries(args?.metric ?? "cpu.usage", args?.fromMs ?? 0, args?.toMs ?? Date.now()));
    case "pause_set":
      paused = args?.paused ?? false;
      return Promise.resolve();
    case "end_task":
    case "events_ack":
    case "events_ack_all":
      return Promise.resolve();
    case "settings_set":
      Object.assign(mockSettings, args?.settings ?? {});
      return Promise.resolve(mockSettings);
    case "firewall_status":
      return Promise.resolve(mockFirewallStatus());
    case "firewall_set_block": {
      const path = String(args?.appPath ?? "");
      const blocked = Boolean(args?.blocked);
      const existing = mockFirewallRules.find((r) => r.appPath === path);
      if (existing) {
        existing.blocked = blocked;
        existing.updatedMs = Date.now();
      } else {
        mockFirewallRules.push({ appPath: path, blocked, updatedMs: Date.now(), lastActiveMs: 0 });
      }
      return Promise.resolve(mockFirewallStatus());
    }
    case "firewall_remove_rule": {
      const path = String(args?.appPath ?? "");
      const idx = mockFirewallRules.findIndex((r) => r.appPath === path);
      if (idx >= 0) mockFirewallRules.splice(idx, 1);
      return Promise.resolve(mockFirewallStatus());
    }
    case "priority_rules":
      return Promise.resolve(mockPriorityRules);
    case "set_process_priority": {
      const pid = Number(args?.pid ?? 0);
      const target = String(args?.priority ?? "normal");
      const p = mockProcesses(mockSnapshot(Date.now())).find((x) => x.pid === pid);
      if (p) p.priorityClass = target as PriorityClass;
      return Promise.resolve(target);
    }
    case "set_priority_rule": {
      const path = String(args?.appPath ?? "");
      const priority = args?.priority as PriorityClass | null;
      const idx = mockPriorityRules.findIndex((r) => r.appPath === path);
      if (priority === null || priority === undefined) {
        if (idx >= 0) mockPriorityRules.splice(idx, 1);
      } else if (idx >= 0) {
        mockPriorityRules[idx] = { appPath: path, priority, updatedMs: Date.now() };
      } else {
        mockPriorityRules.push({ appPath: path, priority, updatedMs: Date.now() });
      }
      return Promise.resolve(mockPriorityRules);
    }
    case "startup_whitelist_list":
      return Promise.resolve([
        { appPath: "C:\\program files\\onedrive.exe", addedMs: Date.now() - 3_600_000 },
      ] satisfies WhitelistEntry[]);
    case "startup_whitelist_add":
      return Promise.resolve();
    case "startup_whitelist_remove":
      return Promise.resolve();
    case "startup_whitelist_seed":
      return Promise.resolve(7);
    case "things_list":
      return Promise.resolve(mockThings);
    case "things_status":
      return Promise.resolve({
        enabled: true,
        intervalMin: 10,
        scanning: false,
        lastScan: mockThings.lastScan,
      } satisfies ThingsStatus);
    case "things_scan_now":
      return Promise.resolve(mockThings);
    case "oui_status":
      return Promise.resolve({
        downloaded: true,
        sizeBytes: 1_234_567,
        entries: 35_216,
      } satisfies OuiStatus);
    case "traffic_history":
      return Promise.resolve(mockTrafficHistory);
    case "app_info":
      return Promise.resolve({ version: "0.1.0-mock", paused });
    default:
      return Promise.reject(new Error(`mock: unknown command ${name}`));
  }
}

const mockThings: ThingsList = {
  devices: [
    {
      mac: "b8:27:eb:12:34:56",
      ips: ["192.168.1.230"],
      hostname: "pi-hole",
      vendor: "Raspberry Pi Foundation",
      firstSeenMs: Date.now() - 5 * 86_400_000,
      lastSeenMs: Date.now() - 40_000,
      isLocal: false,
      isGateway: true,
    },
    {
      mac: "a4:83:e7:ab:cd:ef",
      ips: ["192.168.1.64"],
      hostname: "DESKTOP-B7MXK2",
      vendor: "Elitegroup",
      firstSeenMs: Date.now() - 5 * 86_400_000,
      lastSeenMs: Date.now() - 41_000,
      isLocal: true,
      isGateway: false,
    },
    {
      mac: "f0:9f:c2:11:22:33",
      ips: ["192.168.1.77"],
      hostname: "android-9fa1c",
      vendor: "Ubiquiti Networks",
      firstSeenMs: Date.now() - 2 * 86_400_000,
      lastSeenMs: Date.now() - 120_000,
      isLocal: false,
      isGateway: false,
    },
  ],
  scanning: false,
  lastScan: {
    atMs: Date.now() - 41_000,
    durationMs: 5_200,
    subnet: "192.168.1.0/24",
    swept: 254,
    deviceCount: 3,
    error: null,
  },
  vendorDb: true,
};

const mockTrafficHistory: TrafficHistoryResponse = {
  series: {
    points: Array.from({ length: 60 }, (_, i) => ({
      tMs: Date.now() - (60 - i) * 60_000,
      value: Math.random() * 2_000_000,
    })),
    stepSecs: 60,
  },
  apps: [
    { app: "chrome.exe", bytes: 412_000_000 },
    { app: "steam.exe", bytes: 266_000_000 },
    { app: "vivaldi.exe", bytes: 88_000_000 },
    { app: "svchost.exe", bytes: 12_000_000 },
  ],
  stepSecs: 60,
};

export function mockEvent(name: string, cb: (payload: unknown) => void): () => void {
  const timers: ReturnType<typeof setInterval>[] = [];
  if (name === "snapshot") {
    let t = Date.now();
    timers.push(
      setInterval(() => {
        t += 1000;
        cb(mockSnapshot(t));
      }, 1000),
    );
  } else if (name === "processes") {
    timers.push(
      setInterval(() => {
        cb(mockProcesses(mockSnapshot(Date.now())));
      }, 2000),
    );
  } else if (name === "paused") {
    timers.push(setInterval(() => cb(paused), 1500));
  } else if (name === "alert") {
    alertTimer = setTimeout(() => {
      cb({
        id: Math.floor(Math.random() * 100000),
        timestampMs: Date.now(),
        kind: "new-connection",
        severity: "info",
        title: "New network connection",
        message: `discord.exe connected to ${hosts[Math.floor(Math.random() * hosts.length)]}`,
        acknowledged: false,
      } satisfies AlertEvent);
      alertTimer = null;
    }, 8000);
  }
  return () => {
    timers.forEach(clearInterval);
    if (alertTimer) clearTimeout(alertTimer);
  };
}
