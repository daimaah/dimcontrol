export function fmtBytes(n: number, digits = 1): string {
  if (!Number.isFinite(n)) return "—";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let v = n;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  const d = u === 0 ? 0 : v >= 100 ? 0 : digits;
  return `${v.toFixed(d)} ${units[u]}`;
}

export function fmtBps(n: number): string {
  if (!Number.isFinite(n)) return "—";
  if (n < 1024) return `${Math.round(n)} B/s`;
  return `${fmtBytes(n)}/s`;
}

export function fmtPct(n: number): string {
  if (!Number.isFinite(n)) return "—";
  return `${n.toFixed(1)}%`;
}

export function fmtDuration(secs: number): string {
  const s = Math.floor(secs);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

export function fmtTime(tsMs: number): string {
  return new Date(tsMs).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function fmtDateTime(tsMs: number): string {
  return new Date(tsMs).toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function timeAgo(tsMs: number): string {
  const diff = Math.max(0, Date.now() - tsMs) / 1000;
  if (diff < 60) return `${Math.floor(diff)}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

/// Canvas (uPlot) can't resolve CSS `var(--x)` — turn it into a concrete color.
export function resolveColor(c: string): string {
  if (c.startsWith("var(")) {
    const name = c.slice(4, -1).trim();
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || "#38bdf8";
  }
  return c;
}

/// Blend an alpha channel into a `#rrggbb` color (uPlot fills have no
/// fillOpacity option — bake the alpha into the color instead).
export function withAlpha(color: string, alpha: number): string {
  const c = resolveColor(color);
  if (/^#[0-9a-fA-F]{6}$/.test(c)) {
    const a = Math.round(Math.min(1, Math.max(0, alpha)) * 255);
    return `${c}${a.toString(16).padStart(2, "0")}`;
  }
  return c;
}

export function severityColor(sev: string): string {
  switch (sev) {
    case "critical":
      return "var(--red)";
    case "warning":
      return "var(--amber)";
    default:
      return "var(--accent)";
  }
}

export function severityIcon(sev: string): string {
  return sev === "critical" || sev === "warning" ? "warn" : "info";
}
