// Traffic-monitoring store: polls the elevated helper's session snapshot via
// the traffic_usage command while a session is active, keeps the previous
// cumulative totals per path, and derives per-app down/up B/s. The Processes
// page Net column uses these authoritative rates when available, falling
// back to the IO-counter estimate per app otherwise.

import { cmd } from "./bridge";
import { fmtBps } from "./format";
import type { UsageApp, UsageResponse } from "./types";

export const traffic = $state({
  active: false,
  sessionStartMs: null as number | null,
  apps: new Map<string, UsageApp>(),
  rates: new Map<string, { down: number; up: number }>(),
});

let timer: ReturnType<typeof setInterval> | null = null;
let prev = new Map<string, { sent: number; recv: number }>();

async function poll(): Promise<void> {
  let res: UsageResponse;
  try {
    res = await cmd<UsageResponse>("traffic_usage");
  } catch {
    return;
  }
  traffic.active = res.active;
  traffic.sessionStartMs = res.sessionStartMs;
  const nextRates = new Map<string, { down: number; up: number }>();
  const nextPrev = new Map<string, { sent: number; recv: number }>();
  for (const a of res.apps) {
    const key = a.path.toLowerCase();
    const was = prev.get(key);
    // Snapshot totals are cumulative; rates come from the delta between
    // consecutive polls (first poll has no baseline → 0).
    const down = was ? Math.max(0, a.recv - was.recv) : 0;
    const up = was ? Math.max(0, a.sent - was.sent) : 0;
    nextRates.set(key, { down, up });
    nextPrev.set(key, { sent: a.sent, recv: a.recv });
    traffic.apps.set(key, a);
  }
  traffic.rates = nextRates;
  prev = nextPrev;
}

export function startTrafficPolling(): void {
  if (timer !== null) return;
  void poll();
  timer = setInterval(() => void poll(), 2000);
}

export function fmtRates(down: number, up: number): string {
  return `↓${fmtBps(down)} ↑${fmtBps(up)}`;
}
