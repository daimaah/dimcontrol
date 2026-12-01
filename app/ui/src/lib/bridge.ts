// Bridge between the UI and the Rust backend. Falls back to a synthetic
// mock backend when not running inside Tauri (plain browser dev).

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { mockCmd, mockEvent } from "./mock";
import { ui } from "./stores.svelte";
import type { AlertEvent, MetricDef, ProcessInfo, Settings, Snapshot } from "./types";

export const isTauri =
  typeof window !== "undefined" &&
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  typeof (window as any).__TAURI_INTERNALS__ !== "undefined";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function cmd<T>(name: string, args?: Record<string, any>): Promise<T> {
  if (!isTauri) return mockCmd(name, args) as Promise<T>;
  return invoke<T>(name, args);
}

export function onEvent<T>(name: string, cb: (payload: T) => void): Promise<() => void> {
  if (!isTauri) return Promise.resolve(mockEvent(name, cb as (p: unknown) => void));
  return listen<T>(name, (e) => cb(e.payload));
}

let initialized = false;

export async function initBridge(): Promise<void> {
  if (initialized) return;
  initialized = true;

  await onEvent<Snapshot>("snapshot", (s) => (ui.snapshot = s));
  await onEvent<ProcessInfo[]>("processes", (p) => (ui.processes = p));
  await onEvent<boolean>("paused", (p) => (ui.paused = p));
  await onEvent<AlertEvent>("alert", (ev) => {
    ui.events = [ev, ...ui.events].slice(0, 300);
    pushToast(ev);
  });

  const [settings, paused, snapshot, processes, events, metrics] = await Promise.all([
    cmd<Settings>("settings_get").catch(() => null),
    cmd<boolean>("is_paused").catch(() => false),
    cmd<Snapshot>("snapshot").catch(() => null),
    cmd<ProcessInfo[]>("processes").catch(() => []),
    cmd<AlertEvent[]>("events_list", { limit: 200 }).catch(() => []),
    cmd<MetricDef[]>("metrics_catalog").catch(() => []),
  ]);
  ui.settings = settings;
  ui.paused = paused;
  if (snapshot) ui.snapshot = snapshot;
  ui.processes = processes;
  ui.events = events;
  ui.metrics = metrics;

  const info = await cmd<{ version: string }>("app_info").catch(() => null);
  if (info) ui.version = info.version;
}

export function pushToast(ev: AlertEvent): void {
  const toast = { ...ev, seenAt: Date.now() };
  ui.toasts = [...ui.toasts, toast].slice(-4);
  setTimeout(() => {
    ui.toasts = ui.toasts.filter((t) => t.id !== toast.id);
  }, 6000);
}
