import type { AlertEvent, MetricDef, ProcessInfo, Settings, Snapshot } from "./types";

export type Page =
  | "overview"
  | "processes"
  | "firewall"
  | "usage"
  | "map"
  | "traffic"
  | "things"
  | "history"
  | "events"
  | "settings";

export interface Toast extends AlertEvent {
  seenAt: number;
}

export const ui = $state({
  page: "overview" as Page,
  snapshot: null as Snapshot | null,
  processes: [] as ProcessInfo[],
  paused: false,
  settings: null as Settings | null,
  events: [] as AlertEvent[],
  toasts: [] as Toast[],
  version: "",
  metrics: [] as MetricDef[],
});

export function goto(page: Page): void {
  ui.page = page;
}
