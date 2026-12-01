import type { AlertEvent, ProcessInfo, Settings, Snapshot } from "./types";

export type Page = "overview" | "processes" | "firewall" | "history" | "events" | "settings";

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
});

export function goto(page: Page): void {
  ui.page = page;
}
