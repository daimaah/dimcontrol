<script lang="ts">
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { ui } from "../lib/stores.svelte";
  import { fmtDateTime, severityColor, timeAgo } from "../lib/format";
  import type { AlertEvent, AwayDigest } from "../lib/types";
  import EmptyState from "../components/EmptyState.svelte";

  let unackedOnly = $state(false);
  let kindFilter = $state("all");
  let severityFilter = $state("all");
  let working = $state(false);
  let whitelisted = $state<string[]>([]);
  let askError = $state("");
  /** While-you-were-away digest, captured before this mount advances the marker. */
  let digest = $state<AwayDigest | null>(null);
  /** Notification snooze state (desktop toasts only; events keep flowing). */
  let snoozedUntil = $state(0);

  async function snooze(hours: number | null): Promise<void> {
    const s = await cmd<{ untilMs: number }>("snooze_set", { hours }).catch(() => null);
    snoozedUntil = s?.untilMs ?? 0;
  }

  const kinds: { value: string; label: string }[] = [
    { value: "all", label: "All kinds" },
    { value: "new-connection", label: "Network" },
    { value: "startup-change", label: "Startup" },
    { value: "hosts-file-change", label: "Hosts" },
    { value: "first-run", label: "New app" },
    { value: "app-version-change", label: "App update" },
    { value: "proxy-change", label: "Proxy" },
    { value: "dns-change", label: "DNS" },
    { value: "rdp", label: "Remote desktop" },
    { value: "arp-spoof", label: "ARP" },
    { value: "data-plan", label: "Data plan" },
    { value: "virustotal", label: "VirusTotal" },
    { value: "ask-block", label: "Firewall asks" },
    { value: "new-device", label: "Devices" },
    { value: "bandwidth", label: "Bandwidth" },
    { value: "firewall", label: "Firewall" },
    { value: "temperature", label: "Temperature" },
    { value: "resource", label: "Resource" },
  ];
  const severities: { value: string; label: string }[] = [
    { value: "all", label: "All severities" },
    { value: "critical", label: "Critical" },
    { value: "warning", label: "Warning" },
    { value: "info", label: "Info" },
  ];

  const visible = $derived(
    ui.events.filter(
      (e) =>
        (!unackedOnly || !e.acknowledged) &&
        (kindFilter === "all" || e.kind === kindFilter) &&
        (severityFilter === "all" || e.severity === severityFilter),
    ),
  );

  // Calendar-day buckets for the visible stream, preserving order.
  const dayGroups = $derived.by(() => {
    const out: { key: string; label: string; events: AlertEvent[] }[] = [];
    const index = new Map<string, number>();
    for (const ev of visible) {
      const k = dayKey(ev.timestampMs);
      let i = index.get(k);
      if (i === undefined) {
        i = out.length;
        index.set(k, i);
        out.push({ key: k, label: dayLabel(ev.timestampMs), events: [] });
      }
      out[i].events.push(ev);
    }
    return out;
  });

  function dayKey(tsMs: number): string {
    const d = new Date(tsMs);
    return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
  }

  function dayLabel(tsMs: number): string {
    const d = new Date(tsMs);
    const same = (a: Date, b: Date) =>
      a.getFullYear() === b.getFullYear() &&
      a.getMonth() === b.getMonth() &&
      a.getDate() === b.getDate();
    const now = new Date();
    if (same(d, now)) return "Today";
    const yesterday = new Date(Date.now() - 86_400_000);
    if (same(d, yesterday)) return "Yesterday";
    return d.toLocaleDateString([], {
      weekday: "long",
      month: "long",
      day: "numeric",
      year: "numeric",
    });
  }

  function kindLabel(kind: AlertEvent["kind"]): string {
    switch (kind) {
      case "new-connection":
        return "Network";
      case "startup-change":
        return "Startup";
      case "hosts-file-change":
        return "Hosts";
      case "first-run":
        return "New app";
      case "app-version-change":
        return "App update";
      case "proxy-change":
        return "Proxy";
      case "dns-change":
        return "DNS";
      case "rdp":
        return "Remote desktop";
      case "arp-spoof":
        return "ARP spoof";
      case "data-plan":
        return "Data plan";
      case "virustotal":
        return "VirusTotal";
      case "ask-block":
        return "Ask";
      case "new-device":
        return "Device";
      case "bandwidth":
        return "Bandwidth";
      case "firewall":
        return "Firewall";
      case "temperature":
        return "Temperature";
      default:
        return "Resource";
    }
  }

  async function ack(id?: number): Promise<void> {
    working = true;
    try {
      await cmd("events_ack", { id: id ?? null });
      if (id === undefined) {
        ui.events = ui.events.map((e) => ({ ...e, acknowledged: true }));
      } else {
        ui.events = ui.events.map((e) => (e.id === id ? { ...e, acknowledged: true } : e));
      }
    } finally {
      working = false;
    }
  }

  async function whitelist(path: string, evId: number): Promise<void> {
    working = true;
    try {
      await cmd("startup_whitelist_add", { appPath: path });
      whitelisted = [...whitelisted, path.toLowerCase()];
      ui.events = ui.events.map((e) => (e.id === evId ? { ...e, acknowledged: true } : e));
      await cmd("events_ack", { id: evId });
    } finally {
      working = false;
    }
  }

  /** Allow-always from a firewall ask (the app never asks again). */
  async function askAllow(path: string, evId: number): Promise<void> {
    working = true;
    askError = "";
    try {
      await cmd("ask_allow", { appPath: path });
      ui.events = ui.events.map((e) => (e.id === evId ? { ...e, acknowledged: true } : e));
      await cmd("events_ack", { id: evId });
    } finally {
      working = false;
    }
  }

  /** Block from a firewall ask (existing WFP flow; one UAC prompt). */
  async function askBlock(path: string, evId: number): Promise<void> {
    working = true;
    askError = "";
    try {
      await cmd("firewall_set_block", { appPath: path, blocked: true });
      ui.events = ui.events.map((e) => (e.id === evId ? { ...e, acknowledged: true } : e));
      await cmd("events_ack", { id: evId });
    } catch (e) {
      askError = String(e);
    } finally {
      working = false;
    }
  }

  function whitelistable(ev: AlertEvent): boolean {
    return (
      ev.kind === "startup-change" &&
      !!ev.appPath &&
      !whitelisted.includes(ev.appPath.toLowerCase())
    );
  }

  onMount(async () => {
    const list = await cmd<{ appPath: string }[]>("startup_whitelist_list").catch(() => []);
    whitelisted = list.map((e) => e.appPath.toLowerCase());
    // Capture the digest BEFORE advancing the marker so the banner shows
    // what accumulated since the last visit.
    digest = await cmd<AwayDigest>("events_digest", { advance: true }).catch(() => null);
    const s = await cmd<{ untilMs: number }>("snooze_status").catch(() => null);
    snoozedUntil = s?.untilMs ?? 0;
  });

  function digestSummary(d: AwayDigest): string {
    return d.byKind
      .map(([kind, n]) => `${n} ${kindLabel(kind as AlertEvent["kind"]).toLowerCase()}`)
      .join(", ");
  }
</script>

<h1 class="page-title">Events</h1>
<p class="page-sub">Alerts generated by the monitoring engine: new connections, startup changes, security monitors, device and bandwidth warnings.</p>

{#if askError}
  <div class="banner error">
    <span style="user-select: text">{askError}</span>
    <button class="btn sm" onclick={() => (askError = "")}>Dismiss</button>
  </div>
{/if}

{#if snoozedUntil > Date.now()}
  <div class="banner warn" style="margin-bottom: 14px">
    <span style="flex: 1">
      <strong>Notifications snoozed</strong> — desktop toasts are paused until
      {fmtDateTime(snoozedUntil)}. Events keep being recorded below.
    </span>
    <button class="btn sm" onclick={() => snooze(null)}>Turn off</button>
  </div>
{/if}

{#if digest && digest.total > 0}
  <div class="banner info" style="margin-bottom: 14px">
    <span style="flex: 1">
      <strong>While you were away</strong> — {digest.total} event{digest.total === 1 ? "" : "s"}
      since {digest.sinceMs > 0 ? fmtDateTime(digest.sinceMs) : "tracking began"}:
      {digestSummary(digest)}.
    </span>
    <button class="btn sm" onclick={() => (digest = null)}>Dismiss</button>
  </div>
{/if}

<div class="flex-row" style="margin-bottom: 14px">
  <select bind:value={kindFilter} style="min-width: 150px">
    {#each kinds as k}
      <option value={k.value}>{k.label}</option>
    {/each}
  </select>
  <select bind:value={severityFilter} style="min-width: 160px">
    {#each severities as s}
      <option value={s.value}>{s.label}</option>
    {/each}
  </select>
  <label class="flex-row" style="gap: 6px; cursor: pointer">
    <input type="checkbox" bind:checked={unackedOnly} />
    <span class="muted">Unacknowledged only</span>
  </label>
  <span class="spacer"></span>
  <button class="btn" disabled={working || !ui.events.some((e) => !e.acknowledged)} onclick={() => ack()}>
    Acknowledge all
  </button>
</div>

{#if visible.length === 0}
  <div class="card">
    {#if ui.events.length === 0}
      <EmptyState icon="inbox" title="No events yet">
        Alerts will appear here — e.g. when an app makes its first connection to
        a new host, an unknown startup item registers itself, or the hosts file
        changes.
      </EmptyState>
    {:else}
      <EmptyState icon="search" title="No events match the current filters">
        Loosen the kind or severity filters above, or clear “unacknowledged
        only”.
      </EmptyState>
    {/if}
  </div>
{:else}
  {#each dayGroups as group (group.key)}
    <div class="day-header">
      <span>{group.label}</span>
      <span class="faint" style="font-weight: 400">{group.events.length} events</span>
    </div>
    <div class="card" style="padding: 0">
      {#each group.events as ev (ev.id)}
        <div class="event-row" style="opacity: {ev.acknowledged ? 0.55 : 1}">
          <div class="event-dot" style="background: {severityColor(ev.severity)}"></div>
          <div class="event-body">
            <div class="event-title">{ev.title}</div>
            <div class="event-msg">{ev.message}</div>
            <div class="event-meta">
              <span class="chip">{kindLabel(ev.kind)}</span>
              <span>{fmtDateTime(ev.timestampMs)}</span>
              <span>{timeAgo(ev.timestampMs)}</span>
              {#if whitelistable(ev)}
                <button
                  class="btn sm primary"
                  disabled={working}
                  onclick={() => whitelist(ev.appPath!, ev.id)}
                >
                  Whitelist app
                </button>
              {/if}
              {#if ev.kind === "ask-block" && ev.appPath}
                <button
                  class="btn sm danger"
                  disabled={working}
                  title="Apply a persistent firewall rule (one UAC prompt)"
                  onclick={() => askBlock(ev.appPath!, ev.id)}
                >
                  Block
                </button>
                <button
                  class="btn sm primary"
                  disabled={working}
                  title="Allow this app; it will never ask again"
                  onclick={() => askAllow(ev.appPath!, ev.id)}
                >
                  Allow
                </button>
              {/if}
              {#if ev.acknowledged}
                <span class="faint">acknowledged</span>
              {:else}
                <button class="btn sm" disabled={working} onclick={() => ack(ev.id)}>
                  Acknowledge</button
                >
              {/if}
            </div>
          </div>
        </div>
      {/each}
    </div>
  {/each}
{/if}
