<script lang="ts">
  import { onMount } from "svelte";
  import { cmd, initBridge, onEvent } from "./lib/bridge";
  import { ui, goto, type Page } from "./lib/stores.svelte";
  import Overview from "./pages/Overview.svelte";
  import Processes from "./pages/Processes.svelte";
  import Firewall from "./pages/Firewall.svelte";
  import Usage from "./pages/Usage.svelte";
  import Map from "./pages/Map.svelte";
  import Traffic from "./pages/Traffic.svelte";
  import Things from "./pages/Things.svelte";
  import History from "./pages/History.svelte";
  import Events from "./pages/Events.svelte";
  import Settings from "./pages/Settings.svelte";
  import { fmtTime, severityColor, severityIcon } from "./lib/format";
  import { startTrafficPolling } from "./lib/traffic.svelte";
  import Icon from "./components/Icon.svelte";

  const nav: { id: Page; label: string; icon: string }[] = [
    {
      id: "overview",
      label: "Overview",
      icon: "M3 13h4v8H3v-8Zm7-9h4v17h-4V4Zm7 5h4v12h-4V9Z",
    },
    {
      id: "processes",
      label: "Processes",
      icon: "M4 4h16v4H4V4Zm0 6h16v4H4v-4Zm0 6h16v4H4v-4Z",
    },
    {
      id: "firewall",
      label: "Firewall",
      icon: "M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4Zm0 10.99h7c-.53 4.12-3.28 7.79-7 8.94V12H5V6.3l7-3.11v8.8Z",
    },
    {
      id: "usage",
      label: "Usage",
      icon: "M12 3 7 8h3v5h4V8h3l-5-5Zm-6 9v4H3l4 4 4-4H8v-4H6Zm6 4h3v-4h-4v4H6l5 5 5-5h-3Z",
    },
    {
      id: "map",
      label: "Map",
      icon: "M12 2C7.58 2 4 5.58 4 10c0 4.17 3.13 7.55 8 12 4.87-4.45 8-7.83 8-12 0-4.42-3.58-8-8-8Zm0 11a3 3 0 1 1 0-6 3 3 0 0 1 0 6Z",
    },
    {
      id: "traffic",
      label: "Traffic",
      icon: "M22 12h-4l-3 9L9 3l-3 9H2",
    },
    {
      id: "things",
      label: "Things",
      icon: "M1.42 9a16 16 0 0 1 21.16 0M5 12.55a11 11 0 0 1 14.08 0M8.53 15.94a6 6 0 0 1 6.95 0M12 20h.01",
    },
    {
      id: "history",
      label: "History",
      icon: "M13 3a9 9 0 1 0 8.95 10h-2.02A7 7 0 1 1 13 5v3h4l-5 6-5-6h4V3Zm-1 5h2v5h-2V8Z",
    },
    {
      id: "events",
      label: "Events",
      icon: "M12 2 1 21h22L12 2Zm0 6 6.9 12H5.1L12 8Zm-1 4v4h2v-4h-2Zm0 6v2h2v-2h-2Z",
    },
    {
      id: "settings",
      label: "Settings",
      icon: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8Zm0 6a2 2 0 1 1 0-4 2 2 0 0 1 0 4Zm9-2a9 9 0 0 1-.2 1.9l2 1.6-2 3.4-2.4-1a9 9 0 0 1-1.6 1l-.4 2.6h-4l-.4-2.6a9 9 0 0 1-1.6-1l-2.4 1-2-3.4 2-1.6A9 9 0 0 1 8 12H3v-4h4.3l2-3.4 2 1.6c.6-.2 1.3-.4 2-.4l.4-2.6h4l.4 2.6c.6.3 1.1.6 1.6 1l2.4-1 2 3.4-2 1.6c.1.6.2 1.2.2 1.9Z",
    },
  ];

  const unsubs: (() => void)[] = [];
  onMount(() => {
    initBridge().catch(console.error);
    startTrafficPolling();
    onEvent<number>("ask-resolved", (evId) => {
      // The native toast handled this ask — drop the in-app card and mark
      // the event acknowledged in the local feed.
      openAsks = openAsks.filter((a) => a.evId !== evId);
      ui.events = ui.events.map((e) =>
        e.id === evId ? { ...e, acknowledged: true } : e,
      );
    });
    return () => {
      unsubs.forEach((u) => u());
    };
  });

  // ---- Firewall ask-mode: live allow/block prompts ------------------------
  // New ask-block alerts surface as a small card stack (top-right) while the
  // window is open; the toast + Events page cover the closed case.
  interface OpenAsk {
    evId: number;
    appPath: string;
    appName: string;
  }
  let openAsks = $state<OpenAsk[]>([]);
  let handledAskIds = new Set<number>();

  $effect(() => {
    const asksEnabled = ui.settings?.alerts.askMode ?? false;
    if (!asksEnabled) {
      // Ask-mode off = the default posture (allow): pending prompts dismiss.
      openAsks = [];
      return;
    }
    for (const ev of ui.events) {
      if (ev.kind !== "ask-block" || handledAskIds.has(ev.id)) continue;
      handledAskIds.add(ev.id);
      openAsks = [
        ...openAsks.slice(-2),
        {
          evId: ev.id,
          appPath: ev.appPath ?? "",
          appName: (ev.appPath ?? "?").split("\\").pop() ?? "?",
        },
      ];
    }
  });

  async function resolveAsk(ask: OpenAsk, block: boolean): Promise<void> {
    openAsks = openAsks.filter((a) => a.evId !== ask.evId);
    try {
      if (block) {
        await cmd("firewall_set_block", { appPath: ask.appPath, blocked: true });
      } else {
        await cmd("ask_allow", { appPath: ask.appPath });
      }
      await cmd("events_ack", { id: ask.evId }).catch(() => {});
    } catch (e) {
      console.error("ask resolution failed:", e);
    }
  }
</script>

<div class="app-shell">
  <aside class="sidebar">
    <div class="brand">
      <div class="brand-logo">D</div>
      <div>
        <div class="brand-name">DimControl</div>
        <div class="brand-sub">{ui.version || "…"}</div>
      </div>
    </div>
    {#each nav as item}
      <button
        class="nav-item"
        class:active={ui.page === item.id}
        onclick={() => goto(item.id)}
      >
        <svg viewBox="0 0 24 24" fill="currentColor"
          ><path d={item.icon} /></svg
        >
        {item.label}
        {#if item.id === "events"}
          {@const unread = ui.events.filter((e) => !e.acknowledged).length}
          {#if unread > 0}
            <span class="badge">{unread > 99 ? "99+" : unread}</span>
          {/if}
        {/if}
      </button>
    {/each}
    <div class="sidebar-footer">
      <span class="status-line">
        <span class="pulse-dot" class:paused={ui.paused}></span>
        {#if ui.paused}
          <span style="color: var(--amber)">Monitoring paused</span>
        {:else}
          <span>Monitoring</span>
        {/if}
      </span>
      <span>Open source · MIT</span>
    </div>
  </aside>

  <main class="content">
    {#if ui.paused}
      <div class="banner warn">
        <Icon name="pause" size={14} />
        <span style="flex: 1">
          Monitoring is paused — sampling, history and alerts are suspended.
        </span>
        <button class="btn sm" onclick={() => cmd("pause_set", { paused: false })}>Resume</button>
      </div>
    {/if}

    <div class="page">
    {#if ui.page === "overview"}
      <Overview />
    {:else if ui.page === "processes"}
      <Processes />
    {:else if ui.page === "firewall"}
      <Firewall />
    {:else if ui.page === "usage"}
      <Usage />
    {:else if ui.page === "map"}
      <Map />
    {:else if ui.page === "traffic"}
      <Traffic />
    {:else if ui.page === "things"}
      <Things />
    {:else if ui.page === "history"}
      <History metrics={ui.metrics} />
    {:else if ui.page === "events"}
      <Events />
    {:else}
      <Settings />
    {/if}
    </div>
  </main>
</div>

<div class="toast-stack" role="status">
  {#each ui.toasts as toast (toast.id + toast.seenAt)}
    <div class="toast">
      <span
        class="toast-icon"
        style="color: {severityColor(toast.severity)}; background: color-mix(in srgb, {severityColor(toast.severity)} 14%, transparent)"
      >
        <Icon name={severityIcon(toast.severity)} size={14} />
      </span>
      <div class="toast-body">
        <div class="event-title">{toast.title}</div>
        <div class="event-msg">{toast.message}</div>
        <div class="event-meta faint">{fmtTime(toast.timestampMs)}</div>
      </div>
    </div>
  {/each}
</div>

{#if openAsks.length > 0}
  <div class="ask-stack" role="alertdialog" aria-label="Firewall asks">
    {#each openAsks as ask (ask.evId)}
      <div class="card ask-card">
        <div class="event-title" style="display: flex; align-items: center; gap: 8px">
          <Icon name="shield" size={14} />
          New app wants network access
        </div>
        <div class="event-msg" style="margin: 4px 0 10px">
          <span class="mono" style="user-select: text; font-size: 12px">{ask.appName}</span>
          is using the network for the first time.
        </div>
        <div class="flex-row" style="gap: 8px">
          <button
            class="btn sm primary"
            onclick={() => resolveAsk(ask, false)}
            title="Allow this app; it will never ask again"
          >
            Allow
          </button>
          <button
            class="btn sm danger"
            onclick={() => resolveAsk(ask, true)}
            title="Apply a persistent firewall rule (one UAC prompt)"
          >
            Block
          </button>
          <span class="spacer"></span>
          <button
            class="btn sm"
            onclick={() => (openAsks = openAsks.filter((a) => a.evId !== ask.evId))}
            title="Decide later from the Events page"
          >
            Later
          </button>
        </div>
      </div>
    {/each}
  </div>
{/if}
