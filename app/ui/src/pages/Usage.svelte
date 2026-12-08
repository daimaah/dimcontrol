<script lang="ts">
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { fmtBytes } from "../lib/format";
  import type { TrafficStatus, UsageResponse } from "../lib/types";
  import EmptyState from "../components/EmptyState.svelte";

  let status = $state<TrafficStatus | null>(null);
  let usage = $state<UsageResponse | null>(null);
  let busy = $state(false);
  let error = $state("");
  let expanded = $state<string | null>(null);

  async function refresh(): Promise<void> {
    const [s, u] = await Promise.all([
      cmd<TrafficStatus>("traffic_status").catch(() => null),
      cmd<UsageResponse>("traffic_usage").catch(() => null),
    ]);
    status = s;
    usage = u;
  }

  async function start(): Promise<void> {
    busy = true;
    error = "";
    try {
      await cmd("traffic_start");
      error = "";
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
      void refresh();
    }
  }

  async function stop(): Promise<void> {
    busy = true;
    error = "";
    try {
      await cmd("traffic_stop");
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
      void refresh();
    }
  }

  function expand(key: string): void {
    expanded = expanded === key ? null : key;
  }

  onMount(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 5000);
    return () => clearInterval(t);
  });
</script>

<h1 class="page-title">Usage</h1>
<p class="page-sub">
  Exact per-application upload/download accounting (app × host), measured by
  an elevated ETW session on the kernel network provider. Note: NIC receive
  offloading (RSC) makes Windows attribute part of received traffic to
  "System (kernel)" instead of the owning app — per-app upload attribution
  is exact, receive totals include that kernel bucket.
</p>

<div class="card" style="margin-bottom: 14px">
  <div class="flex-row" style="align-items: center; gap: 12px">
    {#if status?.active}
      <span class="flex-row" style="gap: 7px; color: var(--green); font-weight: 600">
        <span class="pulse-dot"></span>
        Session active
      </span>
      <span class="muted">
        since {status.sessionStartMs ? new Date(status.sessionStartMs).toLocaleTimeString() : "—"}
        · {status.pidCount ?? 0} processes tracked
      </span>
      <span class="spacer"></span>
      <button class="btn" disabled={busy} onclick={stop}>Stop session</button>
    {:else}
      <span class="muted">Session inactive</span>
      <span class="spacer"></span>
      <button
        class="btn primary"
        disabled={busy || !status?.helperFound}
        title={status?.helperFound
          ? "Starts an elevated ETW session (one UAC prompt per session)"
          : "dimcontrol-firewall-helper.exe was not found next to the app"}
        onclick={start}
      >
        Start session (UAC)
      </button>
    {/if}
  </div>
  {#if error}
    <div style="color: var(--red); font-size: 12.5px; margin-top: 8px">{error}</div>
  {/if}
  <div class="setting-desc" style="margin-top: 10px">
    One UAC prompt starts an elevated session that records exact upload and
    download bytes per application and per remote host, until stopped or
    until the app exits. Without it, the Processes page shows IO-counter
    estimates (combined directions).
  </div>
</div>

{#if usage && usage.apps.length > 0}
  <div class="card" style="padding: 0; overflow: auto; max-height: calc(100vh - 320px)">
    <table>
      <thead>
        <tr>
          <th class="no-sort">App</th>
          <th class="num">Down (total)</th>
          <th class="num">Up (total)</th>
          <th class="num">Hosts</th>
          <th class="no-sort num"></th>
        </tr>
      </thead>
      <tbody>
        {#each usage.apps as app (app.path)}
          {@const key = app.path.toLowerCase()}
          {@const expandedHere = expanded === key}
          <tr
            class:expanded={expandedHere}
            style="cursor: pointer"
            onclick={() => expand(key)}
          >
            <td>
              <span style="font-weight: 600">{app.name}</span>
              <div
                class="faint mono path-clip"
                style="opacity: 0.7; user-select: text"
                title={app.path}
              >
                {app.path}
              </div>
            </td>
            <td class="num">{fmtBytes(app.recv)}</td>
            <td class="num">{fmtBytes(app.sent)}</td>
            <td class="num faint">{app.hosts.length}</td>
            <td class="num">
              <button
                class="btn sm"
                onclick={(e) => {
                  e.stopPropagation();
                  expand(key);
                }}
              >
                {expandedHere ? "Hide hosts" : "Hosts"}
              </button>
            </td>
          </tr>
          {#if expandedHere}
            <tr>
              <td colspan="5" style="background: var(--bg-soft)">
                {#if app.hosts.length === 0}
                  <div class="faint" style="font-size: 12.5px">No remote hosts recorded.</div>
                {:else}
                  <table style="font-size: 12px">
                    <thead>
                      <tr>
                        <th class="no-sort">Remote host</th>
                        <th class="num">Down</th>
                        <th class="num">Up</th>
                      </tr>
                    </thead>
                    <tbody>
                      {#each app.hosts.slice(0, 12) as h (h.host)}
                        <tr>
                          <td class="mono" style="user-select: text">{h.host}</td>
                          <td class="num">{fmtBytes(h.recv)}</td>
                          <td class="num">{fmtBytes(h.sent)}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {/if}
              </td>
            </tr>
          {/if}
        {/each}
      </tbody>
    </table>
  </div>
{:else}
  <div class="card">
    {#if status?.active}
      <EmptyState icon="activity" title="No traffic recorded yet">
        Applications appear here as they send and receive data — usually within
        seconds of starting the session.
      </EmptyState>
    {:else}
      <EmptyState icon="activity" title="Session inactive">
        Start the session to see exactly which applications talk to which
        hosts, and how much they upload and download.
      </EmptyState>
    {/if}
  </div>
{/if}

<style>
  td.num,
  th.num {
    white-space: nowrap;
  }
</style>
