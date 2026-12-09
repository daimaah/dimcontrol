<script lang="ts">
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { fmtDateTime, timeAgo } from "../lib/format";
  import type {
    LanDevice,
    OuiStatus,
    ThingsList,
    ThingsStatus,
  } from "../lib/types";
  import EmptyState from "../components/EmptyState.svelte";

  let list = $state<ThingsList | null>(null);
  let status = $state<ThingsStatus | null>(null);
  let oui = $state<OuiStatus | null>(null);
  let scanningNow = $state(false);
  let downloading = $state(false);
  let error = $state("");
  let downloadError = $state("");

  async function load(): Promise<void> {
    const [l, s, o] = await Promise.all([
      cmd<ThingsList>("things_list").catch(() => null),
      cmd<ThingsStatus>("things_status").catch(() => null),
      cmd<OuiStatus>("oui_status").catch(() => null),
    ]);
    list = l;
    status = s;
    oui = o;
  }

  async function scanNow(): Promise<void> {
    scanningNow = true;
    error = "";
    try {
      list = await cmd<ThingsList>("things_scan_now");
    } catch (e) {
      error = String(e);
    } finally {
      scanningNow = false;
      void load();
    }
  }

  async function downloadOui(): Promise<void> {
    downloading = true;
    downloadError = "";
    try {
      oui = await cmd<OuiStatus>("oui_download");
    } catch (e) {
      downloadError = String(e);
    } finally {
      downloading = false;
      void load();
    }
  }

  function deviceName(d: LanDevice): string {
    return d.hostname ?? d.fingerprint ?? d.vendor ?? "Unknown device";
  }

  function isNew(d: LanDevice): boolean {
    return Date.now() - d.firstSeenMs < 7 * 86_400_000;
  }

  onMount(() => {
    void load();
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  });
</script>

<h1 class="page-title">Things</h1>
<p class="page-sub">
  Devices on your local network — found by ARP-table scans of the subnet
  (passive reads plus a UDP-triggered sweep, no traffic sent to hosts).
  Unknown MAC addresses raise a "new device" alert.
</p>

{#if oui && !oui.downloaded}
  <div class="card" style="margin-bottom: 14px">
    <div class="flex-row" style="align-items: center; gap: 12px">
      <span class="muted">Vendor database not installed</span>
      <span class="spacer"></span>
      <button class="btn primary" disabled={downloading} onclick={downloadOui}>
        {downloading ? "Downloading (~2 MB)…" : "Download MAC vendor database (~2 MB, once)"}
      </button>
    </div>
    {#if downloadError}
      <div style="color: var(--red); font-size: 12.5px; margin-top: 8px">{downloadError}</div>
    {/if}
    <div class="setting-desc" style="margin-top: 10px">
      One-time download of the IEEE OUI registry used to show who made each
      device (Apple, Samsung, Raspberry Pi…). Stored locally; no other network
      calls are made. Without it the page still lists devices by MAC.
    </div>
  </div>
{/if}

<div class="card" style="margin-bottom: 14px">
  <div class="flex-row" style="align-items: center; gap: 12px">
    {#if scanningNow || status?.scanning}
      <span class="flex-row" style="gap: 7px; color: var(--accent); font-weight: 600">
        <span class="pulse-dot paused" style="background: var(--accent)"></span>
        Scanning…
      </span>
    {:else if status?.enabled}
      <span class="flex-row" style="gap: 7px; color: var(--green); font-weight: 600">
        <span class="pulse-dot"></span>
        LAN scanning on
      </span>
    {:else}
      <span class="muted">LAN scanning is off</span>
    {/if}
    {#if list?.lastScan}
      <span class="muted">
        last scan {timeAgo(list.lastScan.atMs)}
        {#if list.lastScan.subnet}· {list.lastScan.subnet}{/if}
        · {list.lastScan.deviceCount} found this scan
        · {list.devices.length} device{list.devices.length === 1 ? "" : "s"} known
        ({list.lastScan.swept} hosts probed)
      </span>
    {/if}
    <span class="spacer"></span>
    <button
      class="btn"
      class:primary={!status?.enabled}
      disabled={scanningNow || status?.scanning}
      title={status?.enabled
        ? "Run an ARP sweep of the local subnet now"
        : "LAN scanning is disabled in Settings — run a one-off scan"}
      onclick={scanNow}
    >
      {scanningNow ? "Scanning…" : "Scan now"}
    </button>
  </div>
  {#if error}
    <div style="color: var(--red); font-size: 12.5px; margin-top: 8px">{error}</div>
  {/if}
  {#if list?.lastScan?.error}
    <div style="color: var(--red); font-size: 12.5px; margin-top: 8px">
      Last scan: {list.lastScan.error}
    </div>
  {/if}
  <div class="setting-desc" style="margin-top: 10px">
    Scan interval and new-device alerts are configured in Settings → LAN.
  </div>
</div>

{#if list && list.devices.length > 0}
  <div class="card" style="padding: 0; overflow: auto; max-height: calc(100vh - 330px)">
    <table>
      <thead>
        <tr>
          <th class="no-sort">Device</th>
          <th class="num">IP</th>
          <th class="no-sort">MAC</th>
          <th class="no-sort">Vendor</th>
          <th class="no-sort">First seen</th>
          <th class="num">Last seen</th>
        </tr>
      </thead>
      <tbody>
        {#each list.devices as d (d.mac)}
          <tr>
            <td>
              <span style="font-weight: 600">{deviceName(d)}</span>
              {#if d.isLocal}
                <span class="count-badge" style="margin-left: 6px">This PC</span>
              {/if}
              {#if d.isGateway}
                <span class="count-badge" style="margin-left: 6px">Router</span>
              {/if}
              {#if isNew(d)}
                <span class="chip" style="margin-left: 6px; color: var(--green); border-color: rgba(52,211,153,.4)">new</span>
              {/if}
              {#if d.fingerprint && d.fingerprint !== deviceName(d)}
                <div class="faint" style="font-size: 11.5px" title="Discovered via mDNS/SSDP">
                  {d.fingerprint}
                </div>
              {:else if d.hostname && d.vendor}
                <div class="faint" style="font-size: 11.5px">{d.vendor}</div>
              {/if}
            </td>
            <td class="num mono">{d.ips[0] ?? "—"}</td>
            <td class="mono muted" style="user-select: text">{d.mac}</td>
            <td class="muted">
              {#if d.vendor && d.hostname}{d.vendor}{:else if !d.vendor}—{/if}
            </td>
            <td class="faint" title={fmtDateTime(d.firstSeenMs)}>{timeAgo(d.firstSeenMs)}</td>
            <td class="num faint" title={fmtDateTime(d.lastSeenMs)}>{timeAgo(d.lastSeenMs)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{:else}
  <div class="card">
    {#if status?.scanning || scanningNow}
      <EmptyState icon="wifi" title="Scanning the local network…">
        The first sweep takes a few seconds — ARP entries for every reachable
        neighbor are collected and resolved to hostnames.
      </EmptyState>
    {:else if list?.lastScan}
      <EmptyState icon="wifi" title="No devices recorded">
        The scan completed but found no neighbors. If this looks wrong, check
        that the machine is on an Ethernet or Wi-Fi network and press Scan
        again.
      </EmptyState>
    {:else}
      <EmptyState icon="wifi" title="No LAN scan has run yet">
        Press Scan now to sweep the local subnet, or wait for the periodic
        scanner (Settings → LAN).
      </EmptyState>
    {/if}
  </div>
{/if}
