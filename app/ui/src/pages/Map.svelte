<script lang="ts">
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { fmtBytes } from "../lib/format";
  import worldMap from "../lib/world-map.json";
  import type { MapCountry, MapTrafficResponse, TrafficStatus } from "../lib/types";
  import EmptyState from "../components/EmptyState.svelte";

  interface CountryShape {
    id: string;
    iso2: string | null;
    name: string;
    path: string;
    cx: number;
    cy: number;
  }

  const shapes: CountryShape[] = worldMap.countries.map((c) => ({
    id: String(c.id),
    iso2: c.iso2 ?? null,
    name: c.name,
    path: c.path,
    cx: c.cx,
    cy: c.cy,
  }));
  const byIso2 = new Map<string, CountryShape>(shapes.filter((s) => s.iso2).map((s) => [s.iso2 as string, s]));

  let status = $state<TrafficStatus | null>(null);
  let geo = $state<{ downloaded: boolean; sizeBytes: number | null } | null>(null);
  let countries = $state<MapCountry[]>([]);
  let unresolved = $state(0);
  let downloading = $state(false);
  let downloadError = $state("");
  let hover = $state<{ x: number; y: number; c: MapCountry } | null>(null);

  const maxBytes = $derived(countries.reduce((m, c) => Math.max(m, c.sent + c.recv), 0));

  function radius(bytes: number): number {
    if (bytes <= 0) return 0;
    return 3 + 17 * Math.sqrt(bytes / Math.max(1, maxBytes));
  }

  async function load(): Promise<void> {
    const [s, g, m] = await Promise.all([
      cmd<TrafficStatus>("traffic_status").catch(() => null),
      cmd<{ downloaded: boolean; sizeBytes: number | null }>("geo_status").catch(() => null),
      cmd<MapTrafficResponse>("map_traffic").catch(() => null),
    ]);
    status = s;
    geo = g;
    if (m) {
      countries = m.countries;
      unresolved = m.unresolved;
    }
  }

  async function downloadDb(): Promise<void> {
    downloading = true;
    downloadError = "";
    try {
      geo = await cmd<{ downloaded: boolean; sizeBytes: number | null }>("geo_download");
    } catch (e) {
      downloadError = String(e);
    } finally {
      downloading = false;
      void load();
    }
  }

  onMount(() => {
    void load();
    const t = setInterval(() => void load(), 4000);
    return () => clearInterval(t);
  });
</script>

<h1 class="page-title">Map</h1>
<p class="page-sub">
  Where your applications' network traffic goes — one bubble per country,
  sized by session traffic, from the elevated ETW session's per-host data.
</p>

{#if geo && !geo.downloaded}
  <div class="card" style="margin-bottom: 14px">
    <div class="flex-row" style="align-items: center; gap: 12px">
      <span class="muted">Country database not installed</span>
      <span class="spacer"></span>
      <button class="btn primary" disabled={downloading} onclick={downloadDb}>
        {downloading ? "Downloading (~4 MB)…" : "Download geo database (~4 MB, once)"}
      </button>
    </div>
    {#if downloadError}
      <div style="color: var(--red); font-size: 12.5px; margin-top: 8px">{downloadError}</div>
    {/if}
    <div class="setting-desc" style="margin-top: 10px">
      One-time download of the free DB-IP country-lite database (CC BY 4.0)
      used to place connection bubbles on the map. Stored locally; no other
      network calls are made.
    </div>
  </div>
{/if}

{#if countries.length > 0}
  <div class="card" style="padding: 10px; margin-bottom: 14px; position: relative">
    <svg
      viewBox="0 0 {worldMap.width} {worldMap.height}"
      style="width: 100%; height: auto; display: block"
      role="img"
      aria-label="World map of connection destinations"
      onmouseleave={() => (hover = null)}
    >
      {#each shapes as s (s.id + s.name)}
        <path
          d={s.path}
          fill="#1c2739"
          stroke="#2b3a55"
          stroke-width="0.5"
        />
      {/each}
      {#each countries as c (c.iso2)}
        {@const shape = byIso2.get(c.iso2)}
        {#if shape}
          <circle
            cx={shape.cx}
            cy={shape.cy}
            r={radius(c.sent + c.recv)}
            fill="#f59e0b"
            fill-opacity="0.75"
            stroke="#fbbf24"
            stroke-width="1"
            onmouseenter={(e) =>
              (hover = { x: e.clientX, y: e.clientY, c })}
            onmouseleave={() => (hover = null)}
            style="cursor: default"
          />
        {/if}
      {/each}
    </svg>
    {#if hover}
      <div
        class="map-tooltip"
        style="position: fixed; left: {hover.x + 14}px; top: {hover.y + 10}px"
      >
        <div style="font-weight: 600">{hover.c.iso2}</div>
        <div>↓ {fmtBytes(hover.c.recv)} · ↑ {fmtBytes(hover.c.sent)}</div>
        <div class="faint">{hover.c.hostCount} host{hover.c.hostCount === 1 ? "" : "s"}</div>
      </div>
    {/if}
  </div>

  <div class="card" style="padding: 0">
    <table style="font-size: 12.5px">
      <thead>
        <tr>
          <th class="no-sort">Country</th>
          <th class="num">Down (total)</th>
          <th class="num">Up (total)</th>
          <th class="num">Hosts</th>
          <th class="no-sort">Top remote hosts</th>
        </tr>
      </thead>
      <tbody>
        {#each countries.slice(0, 24) as c (c.iso2)}
          <tr>
            <td style="font-weight: 600">{c.iso2}</td>
            <td class="num">{fmtBytes(c.recv)}</td>
            <td class="num">{fmtBytes(c.sent)}</td>
            <td class="num faint">{c.hostCount}</td>
            <td class="mono muted" style="user-select: text">
              {c.hosts.slice(0, 4).map((h) => h.ip).join(", ")}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if unresolved > 0}
    <div class="faint" style="font-size: 12px; margin-top: 8px">
      {fmtBytes(unresolved)} of traffic could not be placed on the map (private
      or unlisted addresses).
    </div>
  {/if}
{:else}
  <div class="card">
    {#if status?.active}
      <EmptyState icon="globe" title="Collecting destinations">
        Bubbles appear on the map as your applications talk to remote hosts.
      </EmptyState>
    {:else if geo?.downloaded}
      <EmptyState icon="globe" title="No traffic session running">
        Start the traffic session on the Usage page to populate the map.
      </EmptyState>
    {:else}
      <EmptyState icon="globe" title="Map is not set up yet">
        Install the geo database above and start a traffic session on the Usage
        page to see where your applications' traffic goes.
      </EmptyState>
    {/if}
  </div>
{/if}

<style>
  .map-tooltip {
    background: var(--bg-soft, #0f172a);
    border: 1px solid var(--border-strong, #2b3a55);
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 12px;
    pointer-events: none;
    z-index: 50;
    box-shadow: var(--shadow-2, 0 4px 16px rgba(0, 0, 0, 0.4));
  }

  svg :global(path) {
    transition: fill var(--t-fast, 120ms) ease;
  }

  svg :global(path:hover) {
    fill: #223052;
  }
</style>
