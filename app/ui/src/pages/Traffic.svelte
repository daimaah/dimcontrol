<script lang="ts">
  import uPlot from "uplot";
  import "uplot/dist/uPlot.min.css";
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { fmtBytes, fmtBps, resolveColor, withAlpha } from "../lib/format";
  import type { TrafficHistoryResponse } from "../lib/types";
  import EmptyState from "../components/EmptyState.svelte";

  let rangeMs = $state(6 * 3_600_000);
  let appFilter = $state("");
  let data = $state<TrafficHistoryResponse | null>(null);
  let loading = $state(false);
  let error = $state("");

  let container: HTMLDivElement | null = $state(null);
  let plot: uPlot | null = null;

  const ranges: { label: string; ms: number }[] = [
    { label: "1h", ms: 3_600_000 },
    { label: "6h", ms: 6 * 3_600_000 },
    { label: "24h", ms: 24 * 3_600_000 },
    { label: "7d", ms: 7 * 86_400_000 },
    { label: "30d", ms: 30 * 86_400_000 },
  ];

  async function load(): Promise<void> {
    loading = true;
    error = "";
    try {
      const to = Date.now();
      data = await cmd<TrafficHistoryResponse>("traffic_history", {
        app: appFilter === "" ? null : appFilter,
        fromMs: to - rangeMs,
        toMs: to,
      });
      renderPlot();
    } catch (e) {
      error = String(e);
    } finally {
      loading = false;
    }
  }

  function renderPlot(): void {
    const box = container;
    const resp = data;
    if (!box || !resp) return;
    const points = resp.series.points;
    const dataArr = [
      points.map((p) => p.tMs),
      points.map((p) => p.value),
    ] as uPlot.AlignedData;

    const axisStyle = () => ({
      stroke: "#64748b",
      grid: { stroke: "#1e293b" },
      ticks: { stroke: "#1e293b" },
    });
    const fmtVal = (v: number) => (v < 1 ? "0 B/s" : fmtBps(v));

    if (plot) {
      plot.setData(dataArr);
      return;
    }
    const opts: uPlot.Options = {
      width: box.clientWidth || 800,
      height: 320,
      cursor: { x: true, y: false, points: { show: true } },
      legend: { show: false },
      scales: { x: { time: true } },
      axes: [
        {
          ...axisStyle(),
          values: (_u, splits) =>
            splits.map((t) =>
              new Date(t).toLocaleString([], {
                month: "short",
                day: "numeric",
                hour: "2-digit",
                minute: "2-digit",
              }),
            ),
        },
        {
          ...axisStyle(),
          values: (_u, splits) => splits.map((v) => fmtVal(v)),
        },
      ],
      series: [
        {},
        {
          label: "Transfer rate",
          stroke: resolveColor("var(--accent)"),
          width: 1.5,
          fill: withAlpha("var(--accent)", 0.25),
          points: { show: false },
          value: (_u, v) => fmtVal(v ?? 0),
        },
      ],
    };
    plot = new uPlot(opts, dataArr, box);
    const ro = new ResizeObserver(() => {
      if (container && plot) plot.setSize({ width: container.clientWidth, height: 320 });
    });
    ro.observe(box);
  }

  $effect(() => {
    void rangeMs;
    void appFilter;
    load();
    if (rangeMs <= 24 * 3_600_000) {
      const t = setInterval(load, 20_000);
      return () => clearInterval(t);
    }
  });

  onMount(() => {
    return () => {
      plot?.destroy();
      plot = null;
    };
  });

  function appName(app: string): string {
    return app;
  }
</script>

<h1 class="page-title">Traffic</h1>
<p class="page-sub">
  Per-application network traffic over time, estimated from IO counters
  (combined directions, always on). For exact per-direction totals and
  per-host breakdowns, start the ETW session on the Usage page.
</p>

<div class="flex-row" style="margin-bottom: 14px">
  <select
    bind:value={appFilter}
    style="min-width: 220px"
    title="Filter the graph to one application"
  >
    <option value="">All apps</option>
    {#each data?.apps ?? [] as a (a.app)}
      <option value={a.app}>{appName(a.app)}</option>
    {/each}
  </select>
  <div class="seg" role="group" aria-label="Time range">
    {#each ranges as r}
      <button
        class="btn"
        class:primary={rangeMs === r.ms}
        onclick={() => (rangeMs = r.ms)}>{r.label}</button
      >
    {/each}
  </div>
  <span class="spacer"></span>
  {#if loading}<span class="faint">loading…</span>{/if}
  {#if error}<span style="color: var(--red); font-size: 12.5px">{error}</span>{/if}
</div>

{#if data && data.series.points.length > 0}
  <div class="card" bind:this={container}></div>
  <div class="card" style="margin-top: 14px; padding: 0">
    <table>
      <thead>
        <tr>
          <th class="no-sort">App</th>
          <th class="num">Total this range</th>
          <th class="no-sort">Share</th>
        </tr>
      </thead>
      <tbody>
        {#each data.apps as a, i (a.app)}
          <tr>
            <td style="font-weight: 600">{appName(a.app)}</td>
            <td class="num">{fmtBytes(a.bytes)}</td>
            <td style="width: 45%">
              <div class="bar-cell">
                <div class="bar"><i style="width: {i === 0 ? 100 : Math.max(2, (100 * a.bytes) / Math.max(1, data.apps[0].bytes))}%"></i></div>
              </div>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{:else}
  <div class="card">
    <EmptyState icon="activity" title="No traffic history yet">
      DimControl records one per-app traffic estimate per minute — data
      appears here after a minute of monitoring, and fills out over hours
      and days.
    </EmptyState>
  </div>
{/if}
