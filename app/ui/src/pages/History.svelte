<script lang="ts">
  import uPlot from "uplot";
  import "uplot/dist/uPlot.min.css";
  import { cmd } from "../lib/bridge";
  import { fmtBytes, fmtBps, resolveColor } from "../lib/format";
  import type { MetricDef, SeriesResponse } from "../lib/types";

  let { metrics }: { metrics: MetricDef[] } = $props();

  let metric = $state("cpu.usage");
  let rangeMs = $state(3_600_000);
  let series = $state<SeriesResponse | null>(null);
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

  const unitOf = $derived(metrics.find((m) => m.key === metric)?.unit ?? "percent");

  function fmtValue(v: number): string {
    switch (unitOf) {
      case "bytes":
        return fmtBytes(v);
      case "bytespersec":
        return fmtBps(v);
      case "celsius":
        return `${v.toFixed(1)} °C`;
      default:
        return `${v.toFixed(1)}%`;
    }
  }

  async function load(): Promise<void> {
    loading = true;
    error = "";
    try {
      const to = Date.now();
      series = await cmd<SeriesResponse>("history_range", {
        metric,
        fromMs: to - rangeMs,
        toMs: to,
      });
    } catch (e) {
      error = String(e);
      series = null;
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void metric;
    void rangeMs;
    load();
    // Auto-refresh short ranges.
    if (rangeMs <= 24 * 3_600_000) {
      const t = setInterval(load, 20_000);
      return () => clearInterval(t);
    }
  });

  $effect(() => {
    const points = series?.points ?? [];
    const box = container;
    if (!box) return;
    const data: uPlot.AlignedData = [
      points.map((p) => p.tMs),
      points.map((p) => p.value),
    ];
    if (plot) {
      plot.setData(data);
      return;
    }
    const opts: uPlot.Options = {
      width: box.clientWidth || 800,
      height: 360,
      cursor: { x: true, y: false, points: { show: true } },
      legend: { show: false },
      scales: { x: { time: true } },
      axes: [
        {
          stroke: "#64748b",
          grid: { stroke: "#1e293b" },
          ticks: { stroke: "#1e293b" },
          values: [
            [3600, "{HH}:{mm}", null, "{MMM} {DD}", null, null, null, null, 1],
            [60, "{HH}:{mm}", null, "{MMM} {DD}", null, null, null, null, 1],
          ],
        },
        {
          stroke: "#64748b",
          grid: { stroke: "#1e293b" },
          ticks: { stroke: "#1e293b" },
          values: (_u, splits) => splits.map((v) => fmtValue(v)),
        },
      ],
      series: [
        {},
        {
          stroke: resolveColor("var(--accent)"),
          width: 1.5,
          fill: resolveColor("var(--accent)"),
          fillOpacity: 0.08,
          points: { show: false },
          value: (_u, v) => fmtValue(v ?? 0),
        },
      ],
    };
    plot = new uPlot(opts, data, box);
    const ro = new ResizeObserver(() => {
      if (container && plot) plot.setSize({ width: container.clientWidth, height: 360 });
    });
    ro.observe(box);
    return () => {
      ro.disconnect();
      plot?.destroy();
      plot = null;
    };
  });
</script>

<h1 class="page-title">History</h1>
<p class="page-sub">
  Minute-aggregated history is kept for the configured retention period (default 30 days).
</p>

<div class="flex-row" style="margin-bottom: 14px">
  <select bind:value={metric} style="min-width: 240px">
    {#each metrics as m}
      <option value={m.key}>{m.label}</option>
    {/each}
  </select>
  <div class="flex-row">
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

{#if series && series.points.length === 0}
  <div class="card faint" style="text-align: center; padding: 60px">
    No history recorded for this range yet. DimControl writes one aggregate row per
    minute, so check back after a minute of monitoring.
  </div>
{:else}
  <div class="card" bind:this={container}></div>
{/if}
