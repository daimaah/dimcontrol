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
  let zoomed = $state(false);

  let container: HTMLDivElement | null = $state(null);
  let miniBox: HTMLDivElement | null = $state(null);
  let plot: uPlot | null = null;
  let mini: uPlot | null = null;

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

  function axisStyle() {
    return {
      stroke: "#64748b",
      grid: { stroke: "#1e293b" },
      ticks: { stroke: "#1e293b" },
    };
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
      zoomed = false;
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
    // Auto-refresh short ranges while not zoomed into a sub-window.
    if (rangeMs <= 24 * 3_600_000 && !zoomed) {
      const t = setInterval(load, 20_000);
      return () => clearInterval(t);
    }
  });

  function alignedData(points: { tMs: number; value: number }[]): uPlot.AlignedData {
    return [points.map((p) => p.tMs), points.map((p) => p.value)];
  }

  function miniOpts(box: HTMLDivElement, data: uPlot.AlignedData): uPlot.Options {
    // Pin the x range to the exact data bounds — an auto-fitted range after an
    // empty-data creation drifted across months.
    const x0 = data[0][0] ?? 0;
    const x1 = data[0][data[0].length - 1] ?? Math.max(x0 + 1, 1);
    return {
      width: box.clientWidth || 800,
      height: 56,
      cursor: { show: false },
      legend: { show: false },
      // Axes must be explicitly hidden — an empty array falls back to defaults.
      axes: [{ show: false }, { show: false }],
      scales: {
        x: {
          time: true,
          range: (_u, _min, _max) => [x0, Math.max(x1, x0 + 1)],
        },
      },
      series: [
        {},
        {
          stroke: resolveColor("var(--accent)"),
          width: 1,
          fill: resolveColor("var(--accent)"),
          fillOpacity: 0.2,
          points: { show: false },
        },
      ],
    };
  }

  // Click-to-zoom: centre the main chart on the clicked time, ±5 minutes.
  function miniClick(ev: MouseEvent): void {
    const box = miniBox;
    const pts = series?.points ?? [];
    if (!box || pts.length === 0) return;
    const x0 = pts[0].tMs;
    const x1 = pts[pts.length - 1].tMs;
    const rect = box.getBoundingClientRect();
    const frac = Math.min(1, Math.max(0, (ev.clientX - rect.left) / rect.width));
    const centre = x0 + frac * (x1 - x0);
    const half = 5 * 60_000;
    zoomed = true;
    plot?.setScale("x", {
      min: Math.max(x0, centre - half),
      max: Math.min(x1, centre + half),
    });
  }

  function resetZoom(): void {
    zoomed = false;
    mini?.setSelect({ left: 0, width: mini.width, top: 0, height: mini.height }, false);
    const pts = series?.points ?? [];
    if (pts.length > 0 && plot) {
      plot.setScale("x", { min: pts[0].tMs, max: pts[pts.length - 1].tMs });
    }
  }

  // Main chart.
  $effect(() => {
    const points = series?.points ?? [];
    const box = container;
    if (!box) return;
    const data = alignedData(points);
    if (plot) {
      plot.setData(data);
      if (!zoomed && points.length > 0) {
        plot.setScale("x", { min: points[0].tMs, max: points[points.length - 1].tMs });
      }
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

  // Minimap + brush.
  $effect(() => {
    const points = series?.points ?? [];
    const box = miniBox;
    if (!box) return;
    const data = alignedData(points);
    if (mini) {
      mini.setData(data);
      return;
    }
    mini = new uPlot(miniOpts(box, data), data, box);
    const ro = new ResizeObserver(() => {
      if (miniBox && mini) mini.setSize({ width: miniBox.clientWidth, height: 56 });
    });
    ro.observe(box);
    return () => {
      ro.disconnect();
      mini?.destroy();
      mini = null;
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
  {#if zoomed}
    <button class="btn" onclick={resetZoom}>Reset zoom</button>
  {/if}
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
  <div
    class="card"
    bind:this={miniBox}
    style="margin-top: 10px; padding: 4px; cursor: crosshair"
    title="Click a spot to zoom the chart around it (±5 min) — Reset zoom restores the full range"
    onclick={miniClick}
  ></div>
{/if}
