<script lang="ts">
  import uPlot from "uplot";
  import "uplot/dist/uPlot.min.css";
  import { cmd } from "../lib/bridge";
  import { fmtBytes, fmtBps, resolveColor, withAlpha, severityColor } from "../lib/format";
  import type { AlertEvent, MetricDef, SeriesResponse } from "../lib/types";
  import EmptyState from "../components/EmptyState.svelte";

  let { metrics }: { metrics: MetricDef[] } = $props();

  let metric = $state("cpu.usage");
  let compare = $state("");
  let rangeMs = $state(3_600_000);
  let series = $state<SeriesResponse | null>(null);
  let seriesB = $state<SeriesResponse | null>(null);
  let loading = $state(false);
  let error = $state("");
  let zoomed = $state(false);
  /** Alert shields overlay on the chart (GlassWire-style event markers). */
  let showEvents = $state(true);
  let events = $state<AlertEvent[]>([]);
  // Plain (non-reactive) mirror the canvas draw hook reads — mutating a
  // $state from inside a canvas callback would fight the reactivity system.
  let shieldEvents: AlertEvent[] = [];

  let container: HTMLDivElement | null = $state(null);
  let miniBox: HTMLDivElement | null = $state(null);
  let plot: uPlot | null = null;
  let mini: uPlot | null = null;
  // Whether the current plot instance was built with the overlay series.
  let plotHasOverlay = $state(false);

  const ranges: { label: string; ms: number }[] = [
    { label: "1h", ms: 3_600_000 },
    { label: "6h", ms: 6 * 3_600_000 },
    { label: "24h", ms: 24 * 3_600_000 },
    { label: "7d", ms: 7 * 86_400_000 },
    { label: "30d", ms: 30 * 86_400_000 },
  ];

  const unitOf = $derived(metrics.find((m) => m.key === metric)?.unit ?? "percent");
  const unitOfB = $derived(metrics.find((m) => m.key === compare)?.unit ?? "percent");
  const metricLabel = (key: string) => metrics.find((m) => m.key === key)?.label ?? key;

  function fmtVal(v: number, unit: string): string {
    switch (unit) {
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

  function fmtValue(v: number): string {
    return fmtVal(v, unitOf);
  }

  function fmtValueB(v: number): string {
    return fmtVal(v, unitOfB);
  }

  function unitLabel(unit: string): string {
    switch (unit) {
      case "bytes":
        return "bytes";
      case "bytespersec":
        return "B/s";
      case "celsius":
        return "°C";
      default:
        return "%";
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
      const jobs: Promise<SeriesResponse>[] = [
        cmd<SeriesResponse>("history_range", {
          metric,
          fromMs: to - rangeMs,
          toMs: to,
        }),
      ];
      if (compare) {
        jobs.push(
          cmd<SeriesResponse>("history_range", {
            metric: compare,
            fromMs: to - rangeMs,
            toMs: to,
          }),
        );
      }
      const [main, second] = await Promise.all(jobs);
      series = main;
      seriesB = compare ? second : null;
      zoomed = false;
      if (showEvents) {
        const ranged = await cmd<AlertEvent[]>("events_range", {
          fromMs: to - rangeMs,
          toMs: to,
          limit: 2000,
        }).catch(() => [] as AlertEvent[]);
        events = ranged;
      } else {
        events = [];
      }
    } catch (e) {
      error = String(e);
      series = null;
      seriesB = null;
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    shieldEvents = events;
    plot?.redraw(false, true);
  });

  /** Paint alert shields above the data (GlassWire's event markers). */
  function drawShields(u: uPlot): void {
    if (shieldEvents.length === 0 || u.data[0].length === 0) return;
    const min = u.data[0][0];
    const max = u.data[0][u.data[0].length - 1];
    const ctx = u.ctx;
    const top = u.bbox.top + 9;
    for (const ev of shieldEvents) {
      if (ev.timestampMs < min || ev.timestampMs > max) continue;
      const x = u.valToPos(ev.timestampMs, "x", true);
      if (x < u.bbox.left + 3 || x > u.bbox.left + u.bbox.width - 3) continue;
      ctx.beginPath();
      ctx.arc(x, top, 3, 0, Math.PI * 2);
      ctx.fillStyle = severityColor(ev.severity);
      ctx.fill();
      ctx.strokeStyle = "rgba(255,255,255,0.35)";
      ctx.lineWidth = 1;
      ctx.stroke();
    }
  }

  $effect(() => {
    void metric;
    void rangeMs;
    void showEvents;
    load();
    // Auto-refresh short ranges while not zoomed into a sub-window.
    if (rangeMs <= 24 * 3_600_000 && !zoomed) {
      const t = setInterval(load, 20_000);
      return () => clearInterval(t);
    }
  });

  function alignedData(points: { tMs: number; value: number }[]): uPlot.AlignedData {
    return [points.map((p) => p.tMs), points.map((p) => p.value)] as uPlot.AlignedData;
  }

  // Overlay series joined on the main series' timestamps (null = no sample).
  function plotData(points: { tMs: number; value: number }[]): uPlot.AlignedData {
    const x = points.map((p) => p.tMs);
    const y1 = points.map((p) => p.value);
    if (!compare || !seriesB) return [x, y1] as uPlot.AlignedData;
    const byT = new Map(seriesB.points.map((p) => [p.tMs, p.value]));
    const y2 = x.map((t) => byT.get(t) ?? null);
    return [x, y1, y2] as uPlot.AlignedData;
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
          fill: withAlpha("var(--accent)", 0.2),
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

  // Main chart. Rebuilt (not just updated) when the overlay toggles, since the
  // series/axis count changes.
  $effect(() => {
    const points = series?.points ?? [];
    const box = container;
    const withOverlay = !!compare;
    if (!box) return;
    const data = plotData(points);
    if (plot && plotHasOverlay !== withOverlay) {
      plot.destroy();
      plot = null;
    }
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
      hooks: { draw: [drawShields] },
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
        ...(withOverlay
          ? [
              {
                ...axisStyle(),
                scale: "y2",
                side: 1,
                values: (_u: uPlot, splits: number[]) => splits.map((v) => fmtValueB(v)),
              },
            ]
          : []),
      ],
      series: [
        {},
        {
          stroke: resolveColor("var(--accent)"),
          width: 1.5,
          fill: withAlpha("var(--accent)", 0.08),
          points: { show: false },
          value: (_u, v) => fmtValue(v ?? 0),
        },
        ...(withOverlay
          ? [
              {
                stroke: resolveColor("var(--amber)"),
                width: 1.5,
                points: { show: false },
                scale: "y2",
                value: (_u: uPlot, v: number | null) => fmtValueB(v ?? 0),
              },
            ]
          : []),
      ],
    };
    plot = new uPlot(opts, data, box);
    plotHasOverlay = withOverlay;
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
  <select bind:value={compare} style="min-width: 210px" title="Overlay a second metric on the right axis">
    <option value="">No overlay</option>
    {#each metrics as m}
      <option value={m.key}>Overlay: {m.label}</option>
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
  <button
    class="btn"
    class:primary={showEvents}
    title="Mark alerts (new connections, security monitors, devices…) on the graph"
    onclick={() => (showEvents = !showEvents)}
  >
    Alerts {showEvents ? "on" : "off"}
  </button>
  <span class="spacer"></span>
  {#if zoomed}
    <button class="btn" onclick={resetZoom}>Reset zoom</button>
  {/if}
  {#if loading}<span class="faint">loading…</span>{/if}
  {#if error}<span style="color: var(--red); font-size: 12.5px">{error}</span>{/if}
</div>

{#if compare}
  <div class="flex-row" style="margin: -4px 0 10px; gap: 16px; font-size: 12.5px">
    <span class="flex-row" style="gap: 6px">
      <span style="width: 10px; height: 10px; border-radius: 2px; background: var(--accent)"></span>
      {metricLabel(metric)} <span class="faint">({unitLabel(unitOf)})</span>
    </span>
    <span class="flex-row" style="gap: 6px">
      <span style="width: 10px; height: 10px; border-radius: 2px; background: var(--amber)"></span>
      {metricLabel(compare)} <span class="faint">({unitLabel(unitOfB)})</span>
    </span>
  </div>
{/if}

{#if series && series.points.length === 0}
  <div class="card">
    <EmptyState icon="clock" title="No history recorded for this range yet">
      DimControl writes one aggregate row per minute, so check back after a
      minute of monitoring.
    </EmptyState>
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
