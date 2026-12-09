<script lang="ts">
  import uPlot from "uplot";
  import "uplot/dist/uPlot.min.css";
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { fmtBytes, fmtBps, resolveColor, withAlpha } from "../lib/format";
  import type { TrafficHistoryResponse, TrafficSource } from "../lib/types";
  import EmptyState from "../components/EmptyState.svelte";

  let rangeMs = $state(6 * 3_600_000);
  let appFilter = $state("");
  let source = $state<TrafficSource>("estimate");
  let data = $state<TrafficHistoryResponse | null>(null);
  let loading = $state(false);
  let error = $state("");

  let container: HTMLDivElement | null = $state(null);
  let plot: uPlot | null = null;
  /** Series count the current plot instance was built with. */
  let plotSeries = 0;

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
        source,
      });
    } catch (e) {
      error = String(e);
    } finally {
      loading = false;
    }
  }

  // Rendering reacts to both the data and the chart container: the container
  // only exists after the data-present branch mounts, so a direct call from
  // load() would run while container is still null (graph blank until the
  // next refresh).
  $effect(() => {
    if (data && container) renderPlot();
  });

  function renderPlot(): void {
    const box = container;
    const resp = data;
    if (!box || !resp) return;

    // Estimate mode: one series. Exact mode: WAN + LAN curves.
    const exact = source === "exact";
    const seriesList: { label: string; stroke: string; fill: string; points: number[] }[] = exact
      ? [
          {
            label: "WAN",
            stroke: resolveColor("var(--accent)"),
            fill: withAlpha("var(--accent)", 0.25),
            points: resp.wan?.points.map((p) => p.value) ?? [],
          },
          {
            label: "LAN",
            stroke: resolveColor("var(--green)"),
            fill: withAlpha("var(--green)", 0.25),
            points: resp.lan?.points.map((p) => p.value) ?? [],
          },
        ]
      : [
          {
            label: "Transfer rate",
            stroke: resolveColor("var(--accent)"),
            fill: withAlpha("var(--accent)", 0.25),
            points: resp.series.points.map((p) => p.value),
          },
        ];
    const times = exact
      ? (resp.wan?.points.map((p) => p.tMs) ??
        resp.lan?.points.map((p) => p.tMs) ??
        [])
      : resp.series.points.map((p) => p.tMs);

    const dataArr = [
      times,
      ...seriesList.map((s) => s.points),
    ] as uPlot.AlignedData;

    const axisStyle = () => ({
      stroke: "#64748b",
      grid: { stroke: "#1e293b" },
      ticks: { stroke: "#1e293b" },
    });
    const fmtVal = (v: number) => (v < 1 ? "0 B/s" : fmtBps(v));

    if (plot && plotSeries === seriesList.length) {
      plot.setData(dataArr);
      return;
    }
    // Source switches change the series count — rebuild.
    if (plot) {
      plot.destroy();
      plot = null;
    }
    plotSeries = seriesList.length;
    const opts: uPlot.Options = {
      width: box.clientWidth || 800,
      height: 320,
      cursor: { x: true, y: false, points: { show: true } },
      legend: { show: exact },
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
        ...seriesList.map((s) => ({
          label: s.label,
          stroke: s.stroke,
          width: 1.5,
          fill: s.fill,
          points: { show: false },
          value: (_u: unknown, v: number | null) => fmtVal(v ?? 0),
        })),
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
    void source;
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
  Per-application network traffic over time. The estimate source records one
  combined-direction sample per minute (always on); the exact source records
  the ETW session's LAN/WAN split while it runs — start the session on the
  Usage page.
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
  <div class="seg" role="group" aria-label="Data source">
    <button
      class="btn"
      class:primary={source === "estimate"}
      title="Always-on per-app IO-counter estimate (combined directions)"
      onclick={() => (source = "estimate")}>Estimate</button
    >
    <button
      class="btn"
      class:primary={source === "exact"}
      title="Exact per-direction bytes from the ETW session, split LAN vs WAN"
      onclick={() => (source = "exact")}>Exact</button
    >
  </div>
  <span class="spacer"></span>
  {#if loading}<span class="faint">loading…</span>{/if}
  {#if error}<span style="color: var(--red); font-size: 12.5px">{error}</span>{/if}
</div>

{#if source === "exact" && data && !data.lan?.points.length && !data.wan?.points.length}
  <div class="card">
    <EmptyState icon="activity" title="No exact LAN/WAN history yet">
      The exact split is recorded only while the elevated ETW session runs.
      Start it from the Usage page — this view fills in minute by minute
      afterwards and survives the session ending.
    </EmptyState>
  </div>
{:else if data && (source === "estimate" ? data.series.points.length > 0 : (data.lan?.points.length ?? 0) + (data.wan?.points.length ?? 0) > 0)}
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
