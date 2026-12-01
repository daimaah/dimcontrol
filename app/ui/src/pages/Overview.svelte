<script lang="ts">
  import StatCard from "../components/StatCard.svelte";
  import { ui } from "../lib/stores.svelte";
  import { fmtBytes, fmtBps, fmtDuration, fmtPct } from "../lib/format";

  const MAX_POINTS = 120;

  const series = $state({
    cpu: [] as number[],
    mem: [] as number[],
    gpu: [] as number[],
    rx: [] as number[],
    tx: [] as number[],
    ioRead: [] as number[],
    ioWrite: [] as number[],
    temp: [] as number[],
  });

  let lastKey = 0;
  $effect(() => {
    const snap = ui.snapshot;
    if (!snap) return;
    if (snap.timestampMs === lastKey) return;
    lastKey = snap.timestampMs;
    const push = (arr: number[], v: number) => {
      arr.push(v);
      if (arr.length > MAX_POINTS) arr.shift();
    };
    push(series.cpu, snap.cpu.usage);
    push(series.mem, snap.memory.totalBytes ? (100 * snap.memory.usedBytes) / snap.memory.totalBytes : 0);
    push(series.gpu, snap.gpus[0]?.utilization ?? 0);
    push(series.rx, snap.net.rxBps);
    push(series.tx, snap.net.txBps);
    push(series.ioRead, snap.io.readBps);
    push(series.ioWrite, snap.io.writeBps);
    push(series.temp, snap.temps[0]?.celsius ?? 0);
  });

  const memPct = $derived(
    ui.snapshot?.memory.totalBytes
      ? (100 * ui.snapshot.memory.usedBytes) / ui.snapshot.memory.totalBytes
      : 0,
  );
</script>

<h1 class="page-title">Overview</h1>
<p class="page-sub">
  {ui.snapshot
    ? `System snapshot · updated ${new Date(ui.snapshot.timestampMs).toLocaleTimeString()}`
    : "Waiting for first sample…"}
</p>

<div class="stat-grid">
  <StatCard
    label="CPU"
    value={fmtPct(ui.snapshot?.cpu.usage ?? 0)}
    sub={ui.snapshot ? `${ui.snapshot.cpu.brand} · ${ui.snapshot.cpu.logicalCores} threads` : ""}
    history={series.cpu}
    color={memPct > 90 ? "var(--red)" : "var(--accent)"}
  />
  <StatCard
    label="Memory"
    value={fmtPct(memPct)}
    sub={ui.snapshot
      ? `${fmtBytes(ui.snapshot.memory.usedBytes)} of ${fmtBytes(ui.snapshot.memory.totalBytes)}`
      : ""}
    history={series.mem}
    color={memPct > 90 ? "var(--red)" : "var(--green)"}
  />
  {#if ui.snapshot?.gpus?.length}
    <StatCard
      label={ui.snapshot.gpus[0].name}
      value={fmtPct(ui.snapshot.gpus[0].utilization ?? 0)}
      sub={
        ui.snapshot.gpus[0].memoryUsedBytes
          ? `${fmtBytes(ui.snapshot.gpus[0].memoryUsedBytes)} VRAM · ${ui.snapshot.gpus[0].source}`
          : ui.snapshot.gpus[0].source
      }
      history={series.gpu}
      color="var(--purple)"
    />
  {/if}
  <StatCard
    label="Network down"
    value={fmtBps(ui.snapshot?.net.rxBps ?? 0)}
    sub={ui.snapshot ? `up ${fmtBps(ui.snapshot.net.txBps)}` : ""}
    history={series.rx}
    color="var(--accent)"
  />
  <StatCard
    label="Network up"
    value={fmtBps(ui.snapshot?.net.txBps ?? 0)}
    sub=""
    history={series.tx}
    color="var(--amber)"
  />
  <StatCard
    label="Disk activity"
    value={fmtBps(ui.snapshot?.io.readBps ?? 0)}
    sub={ui.snapshot ? `write ${fmtBps(ui.snapshot.io.writeBps)} · ${ui.snapshot.io.activityPct.toFixed(0)}% busy` : ""}
    history={series.ioRead}
    color="var(--green)"
  />
  {#if ui.snapshot?.temps?.length}
    <StatCard
      label="Temperature ({ui.snapshot.temps[0].label})"
      value={ui.snapshot.temps[0].celsius.toFixed(0)}
      unit="°C"
      sub={ui.snapshot.temps.map((t) => `${t.label} ${t.celsius.toFixed(0)}°C`).join(" · ")}
      history={series.temp}
      color={ui.snapshot.temps[0].celsius > 80 ? "var(--red)" : "var(--amber)"}
    />
  {/if}
  <StatCard
    label="Battery"
    value={ui.snapshot?.battery.present
      ? `${ui.snapshot.battery.percent ?? 0}`
      : "—"}
    unit={ui.snapshot?.battery.present ? "%" : ""}
    sub={
      ui.snapshot?.battery.present
        ? ui.snapshot.battery.charging
          ? "Charging (AC)"
          : ui.snapshot.battery.secsRemaining
            ? `On battery · ${fmtDuration(ui.snapshot.battery.secsRemaining)} left`
            : "On battery"
        : "No battery"
    }
    color={ui.snapshot?.battery.charging ? "var(--green)" : "var(--amber)"}
  />
</div>

<div class="section-gap"></div>

<div class="card">
  <h3 style="margin: 0 0 10px; font-size: 14px">System</h3>
  <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0 40px">
    <div>
      <div class="kv"><span class="k">Uptime</span><span>{ui.snapshot ? fmtDuration(ui.snapshot.uptimeSecs) : "—"}</span></div>
      <div class="kv"><span class="k">Commit charge</span><span>{ui.snapshot?.memory.commitLimitBytes ? `${fmtBytes(ui.snapshot.memory.commitTotalBytes)} / ${fmtBytes(ui.snapshot.memory.commitLimitBytes)}` : "—"}</span></div>
      <div class="kv"><span class="k">Processes tracked</span><span>{ui.processes.length}</span></div>
    </div>
    <div>
      {#each ui.snapshot?.disks ?? [] as disk}
        <div class="kv">
          <span class="k">{disk.mount} ({disk.kind})</span>
          <span>{fmtBytes(disk.totalBytes - disk.freeBytes)} / {fmtBytes(disk.totalBytes)}</span>
        </div>
      {/each}
      {#if ui.snapshot && ui.snapshot.disks.length === 0}
        <div class="kv"><span class="k">Disks</span><span class="faint">none detected</span></div>
      {/if}
    </div>
  </div>
</div>
