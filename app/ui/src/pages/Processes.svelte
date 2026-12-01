<script lang="ts">
  import { cmd } from "../lib/bridge";
  import { ui } from "../lib/stores.svelte";
  import { fmtBytes, fmtBps } from "../lib/format";
  import type { ProcessInfo } from "../lib/types";

  let search = $state("");
  let sortKey = $state<keyof ProcessInfo>("cpuUsage");
  let sortDir = $state<1 | -1>(-1);
  let expandedPid = $state<number | null>(null);
  let ending = $state<number | null>(null);
  let error = $state("");

  const totalMem = $derived(ui.snapshot?.memory.totalBytes ?? 1);

  const filtered = $derived.by(() => {
    const q = search.trim().toLowerCase();
    let list = ui.processes;
    if (q) {
      list = list.filter(
        (p) => p.name.toLowerCase().includes(q) || (p.path ?? "").toLowerCase().includes(q),
      );
    }
    const copy = [...list];
    copy.sort((a, b) => {
      const av = a[sortKey];
      const bv = b[sortKey];
      const cmp =
        typeof av === "number" && typeof bv === "number"
          ? av - bv
          : String(av).localeCompare(String(bv));
      return cmp * sortDir;
    });
    return copy;
  });

  function setSort(key: keyof ProcessInfo): void {
    if (sortKey === key) {
      sortDir = sortDir === 1 ? -1 : 1;
    } else {
      sortKey = key;
      sortDir = -1;
    }
  }

  async function endTask(p: ProcessInfo): Promise<void> {
    if (!confirm(`End task "${p.name}" (PID ${p.pid})? This forcefully terminates the process.`)) {
      return;
    }
    ending = p.pid;
    error = "";
    try {
      await cmd("end_task", { pid: p.pid });
    } catch (e) {
      error = String(e);
    } finally {
      ending = null;
    }
  }
</script>

<h1 class="page-title">Processes</h1>
<p class="page-sub">
  {ui.processes.length} processes · click a row to inspect connections
</p>

<div class="flex-row" style="margin-bottom: 14px">
  <input
    type="text"
    placeholder="Filter by name or path…"
    bind:value={search}
    style="width: 320px"
  />
  {#if error}
    <span style="color: var(--red); font-size: 12.5px">{error}</span>
  {/if}
</div>

<div class="card" style="padding: 0; overflow: auto; max-height: calc(100vh - 210px)">
  <table>
    <thead>
      <tr>
        <th onclick={() => setSort("name")}>Name</th>
        <th class="num" onclick={() => setSort("pid")}>PID</th>
        <th class="num" onclick={() => setSort("cpuUsage")}>CPU</th>
        <th class="num" onclick={() => setSort("memoryBytes")}>Memory</th>
        <th class="num" onclick={() => setSort("diskReadBps")}>Disk R</th>
        <th class="num" onclick={() => setSort("diskWriteBps")}>Disk W</th>
        <th class="no-sort num">Net</th>
        <th class="no-sort"></th>
      </tr>
    </thead>
    <tbody>
      {#each filtered as p (p.pid)}
        <tr
          class:expanded={expandedPid === p.pid}
          onclick={() => (expandedPid = expandedPid === p.pid ? null : p.pid)}
          style="cursor: pointer"
        >
          <td title={p.path ?? p.name}>{p.name}</td>
          <td class="num faint">{p.pid}</td>
          <td class="num" style={p.cpuUsage > 20 ? "color: var(--amber)" : ""}>
            {p.cpuUsage.toFixed(1)}%
          </td>
          <td class="num">
            {fmtBytes(p.memoryBytes)}
            <span class="faint">{((100 * p.memoryBytes) / totalMem).toFixed(1)}%</span>
          </td>
          <td class="num faint">{fmtBps(p.diskReadBps)}</td>
          <td class="num faint">{fmtBps(p.diskWriteBps)}</td>
          <td class="num faint">{p.connections.length || ""}</td>
          <td class="num">
            <button
              class="btn danger"
              style="padding: 3px 10px; font-size: 12px"
              disabled={ending === p.pid}
              onclick={(e) => {
                e.stopPropagation();
                endTask(p);
              }}
            >
              {ending === p.pid ? "…" : "End task"}
            </button>
          </td>
        </tr>
        {#if expandedPid === p.pid}
          <tr>
            <td colspan="8" style="background: var(--bg-soft)">
              {#if p.path}
                <div style="font-size: 12px; color: var(--muted); margin-bottom: 8px">
                  {p.path}
                </div>
              {/if}
              {#if p.connections.length === 0}
                <div class="faint" style="font-size: 12.5px">No network connections.</div>
              {:else}
                <table style="font-size: 12px">
                  <thead>
                    <tr>
                      <th class="no-sort">Proto</th>
                      <th class="no-sort">Local</th>
                      <th class="no-sort">Remote</th>
                      <th class="no-sort">State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each p.connections as c, i (i)}
                      <tr>
                        <td style="text-transform: uppercase">{c.proto}</td>
                        <td>{c.local}</td>
                        <td>{c.remote ?? "—"}</td>
                        <td class="muted">{c.state ?? "—"}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {/if}
            </td>
          </tr>
        {/if}
      {:else}
        <tr>
          <td colspan="8" class="faint" style="text-align: center; padding: 24px">
            No processes match “{search}”.
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>
