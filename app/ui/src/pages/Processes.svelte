<script lang="ts">
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { ui } from "../lib/stores.svelte";
  import { fmtBytes, fmtBps, fmtDateTime } from "../lib/format";
  import {
    PRIORITY_CLASSES,
    type PriorityClass,
    type PriorityRule,
    type ProcessInfo,
  } from "../lib/types";

  let search = $state("");
  let sortKey = $state<keyof ProcessInfo>("cpuUsage");
  let sortDir = $state<1 | -1>(-1);
  let expandedPid = $state<number | null>(null);
  let ending = $state<number | null>(null);
  let error = $state("");
  let notice = $state("");
  let rules = $state<PriorityRule[]>([]);
  let prioBusy = $state<string | null>(null);
  // Per-pid selected class in the row dropdown (falls back to the live class).
  let sel = $state<Record<number, PriorityClass>>({});

  const totalMem = $derived(ui.snapshot?.memory.totalBytes ?? 1);

  const isPinned = (path: string | null): boolean =>
    !!path && rules.some((r) => r.appPath.toLowerCase() === path.toLowerCase());

  async function loadRules(): Promise<void> {
    rules = await cmd<PriorityRule[]>("priority_rules").catch(() => []);
  }
  onMount(() => {
    loadRules();
  });

  async function setPriority(p: ProcessInfo, cls: PriorityClass): Promise<void> {
    sel[p.pid] = cls;
    prioBusy = String(p.pid);
    error = "";
    try {
      await cmd("set_process_priority", { pid: p.pid, priority: cls });
      notice = `${p.name} → ${PRIORITY_CLASSES.find((c) => c.value === cls)?.label}`;
    } catch (e) {
      error = String(e);
    } finally {
      prioBusy = null;
    }
    setTimeout(() => (notice = ""), 4000);
  }

  async function togglePin(p: ProcessInfo): Promise<void> {
    const path = p.path;
    if (!path) return;
    const classFor = sel[p.pid] ?? p.priorityClass ?? "normal";
    prioBusy = path;
    error = "";
    notice = "";
    try {
      if (isPinned(path)) {
        rules = await cmd<PriorityRule[]>("set_priority_rule", {
          appPath: path,
          priority: null,
        });
        notice = `Unpinned ${p.name}.`;
      } else {
        rules = await cmd<PriorityRule[]>("set_priority_rule", {
          appPath: path,
          priority: classFor,
        });
        notice = `Pinned ${p.name} to ${classFor} — re-applied on every launch while DimControl runs.`;
      }
    } catch (e) {
      error = String(e);
    } finally {
      prioBusy = null;
    }
  }

  async function removeRule(path: string): Promise<void> {
    rules = await cmd<PriorityRule[]>("set_priority_rule", {
      appPath: path,
      priority: null,
    }).catch(() => rules);
  }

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
  {ui.processes.length} processes · click a row to inspect connections ·
  change a process's priority class or pin it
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
  {#if notice}
    <span style="color: var(--green); font-size: 12.5px">{notice}</span>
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
        <th class="no-sort">Priority</th>
        <th class="no-sort"></th>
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
          <td>
            <select
              style="padding: 2px 6px; font-size: 11.5px"
              disabled={prioBusy !== null}
              value={sel[p.pid] ?? p.priorityClass ?? "normal"}
              onchange={(e) => setPriority(p, e.currentTarget.value as PriorityClass)}
            >
              {#each PRIORITY_CLASSES as c}
                <option value={c.value}>{c.label}</option>
              {/each}
            </select>
          </td>
          <td>
            {#if p.path}
              <button
                class="btn"
                class:primary={isPinned(p.path)}
                style="padding: 2px 8px; font-size: 12px"
                title={isPinned(p.path)
                  ? "Pinned — click to remove the pinning rule"
                  : "Pin this priority class: re-applied on every launch"}
                disabled={prioBusy !== null}
                onclick={(e) => {
                  e.stopPropagation();
                  togglePin(p);
                }}
              >
                {isPinned(p.path) ? "📌 Pinned" : "📌 Pin"}
              </button>
            {/if}
          </td>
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
            <td colspan="10" style="background: var(--bg-soft)">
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
          <td colspan="10" class="faint" style="text-align: center; padding: 24px">
            No processes match “{search}”.
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<div class="card" style="margin-top: 16px">
  <div class="flex-row" style="margin-bottom: 10px">
    <strong>Priority pinning rules ({rules.length})</strong>
    <span class="spacer"></span>
    <button class="btn" style="padding: 4px 12px; font-size: 12px" onclick={loadRules}>
      Refresh
    </button>
  </div>
  <div class="setting-desc" style="margin-bottom: 10px">
    Pinned priorities are re-applied automatically every couple of seconds —
    including after the app relaunches — for as long as DimControl runs.
  </div>
  {#if rules.length > 0}
    <table style="font-size: 12.5px">
      <thead>
        <tr>
          <th class="no-sort">Executable path</th>
          <th class="no-sort">Priority</th>
          <th class="no-sort">Changed</th>
          <th class="no-sort num">Action</th>
        </tr>
      </thead>
      <tbody>
        {#each rules as rule (rule.appPath)}
          <tr>
            <td style="user-select: text">{rule.appPath}</td>
            <td>{PRIORITY_CLASSES.find((c) => c.value === rule.priority)?.label ?? rule.priority}</td>
            <td class="faint">{fmtDateTime(rule.updatedMs)}</td>
            <td class="num">
              <button
                class="btn"
                style="padding: 2px 10px; font-size: 12px"
                onclick={() => removeRule(rule.appPath)}
              >
                Remove
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <div class="faint" style="text-align: center; padding: 18px">
      No pinned priorities — press 📌 Pin on a process row above.
    </div>
  {/if}
</div>
