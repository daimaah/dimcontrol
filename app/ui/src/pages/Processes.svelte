<script lang="ts">
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { ui } from "../lib/stores.svelte";
  import { fmtBytes, fmtBps, fmtDateTime } from "../lib/format";
  import Sparkline from "../components/Sparkline.svelte";
  import Icon from "../components/Icon.svelte";
  import { traffic } from "../lib/traffic.svelte";
  import {
    PRIORITY_CLASSES,
    type PriorityClass,
    type PriorityRule,
    type ProcessInfo,
  } from "../lib/types";

  let search = $state("");
  let grouped = $state(true);
  let sortKey = $state<keyof ProcessInfo>("cpuUsage");
  let sortDir = $state<1 | -1>(-1);
  let expandedPid = $state<number | null>(null);
  let expandedGroup = $state<string | null>(null);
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

  // ---- per-application grouping (AppControl-style) ----

  interface Group {
    key: string;
    name: string;
    path: string | null;
    publisher: string | null;
    signature: string | null;
    cpu: number;
    mem: number;
    net: number;
    conns: number;
    count: number;
    procs: ProcessInfo[];
    history: number[];
  }

  // Rolling per-app CPU history, fed from each processes tick.
  const historyByApp: Map<string, number[]> = new Map();
  const HISTORY_POINTS = 60;
  // Apps that have fully exited still leave entries here; cap the map so a
  // long session with many transient apps cannot grow it without bound.
  const HISTORY_MAX_APPS = 500;

  // Lowercased keys and basenames repeat across ticks — memoize both instead
  // of regex-splitting ~1000 paths on every update.
  const keyMemo = new Map<string, string>();
  const baseMemo = new Map<string, string>();
  function groupKey(p: ProcessInfo): string {
    const raw = p.path ?? `name:${p.name}`;
    let k = keyMemo.get(raw);
    if (k === undefined) {
      k = raw.toLowerCase();
      keyMemo.set(raw, k);
    }
    return k;
  }
  function basename(p: ProcessInfo): string {
    if (!p.path) return p.name;
    let b = baseMemo.get(p.path);
    if (b === undefined) {
      b = p.path.split(/[\\/]/).pop() ?? p.name;
      baseMemo.set(p.path, b);
    }
    return b;
  }

  // Worst authenticode verdict across a group's instances.
  function worstSignature(procs: ProcessInfo[]): string | null {
    let any: string | null = null;
    for (const p of procs) {
      if (p.signature === "untrusted") return "untrusted";
      if (p.signature === "unsigned") return "unsigned";
      if (p.signature === "valid" && any === null) any = "valid";
    }
    return any;
  }

  function sigBadge(sig: string | null): { icon: string; text: string; color: string } | null {
    if (sig === "valid") return { icon: "check", text: "Signed", color: "var(--green)" };
    if (sig === "unsigned") return { icon: "warn", text: "Unsigned", color: "var(--amber)" };
    if (sig === "untrusted") return { icon: "x", text: "Untrusted", color: "var(--red)" };
    return null;
  }

  const groups = $derived.by(() => {
    const map = new Map<string, Group>();
    for (const p of ui.processes) {
      const key = groupKey(p);
      let g = map.get(key);
      if (!g) {
        g = { key, name: basename(p), path: p.path ?? null, publisher: null, signature: null, cpu: 0, mem: 0, net: 0, conns: 0, count: 0, procs: [], history: [] };
        map.set(key, g);
      }
      g.cpu += p.cpuUsage;
      g.mem += p.memoryBytes;
      g.net += p.netBps;
      g.conns += p.connections?.length ?? 0;
      g.count += 1;
      g.procs.push(p);
    }
    for (const g of map.values()) {
      g.signature = worstSignature(g.procs);
      g.publisher = g.procs.find((p) => p.publisher)?.publisher ?? null;
    }
    const arr = [...map.values()];
    for (const g of arr) {
      let h = historyByApp.get(g.key);
      if (!h) {
        h = [];
        historyByApp.set(g.key, h);
        if (historyByApp.size > HISTORY_MAX_APPS) {
          const oldest = historyByApp.keys().next().value;
          if (oldest !== undefined) historyByApp.delete(oldest);
        }
      }
      h.push(g.cpu);
      if (h.length > HISTORY_POINTS) h.shift();
      // Fresh array: the sparkline's update effect compares references, and
      // mutating the same array in place would never trigger it.
      g.history = [...h];
    }
    arr.sort((a, b) => b.cpu - a.cpu);
    return arr;
  });

  const visibleGroups = $derived.by(() => {
    const q = search.trim().toLowerCase();
    if (!q) return groups;
    return groups.filter(
      (g) => g.name.toLowerCase().includes(q) || (g.path ?? "").toLowerCase().includes(q),
    );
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
  <button
    class="btn"
    class:primary={grouped}
    title="Aggregate processes that share the same executable"
    onclick={() => (grouped = !grouped)}
  >
    {grouped ? " Grouped by app" : "Flat list"}
  </button>
  <span class="spacer"></span>
  {#if error}
    <span style="color: var(--red); font-size: 12.5px">{error}</span>
  {/if}
  {#if notice}
    <span style="color: var(--green); font-size: 12.5px">{notice}</span>
  {/if}
</div>

{#if grouped}
  <div class="card" style="padding: 0; overflow: auto; max-height: calc(100vh - 210px)">
    <table>
      <thead>
        <tr>
          <th class="no-sort">App</th>
          <th class="num">CPU</th>
          <th class="num">Memory</th>
          <th class="no-sort num">Net</th>
          <th class="no-sort">History</th>
          <th class="no-sort num">Pin</th>
        </tr>
      </thead>
      <tbody>
        {#each visibleGroups as g (g.key)}
          <tr
            class:expanded={expandedGroup === g.key}
            onclick={() => (expandedGroup = expandedGroup === g.key ? null : g.key)}
            style="cursor: pointer"
          >
            <td>
              <span style="font-weight: 600">{g.name}</span>
              {#if g.count > 1}
                <span class="count-badge" style="margin-left: 6px">×{g.count}</span>
              {/if}
              {#if sigBadge(g.signature)}
                <span
                  class="sig"
                  style="color: {sigBadge(g.signature)!.color}; margin-left: 6px"
                  title="Authenticode: {g.signature}"
                >
                  <Icon name={sigBadge(g.signature)!.icon} size={11} />
                  {sigBadge(g.signature)!.text}
                </span>
              {/if}
              {#if g.publisher}
                <div class="faint" style="font-size: 11.5px">{g.publisher}</div>
              {/if}
              {#if g.path}
                <div
                  class="faint mono path-clip"
                  style="opacity: 0.7; user-select: text"
                  title={g.path}
                >
                  {g.path}
                </div>
              {/if}
            </td>
            <td class="num" style={g.cpu > 20 ? "color: var(--amber)" : ""}>
              {g.cpu.toFixed(1)}%
            </td>
            <td class="num">
              {fmtBytes(g.mem)}
              <span class="faint">{((100 * g.mem) / totalMem).toFixed(1)}%</span>
            </td>
            <td class="num">
              {#if traffic.active && g.path && traffic.rates.get(g.path.toLowerCase())}
                {@const r = traffic.rates.get(g.path.toLowerCase())!}
                {#if r.down + r.up >= 1}
                  <div style="white-space: nowrap">↓ {fmtBps(r.down)}</div>
                  <div style="white-space: nowrap; color: var(--amber)">↑ {fmtBps(r.up)}</div>
                {/if}
              {:else if g.net >= 1}
                <div title="IO-counter estimate (combined directions){traffic.active ? ' — exact rates unavailable for this app' : ''}">
                  {#if traffic.active}<span class="faint">~</span>{/if}<span style="color: var(--amber)">{fmtBps(g.net)}</span>
                </div>
              {/if}
              <span class="faint">{g.conns || ""}</span>
            </td>
            <td style="width: 140px">
              <Sparkline values={g.history} height={26} />
            </td>
            <td class="num">
              {#if g.path}
                <button
                  class="btn sm"
                  class:primary={isPinned(g.path)}
                  title={isPinned(g.path)
                    ? "Pinned — click to remove the pinning rule"
                    : "Pin this app's current priority: re-applied on every launch"}
                  onclick={(e) => {
                    e.stopPropagation();
                    const first = g.procs.find((p) => p.priorityClass);
                    if (first) togglePin(first);
                  }}
                >
                  <Icon name="pin" size={12} />
                  {isPinned(g.path) ? "Pinned" : "Pin"}
                </button>
              {/if}
            </td>
          </tr>
          {#if expandedGroup === g.key}
            {#each g.procs as p (p.pid)}
              <tr
                class:expanded={expandedPid === p.pid}
                onclick={() => (expandedPid = expandedPid === p.pid ? null : p.pid)}
                style="cursor: pointer; background: var(--bg-soft)"
              >
                <td style="padding-left: 28px">
                  <span class="faint mono">{p.pid}</span> {p.name}
                </td>
                <td class="num">{p.cpuUsage.toFixed(1)}%</td>
                <td class="num">{fmtBytes(p.memoryBytes)}</td>
                <td class="num faint">{p.connections?.length || ""}</td>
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
                <td class="num">
                  <button
                    class="btn sm danger"
                    onclick={(e) => {
                      e.stopPropagation();
                      endTask(p);
                    }}
                  >
                    End task
                  </button>
                </td>
              </tr>
              {#if expandedPid === p.pid}
                <tr>
                  <td colspan="6" style="background: var(--bg-soft)">
                    {#if p.path}
                      <div class="mono muted" style="margin-bottom: 8px; user-select: text">
                        {p.path}
                      </div>
                    {/if}
                    {#if (p.connections?.length ?? 0) === 0}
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
                          {#each p.connections ?? [] as c, i (i)}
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
            {/each}
          {/if}
        {:else}
          <tr>
            <td colspan="6" class="faint" style="text-align: center; padding: 24px">
              No processes match “{search}”.
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{:else}
  <div class="card" style="padding: 0; overflow: auto; max-height: calc(100vh - 210px)">
    <table>
      <thead>
        <tr>
          <th
            aria-sort={sortKey === "name" ? (sortDir === 1 ? "ascending" : "descending") : undefined}
            onclick={() => setSort("name")}>Name</th
          >
          <th class="no-sort">Publisher</th>
          <th
            class="num"
            aria-sort={sortKey === "pid" ? (sortDir === 1 ? "ascending" : "descending") : undefined}
            onclick={() => setSort("pid")}>PID</th
          >
          <th
            class="num"
            aria-sort={sortKey === "cpuUsage" ? (sortDir === 1 ? "ascending" : "descending") : undefined}
            onclick={() => setSort("cpuUsage")}>CPU</th
          >
          <th
            class="num"
            aria-sort={sortKey === "memoryBytes" ? (sortDir === 1 ? "ascending" : "descending") : undefined}
            onclick={() => setSort("memoryBytes")}>Memory</th
          >
          <th
            class="num"
            aria-sort={sortKey === "diskReadBps" ? (sortDir === 1 ? "ascending" : "descending") : undefined}
            onclick={() => setSort("diskReadBps")}>Disk R</th
          >
          <th
            class="num"
            aria-sort={sortKey === "diskWriteBps" ? (sortDir === 1 ? "ascending" : "descending") : undefined}
            onclick={() => setSort("diskWriteBps")}>Disk W</th
          >
          <th
            class="num"
            aria-sort={sortKey === "netBps" ? (sortDir === 1 ? "ascending" : "descending") : undefined}
            onclick={() => setSort("netBps")}>Net</th
          >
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
            <td>
              {#if p.publisher || sigBadge(p.signature)}
                <span style="font-size: 12px">{p.publisher ?? ""}</span>
                {#if sigBadge(p.signature)}
                  <span
                    class="sig"
                    style="color: {sigBadge(p.signature)!.color}; margin-left: 6px"
                    title="Authenticode: {p.signature}"
                  >
                    <Icon name={sigBadge(p.signature)!.icon} size={11} />
                    {sigBadge(p.signature)!.text}
                  </span>
                {/if}
              {:else}
                <span class="faint">—</span>
              {/if}
            </td>
            <td class="num faint mono">{p.pid}</td>
            <td class="num" style={p.cpuUsage > 20 ? "color: var(--amber)" : ""}>
              {p.cpuUsage.toFixed(1)}%
            </td>
            <td class="num">
              {fmtBytes(p.memoryBytes)}
              <span class="faint">{((100 * p.memoryBytes) / totalMem).toFixed(1)}%</span>
            </td>
            <td class="num faint">{fmtBps(p.diskReadBps)}</td>
            <td class="num faint">{fmtBps(p.diskWriteBps)}</td>
            <td class="num">
              {#if traffic.active && p.path && traffic.rates.get(p.path.toLowerCase())}
                {@const r = traffic.rates.get(p.path.toLowerCase())!}
                {#if r.down + r.up >= 1}
                  <div style="white-space: nowrap">↓ {fmtBps(r.down)}</div>
                  <div style="white-space: nowrap; color: var(--amber)">↑ {fmtBps(r.up)}</div>
                {/if}
              {:else if p.netBps >= 1}
                <div title="IO-counter estimate (combined directions){traffic.active ? ' — exact rates unavailable for this app' : ''}">
                  {#if traffic.active}<span class="faint">~</span>{/if}<span style="color: var(--amber)">{fmtBps(p.netBps)}</span>
                </div>
              {/if}
              <span class="faint">{p.connections?.length || ""}</span>
            </td>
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
                  class="btn sm"
                  class:primary={isPinned(p.path)}
                  title={isPinned(p.path)
                    ? "Pinned — click to remove the pinning rule"
                    : "Pin this priority class: re-applied on every launch"}
                  disabled={prioBusy !== null}
                  onclick={(e) => {
                    e.stopPropagation();
                    togglePin(p);
                  }}
                >
                  <Icon name="pin" size={12} />
                  {isPinned(p.path) ? "Pinned" : "Pin"}
                </button>
              {/if}
            </td>
            <td class="num">
              <button
                class="btn sm danger"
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
              <td colspan="11" style="background: var(--bg-soft)">
                {#if p.path}
                  <div class="mono muted" style="margin-bottom: 8px; user-select: text">
                    {p.path}
                  </div>
                {/if}
                {#if (p.connections?.length ?? 0) === 0}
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
                      {#each p.connections ?? [] as c, i (i)}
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
            <td colspan="11" class="faint" style="text-align: center; padding: 24px">
              No processes match “{search}”.
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<div class="card" style="margin-top: 16px">
  <div class="flex-row" style="margin-bottom: 10px">
    <strong>Priority pinning rules ({rules.length})</strong>
    <span class="spacer"></span>
    <button class="btn sm" onclick={loadRules}>Refresh</button>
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
            <td title={rule.appPath}>
              <span class="mono path-clip" style="user-select: text">{rule.appPath}</span>
            </td>
            <td>{PRIORITY_CLASSES.find((c) => c.value === rule.priority)?.label ?? rule.priority}</td>
            <td class="faint">{fmtDateTime(rule.updatedMs)}</td>
            <td class="num">
              <button class="btn sm" onclick={() => removeRule(rule.appPath)}>Remove</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <div class="faint" style="text-align: center; padding: 18px">
      No pinned priorities — press Pin on a process row above.
    </div>
  {/if}
</div>
