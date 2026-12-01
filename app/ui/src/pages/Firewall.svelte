<script lang="ts">
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { ui } from "../lib/stores.svelte";
  import { fmtDateTime } from "../lib/format";
  import type { FirewallStatus } from "../lib/types";

  let status = $state<FirewallStatus | null>(null);
  let busy = $state<string | null>(null);
  let error = $state("");
  let notice = $state("");
  let filter = $state("");
  let manualPath = $state("");

  // Running apps with a known path, for the picker.
  const candidates = $derived.by(() => {
    const seen = new Map<string, string>();
    for (const p of ui.processes) {
      const path = p.path;
      if (!path || seen.has(path.toLowerCase())) continue;
      seen.set(path.toLowerCase(), path);
    }
    const q = filter.trim().toLowerCase();
    let list = [...seen.values()].sort((a, b) => a.localeCompare(b));
    if (q) list = list.filter((p) => p.toLowerCase().includes(q) || p.split("\\").pop()!.toLowerCase().includes(q));
    return list;
  });

  async function refresh(): Promise<void> {
    status = await cmd<FirewallStatus>("firewall_status").catch(() => null);
  }

  async function apply(appPath: string, blocked: boolean): Promise<void> {
    busy = appPath;
    error = "";
    notice = "";
    try {
      status = await cmd<FirewallStatus>("firewall_set_block", { appPath, blocked });
      notice = blocked
        ? `Blocked ${appPath.split("\\").pop()} — persistent WFP filters applied.`
        : `Unblocked ${appPath.split("\\").pop()}.`;
    } catch (e) {
      error = String(e);
    } finally {
      busy = null;
    }
  }

  async function remove(appPath: string): Promise<void> {
    busy = appPath;
    error = "";
    notice = "";
    try {
      status = await cmd<FirewallStatus>("firewall_remove_rule", { appPath });
      notice = `Removed rule for ${appPath.split("\\").pop()}.`;
    } catch (e) {
      error = String(e);
    } finally {
      busy = null;
    }
  }

  function ruleFor(path: string): FirewallStatus["rules"][number] | undefined {
    return status?.rules.find((r) => r.appPath.toLowerCase() === path.toLowerCase());
  }

  onMount(() => {
    refresh();
  });
</script>

<h1 class="page-title">Firewall</h1>
<p class="page-sub">
  Per-app internet blocking via the Windows Filtering Platform — no kernel
  driver. Blocks are persistent and survive reboots.
</p>

{#if status && !status.helperFound}
  <div class="paused-banner" style="border-color: rgba(248,113,113,.4); background: rgba(248,113,113,.1); color: var(--red)">
    ⚠ dimcontrol-firewall-helper.exe was not found next to the app — rebuild the workspace to enable the firewall.
  </div>
{/if}
{#if error}
  <div class="paused-banner" style="border-color: rgba(248,113,113,.4); background: rgba(248,113,113,.1); color: var(--red)">
    ⚠ {error}
  </div>
{/if}
{#if notice}
  <div class="paused-banner" style="border-color: rgba(52,211,153,.4); background: rgba(52,211,153,.1); color: var(--green)">
    ✓ {notice}
  </div>
{/if}

<div class="card" style="margin-bottom: 16px">
  <div class="flex-row">
    <input
      type="text"
      placeholder="Path to an executable, or search running apps below…"
      bind:value={manualPath}
      style="flex: 1"
    />
    <button
      class="btn danger"
      disabled={busy !== null || manualPath.trim().length === 0}
      onclick={() => apply(manualPath.trim(), true).then(() => (manualPath = ""))}
    >
      {busy === manualPath.trim() ? "Applying…" : "Block app"}
    </button>
  </div>
  <div class="setting-desc" style="margin-top: 8px">
    Applying a rule triggers one UAC prompt (the helper runs elevated once) and
    installs persistent WFP filters on the outbound + inbound layers, IPv4 + IPv6.
  </div>
</div>

<div class="card" style="margin-bottom: 16px">
  <div class="flex-row" style="margin-bottom: 10px">
    <strong>Running apps</strong>
    <input type="text" placeholder="Filter…" bind:value={filter} style="width: 240px" />
    <span class="spacer"></span>
    <span class="faint" style="font-size: 12px">{candidates.length} apps with a known path</span>
  </div>
  <div style="max-height: 220px; overflow-y: auto">
    <table style="font-size: 12.5px">
      <thead>
        <tr>
          <th class="no-sort">Executable</th>
          <th class="no-sort">State</th>
          <th class="no-sort"></th>
        </tr>
      </thead>
      <tbody>
        {#each candidates as path (path)}
          {@const rule = ruleFor(path)}
          <tr>
            <td title={path}>{path.split("\\").pop()} <span class="faint">{path}</span></td>
            <td>
              {#if rule?.blocked}
                <span style="color: var(--red); font-weight: 600">Blocked</span>
              {:else}
                <span class="muted">Allowed</span>
              {/if}
            </td>
            <td class="num">
              {#if rule?.blocked}
                <button
                  class="btn"
                  style="padding: 3px 10px; font-size: 12px"
                  disabled={busy !== null}
                  onclick={() => apply(path, false)}
                >
                  Unblock
                </button>
              {:else}
                <button
                  class="btn danger"
                  style="padding: 3px 10px; font-size: 12px"
                  disabled={busy !== null}
                  onclick={() => apply(path, true)}
                >
                  {busy === path ? "Applying…" : "Block"}
                </button>
              {/if}
            </td>
          </tr>
        {:else}
          <tr>
            <td colspan="3" class="faint" style="text-align: center; padding: 18px">
              No running apps with a known path — start something, or use the path box above.
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

<div class="card">
  <div class="flex-row" style="margin-bottom: 10px">
    <strong>Rules ({status?.rules.length ?? 0})</strong>
    <span class="spacer"></span>
    {#if status?.activeBlocked?.length}
      <span class="faint" style="font-size: 12px">
        {status.activeBlocked.length} active in WFP · as of
        {status.statusUpdatedMs ? fmtDateTime(status.statusUpdatedMs) : "—"}
      </span>
    {/if}
    <button class="btn" style="padding: 4px 12px; font-size: 12px" onclick={refresh}>Refresh</button>
  </div>
  {#if status && status.rules.length > 0}
    <table>
      <thead>
        <tr>
          <th class="no-sort">Executable path</th>
          <th class="no-sort">State</th>
          <th class="no-sort">Changed</th>
          <th class="no-sort num">Live</th>
          <th class="no-sort num">Action</th>
        </tr>
      </thead>
      <tbody>
        {#each status.rules as rule (rule.appPath)}
          <tr>
            <td style="user-select: text">{rule.appPath}</td>
            <td>
              {#if rule.blocked}
                <span style="color: var(--red); font-weight: 600">Blocked</span>
              {:else}
                <span class="muted">Allowed</span>
              {/if}
            </td>
            <td class="faint">{fmtDateTime(rule.updatedMs)}</td>
            <td class="num">
              {#if status.activeBlocked.some((p) => p.toLowerCase() === rule.appPath.toLowerCase())}
                <span style="color: var(--green)">✓ active</span>
              {:else}
                <span class="faint">—</span>
              {/if}
            </td>
            <td class="num">
              {#if rule.blocked}
                <button
                  class="btn"
                  style="padding: 3px 10px; font-size: 12px"
                  disabled={busy !== null}
                  onclick={() => apply(rule.appPath, false)}
                >
                  Unblock
                </button>
              {:else}
                <button
                  class="btn danger"
                  style="padding: 3px 10px; font-size: 12px"
                  disabled={busy !== null}
                  onclick={() => apply(rule.appPath, true)}
                >
                  Block
                </button>
              {/if}
              <button
                class="btn danger"
                style="padding: 3px 10px; font-size: 12px"
                title="Remove the rule and unblock (if blocked)"
                disabled={busy !== null}
                onclick={() => apply(rule.appPath, false).then(() => remove(rule.appPath))}
              >
                ✕
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <div class="faint" style="text-align: center; padding: 24px">
      No rules yet — block an app above.
    </div>
  {/if}
</div>
