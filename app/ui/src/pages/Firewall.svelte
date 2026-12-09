<script lang="ts">
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { ui } from "../lib/stores.svelte";
  import { fmtBytes, fmtDateTime } from "../lib/format";
  import type { FirewallActivity, FirewallStatus } from "../lib/types";
  import Icon from "../components/Icon.svelte";
  import EmptyState from "../components/EmptyState.svelte";
  import Sparkline from "../components/Sparkline.svelte";

  interface FirewallProfile {
    name: string;
    rules: number;
    savedMs: number;
  }

  let status = $state<FirewallStatus | null>(null);
  let activity = $state<FirewallActivity[]>([]);
  let busy = $state<string | null>(null);
  let error = $state("");
  let notice = $state("");
  let filter = $state("");
  let manualPath = $state("");
  let profiles = $state<FirewallProfile[]>([]);
  let profileName = $state("");
  let profileBusy = $state("");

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
    activity = await cmd<FirewallActivity[]>("firewall_activity").catch(() => []);
    profiles = await cmd<FirewallProfile[]>("firewall_profiles").catch(() => []);
  }

  async function saveProfile(): Promise<void> {
    const name = profileName.trim();
    if (!name) return;
    profileBusy = name;
    error = "";
    notice = "";
    try {
      const res = await cmd<{ profiles: FirewallProfile[] }>("firewall_profile_save", {
        name,
      });
      profiles = res.profiles;
      notice = `Snapshot saved as profile "${name}" (${status?.rules.length ?? 0} rules).`;
      profileName = "";
    } catch (e) {
      error = String(e);
    } finally {
      profileBusy = "";
    }
  }

  async function applyProfile(name: string): Promise<void> {
    if (!confirm(`Apply profile "${name}"? It REPLACES the current rules (one UAC prompt).`)) {
      return;
    }
    profileBusy = name;
    error = "";
    notice = "";
    try {
      const res = await cmd<{ profiles: FirewallProfile[]; status: FirewallStatus }>(
        "firewall_profile_apply",
        { name },
      );
      profiles = res.profiles;
      status = res.status;
      notice = `Profile "${name}" applied.`;
    } catch (e) {
      error = String(e);
    } finally {
      profileBusy = "";
    }
  }

  async function deleteProfile(name: string): Promise<void> {
    profileBusy = name;
    try {
      profiles = await cmd<FirewallProfile[]>("firewall_profile_delete", { name });
    } catch (e) {
      error = String(e);
    } finally {
      profileBusy = "";
    }
  }

  function activityFor(path: string): FirewallActivity | undefined {
    return activity.find((a) => a.appPath.toLowerCase() === path.toLowerCase());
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

  let cleaningUp = $state(false);
  async function cleanup(): Promise<void> {
    cleaningUp = true;
    error = "";
    notice = "";
    try {
      const before = status?.rules.length ?? 0;
      status = await cmd<FirewallStatus>("firewall_cleanup");
      notice = `Removed ${before - (status.rules.length ?? 0)} rule(s) for uninstalled apps.`;
      await refresh();
    } catch (e) {
      error = String(e);
    } finally {
      cleaningUp = false;
    }
  }

  const uninstalledCount = $derived(
    activity.filter((a) => a.status === "uninstalled").length,
  );

  function verdictChip(a: FirewallActivity | undefined): string {
    const v = a?.verdict;
    if (!v) return "—";
    if (v.verdict === "malicious") return `${v.positives}/${v.total} malicious`;
    if (v.verdict === "suspicious") return `${v.positives}/${v.total} suspicious`;
    if (v.verdict === "clean") return `${v.total - v.positives}/${v.total} clean`;
    return `${v.positives}/${v.total}`;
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
  <div class="banner error">
    <Icon name="warn" size={14} />
    <span>
      dimcontrol-firewall-helper.exe was not found next to the app — rebuild the
      workspace to enable the firewall.
    </span>
  </div>
{/if}
{#if error}
  <div class="banner error">
    <Icon name="warn" size={14} />
    <span style="user-select: text">{error}</span>
  </div>
{/if}
{#if notice}
  <div class="banner ok">
    <Icon name="check" size={14} />
    <span>{notice}</span>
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
            <td title={path}>
              {path.split("\\").pop()}
              <span class="faint mono path-clip" style="max-width: 34ch">{path}</span>
            </td>
            <td>
              {#if rule?.blocked}
                <span style="color: var(--red); font-weight: 600">Blocked</span>
              {:else}
                <span class="muted">Allowed</span>
              {/if}
            </td>
            <td class="num">
              {#if rule?.blocked}
                <button class="btn sm" disabled={busy !== null} onclick={() => apply(path, false)}>
                  Unblock
                </button>
              {:else}
                <button
                  class="btn sm danger"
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
    {#if uninstalledCount > 0}
      <button
        class="btn"
        style="padding: 4px 12px; font-size: 12px"
        title="Remove rules whose executables no longer exist (one UAC prompt)"
        disabled={cleaningUp}
        onclick={cleanup}
      >
        {cleaningUp ? "Cleaning…" : `Clean up ${uninstalledCount} uninstalled`}
      </button>
    {/if}
    <button class="btn" style="padding: 4px 12px; font-size: 12px" onclick={refresh}>Refresh</button>
  </div>
  {#if status && status.rules.length > 0}
    <table>
      <thead>
        <tr>
          <th class="no-sort">Executable path</th>
          <th class="no-sort">State</th>
          <th class="no-sort">Reputation</th>
          <th class="no-sort">Traffic (60 min)</th>
          <th class="no-sort num">In/Out</th>
          <th class="no-sort num">Live</th>
          <th class="no-sort num">Action</th>
        </tr>
      </thead>
      <tbody>
        {#each status.rules as rule (rule.appPath)}
          {@const act = activityFor(rule.appPath)}
          <tr>
            <td title={rule.appPath}>
              <span class="mono path-clip" style="user-select: text">{rule.appPath}</span>
              {#if act?.status === "uninstalled"}
                <span class="chip" title="The executable no longer exists on disk">uninstalled</span>
              {/if}
            </td>
            <td>
              {#if rule.blocked}
                <span style="color: var(--red); font-weight: 600">Blocked</span>
              {:else}
                <span class="muted">Allowed</span>
              {/if}
            </td>
            <td title="VirusTotal verdict (hash-only lookups; opt-in API key in Settings)">
              {#if act?.verdict?.verdict === "malicious"}
                <span style="color: var(--red); font-weight: 600">{verdictChip(act)}</span>
              {:else if act?.verdict?.verdict === "suspicious"}
                <span style="color: var(--amber); font-weight: 600">{verdictChip(act)}</span>
              {:else if act?.verdict}
                <span style="color: var(--green)">{verdictChip(act)}</span>
              {:else}
                <span class="faint">—</span>
              {/if}
            </td>
            <td style="width: 140px">
              {#if act && act.sparkline.some((v) => v > 0)}
                <div style="display: flex; align-items: center; gap: 8px">
                  <div style="width: 90px">
                    <Sparkline values={act.sparkline} color="var(--accent)" height={20} />
                  </div>
                  <span class="faint" style="font-size: 11px">{fmtBytes(act.sparkline.reduce((a, b) => a + b, 0))}</span>
                </div>
              {:else}
                <span class="faint">—</span>
              {/if}
            </td>
            <td class="num" title="Established connections to LAN / non-LAN hosts">
              {#if act && (act.inCount > 0 || act.outCount > 0)}
                {act.inCount}/{act.outCount}
              {:else}
                <span class="faint">—</span>
              {/if}
            </td>
            <td class="num">
              {#if status.activeBlocked.some((p) => p.toLowerCase() === rule.appPath.toLowerCase())}
                <span class="sig" style="color: var(--green)">
                  <Icon name="check" size={11} />
                  active
                </span>
              {:else}
                <span class="faint">—</span>
              {/if}
            </td>
            <td class="num">
              {#if rule.blocked}
                <button class="btn sm" disabled={busy !== null} onclick={() => apply(rule.appPath, false)}>
                  Unblock
                </button>
              {:else}
                <button
                  class="btn sm danger"
                  disabled={busy !== null}
                  onclick={() => apply(rule.appPath, true)}
                >
                  Block
                </button>
              {/if}
              <button
                class="btn sm danger"
                title="Remove the rule and unblock (if blocked)"
                disabled={busy !== null}
                onclick={() => apply(rule.appPath, false).then(() => remove(rule.appPath))}
              >
                <Icon name="x" size={12} />
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <EmptyState icon="shield" title="No firewall rules yet">
      Block an app above and DimControl installs persistent WFP filters that
      survive reboots.
    </EmptyState>
  {/if}
</div>

<div class="card" style="margin-top: 14px">
  <div class="flex-row" style="margin-bottom: 10px">
    <strong>Profiles</strong>
    <span class="spacer"></span>
    <span class="faint" style="font-size: 12px">
      Named snapshots of the blocked-set — applying one replaces the current rules
    </span>
  </div>
  <div class="flex-row" style="margin-bottom: 12px">
    <input
      type="text"
      placeholder="New profile name…"
      bind:value={profileName}
      style="width: 220px"
    />
    <button
      class="btn"
      disabled={profileBusy !== "" || profileName.trim().length === 0}
      onclick={saveProfile}
    >
      {profileBusy !== "" && profileBusy === profileName.trim() ? "Saving…" : "Save current rules"}
    </button>
  </div>
  {#if profiles.length > 0}
    <table style="font-size: 12.5px">
      <thead>
        <tr>
          <th class="no-sort">Profile</th>
          <th class="num">Blocked apps</th>
          <th class="no-sort">Saved</th>
          <th class="no-sort num">Action</th>
        </tr>
      </thead>
      <tbody>
        {#each profiles as p (p.name)}
          <tr>
            <td style="font-weight: 600">{p.name}</td>
            <td class="num">{p.rules}</td>
            <td class="faint">{fmtDateTime(p.savedMs)}</td>
            <td class="num">
              <button
                class="btn sm primary"
                disabled={profileBusy !== ""}
                title="Replace the current rules with this snapshot (one UAC prompt)"
                onclick={() => applyProfile(p.name)}
              >
                {profileBusy === p.name ? "Applying…" : "Apply"}
              </button>
              <button
                class="btn sm"
                disabled={profileBusy !== ""}
                onclick={() => deleteProfile(p.name)}
              >
                <Icon name="x" size={12} />
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <div class="faint" style="padding: 8px 0">
      No profiles yet — set up rules the way you like, then snapshot them under
      a name (e.g. "Strict", "Gaming") to switch between setups with one click.
    </div>
  {/if}
</div>
