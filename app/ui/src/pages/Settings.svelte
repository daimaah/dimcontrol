<script lang="ts">
  import { cmd } from "../lib/bridge";
  import { ui } from "../lib/stores.svelte";
  import type { Settings } from "../lib/types";

  let draft = $state<Settings | null>(null);
  let saving = $state(false);
  let message = $state("");
  let isError = $state(false);

  $effect(() => {
    if (ui.settings && !draft) {
      draft = structuredClone(ui.settings);
    }
  });

  async function save(): Promise<void> {
    if (!draft) return;
    saving = true;
    message = "";
    try {
      const saved = await cmd<Settings>("settings_set", { settings: draft });
      ui.settings = saved;
      draft = structuredClone(saved);
      isError = false;
      message = "Settings saved.";
    } catch (e) {
      isError = true;
      message = String(e);
    } finally {
      saving = false;
      setTimeout(() => (message = ""), 4000);
    }
  }

  function rowToggle(
    get: () => boolean,
    set: (v: boolean) => void,
    label: string,
    desc: string,
  ) {
    return { get, set, label, desc };
  }
</script>

<h1 class="page-title">Settings</h1>
<p class="page-sub">Applied immediately after saving; persisted in the app data directory.</p>

{#if draft}
  <div class="card" style="max-width: 760px">
    <div class="settings-section">
      <h3>Monitoring</h3>
      <div class="setting-row">
        <div>
          <div class="main">Sampling interval</div>
          <div class="setting-desc">How often system metrics are collected.</div>
        </div>
        <select bind:value={draft.sampleIntervalMs}>
          {#each [500, 1000, 2000, 5000] as ms}
            <option value={ms}>{ms} ms</option>
          {/each}
        </select>
      </div>
      <div class="setting-row">
        <div>
          <div class="main">History retention</div>
          <div class="setting-desc">Minute-aggregated performance history.</div>
        </div>
        <select bind:value={draft.historyRetentionDays}>
          {#each [7, 14, 30, 60, 90, 365] as d}
            <option value={d}>{d} days</option>
          {/each}
        </select>
      </div>
    </div>

    <div class="settings-section">
      <h3>App behaviour</h3>
      <div class="setting-row">
        <div>
          <div class="main">Launch on startup</div>
          <div class="setting-desc">Start DimControl automatically when Windows starts.</div>
        </div>
        <input type="checkbox" bind:checked={draft.launchOnStartup} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Start minimized</div>
          <div class="setting-desc">Launch to the system tray instead of showing the window.</div>
        </div>
        <input type="checkbox" bind:checked={draft.startMinimized} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Close to tray</div>
          <div class="setting-desc">Closing the window keeps DimControl running in the tray.</div>
        </div>
        <input type="checkbox" bind:checked={draft.closeToTray} />
      </div>
    </div>

    <div class="settings-section">
      <h3>Alerts</h3>
      <div class="setting-row">
        <div>
          <div class="main">New network connections</div>
          <div class="setting-desc">Alert the first time an app connects to a new remote host.</div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.newConnections} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Startup item changes</div>
          <div class="setting-desc">Alert when items are added to or removed from autostart locations.</div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.startupChanges} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Hosts file changes</div>
          <div class="setting-desc">Alert when System32\drivers\etc\hosts is modified.</div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.hostsFileChanges} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Temperature threshold</div>
          <div class="setting-desc">0 disables temperature alerts.</div>
        </div>
        <input type="number" min="0" max="120" step="5" bind:value={draft.alerts.temperatureThresholdC} style="width: 90px" />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">CPU threshold (%)</div>
          <div class="setting-desc">Sustained average; 0 disables.</div>
        </div>
        <input type="number" min="0" max="100" step="5" bind:value={draft.alerts.cpuThresholdPct} style="width: 90px" />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Memory threshold (%)</div>
          <div class="setting-desc">Sustained average; 0 disables.</div>
        </div>
        <input type="number" min="0" max="100" step="5" bind:value={draft.alerts.memoryThresholdPct} style="width: 90px" />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Sustained duration (seconds)</div>
          <div class="setting-desc">How long CPU/memory must stay above the threshold.</div>
        </div>
        <input type="number" min="10" max="3600" step="10" bind:value={draft.alerts.sustainedSecs} style="width: 90px" />
      </div>
    </div>

    <div class="flex-row">
      <button class="btn primary" disabled={saving} onclick={save}>
        {saving ? "Saving…" : "Save settings"}
      </button>
      {#if message}
        <span style="font-size: 12.5px; color: {isError ? 'var(--red)' : 'var(--green)'}">{message}</span>
      {/if}
    </div>
  </div>
{:else}
  <div class="card faint">Loading settings…</div>
{/if}
