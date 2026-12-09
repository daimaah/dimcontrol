<script lang="ts">
  import { onMount } from "svelte";
  import { cmd } from "../lib/bridge";
  import { ui } from "../lib/stores.svelte";
  import { fmtDateTime } from "../lib/format";
  import type { Settings, WhitelistEntry } from "../lib/types";

  let draft = $state<Settings | null>(null);
  let saving = $state(false);
  let message = $state("");
  let isError = $state(false);
  let whitelist = $state<WhitelistEntry[]>([]);
  let seeding = $state(false);
  let welRegistering = $state(false);
  let wel = $state<{ registered: boolean }>({ registered: false });

  async function registerWel(): Promise<void> {
    welRegistering = true;
    try {
      await cmd("wel_register_source");
      wel = { registered: true };
      message = "Event source registered — Event Viewer can now render the entries.";
      isError = false;
    } catch (e) {
      message = String(e);
      isError = true;
    } finally {
      welRegistering = false;
      setTimeout(() => (message = ""), 5000);
    }
  }

  $effect(() => {
    // $state proxies cannot pass through structuredClone — JSON-clone instead.
    if (ui.settings && !draft) {
      draft = JSON.parse(JSON.stringify(ui.settings));
    }
  });

  async function loadWhitelist(): Promise<void> {
    whitelist = await cmd<WhitelistEntry[]>("startup_whitelist_list").catch(() => []);
  }
  onMount(() => {
    loadWhitelist();
    cmd<{ sourceRegistered: boolean }>("wel_status")
      .then((s) => (wel = { registered: s.sourceRegistered }))
      .catch(() => {});
  });

  async function removeWhitelistEntry(path: string): Promise<void> {
    await cmd("startup_whitelist_remove", { appPath: path }).catch(() => {});
    await loadWhitelist();
  }

  async function seedWhitelist(): Promise<void> {
    seeding = true;
    try {
      const n = await cmd<number>("startup_whitelist_seed");
      await loadWhitelist();
      message = `Whitelisted ${n} current startup item(s).`;
      isError = false;
    } catch (e) {
      message = String(e);
      isError = true;
    } finally {
      seeding = false;
      setTimeout(() => (message = ""), 4000);
    }
  }

  async function save(): Promise<void> {
    if (!draft) return;
    saving = true;
    message = "";
    try {
      const saved = await cmd<Settings>("settings_set", { settings: draft });
      ui.settings = saved;
      draft = JSON.parse(JSON.stringify(saved));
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
      <h3>LAN</h3>
      <div class="setting-row">
        <div>
          <div class="main">LAN device scanning</div>
          <div class="setting-desc">
            Periodic ARP sweeps of the local subnet build the Things page
            device inventory. Passive reads + UDP-triggered ARP only — no
            traffic is sent to the hosts themselves.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.lan.enabled} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Scan interval</div>
          <div class="setting-desc">How often the local subnet is swept.</div>
        </div>
        <select bind:value={draft.lan.scanIntervalMin}>
          {#each [5, 10, 30, 60] as min}
            <option value={min}>{min} min</option>
          {/each}
        </select>
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Alert on new devices</div>
          <div class="setting-desc">
            Raise a warning when a MAC address never seen before appears on
            the network.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.lan.alertNewDevices} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">ARP spoofing detection</div>
          <div class="setting-desc">
            Raise a critical alert when a gateway IP starts resolving to a
            different MAC address between scans — the classic
            man-in-the-middle signature.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.lan.alertArpSpoofing} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Device fingerprinting (mDNS/SSDP)</div>
          <div class="setting-desc">
            Discover friendly device names ("Living Room TV", printers,
            Chromecasts) via multicast probes of the local network only.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.lan.fingerprinting} />
      </div>
    </div>

    <div class="settings-section">
      <h3>Data plan</h3>
      <div class="setting-row">
        <div>
          <div class="main">Machine-wide quota (GB, 0 disables)</div>
          <div class="setting-desc">
            Warn once per period when this machine's total transfer
            (always-on estimate) reaches the quota.
          </div>
        </div>
        <input
          type="number"
          min="0"
          max="100000"
          step="1"
          value={+(draft.dataPlan.quotaBytes / 1_073_741_824).toFixed(0)}
          onchange={(e) =>
            (draft!.dataPlan.quotaBytes = Math.max(
              0,
              Math.round((+e.currentTarget.value || 0) * 1_073_741_824),
            ))}
          style="width: 110px"
        />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Period</div>
          <div class="setting-desc">Quota resets at the start of each period (UTC).</div>
        </div>
        <select bind:value={draft.dataPlan.period}>
          <option value="day">Day</option>
          <option value="week">Week</option>
          <option value="month">Month</option>
        </select>
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Exclude LAN traffic</div>
          <div class="setting-desc">
            Subtract the exact LAN-side bytes recorded while the ETW session
            (Usage page) runs. Without a session the estimate unavoidably
            includes LAN traffic.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.dataPlan.excludeLan} />
      </div>
    </div>

    <div class="settings-section">
      <h3>VirusTotal</h3>
      <div class="setting-row">
        <div>
          <div class="main">API key</div>
          <div class="setting-desc">
            Optional. With a key set, executables actively using the network
            are looked up by <strong>SHA-256 hash only</strong> — the file
            itself never leaves the machine. Get a free key at
            virustotal.com → profile → API key. Cached verdicts appear in the
            Firewall page's Reputation column; flagged files raise events.
            Rate-limited to ~2 lookups/minute (public API limits).
          </div>
        </div>
        <input
          type="password"
          placeholder="VirusTotal API key (stays on this machine)"
          bind:value={draft.virustotal.apiKey}
          style="width: 240px"
          autocomplete="off"
          spellcheck="false"
        />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Automatic lookups</div>
          <div class="setting-desc">
            Look up network-active executables automatically (about two per
            minute at most, each file once).
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.virustotal.autoScan} />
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
          <div class="main">First runs</div>
          <div class="setting-desc">
            Alert when an executable runs that DimControl has never seen on
            this machine. Everything running today was recorded silently on
            first launch, so only genuinely new apps alert.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.firstRuns} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Application version changes</div>
          <div class="setting-desc">
            Alert when a tracked application's file version changes —
            including updates installed while DimControl was closed.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.versionChanges} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Proxy setting changes</div>
          <div class="setting-desc">
            Alert when the system proxy configuration (server or PAC script)
            changes — a common persistence trick for traffic interception.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.proxyChanges} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">DNS setting changes</div>
          <div class="setting-desc">
            Alert when a network adapter's DNS servers change. Hijacked
            resolvers redirect your traffic silently.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.dnsChanges} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Remote Desktop detection</div>
          <div class="setting-desc">
            Alert when an established Remote Desktop (port 3389) session to
            this machine is observed, once per remote host.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.rdpDetection} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Firewall ask-mode</div>
          <div class="setting-desc">
            When a brand-new executable starts using the network, ask to
            allow or block it instead of only raising a first-run notice.
            Turning this off restores the default posture: apps are allowed
            by default and only first-run notices fire; pending prompts
            dismiss themselves and "Allow" answers keep working as an
            allow-list.
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.askMode} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Windows Event Log export</div>
          <div class="setting-desc">
            Mirror every alert into the classic Windows Event Log
            (Application, source "DimControl") for SIEM tooling. Use the
            button below once to register the source (one UAC prompt) so
            Event Viewer renders the entries verbatim.
          </div>
        </div>
        <div class="flex-row" style="gap: 10px; align-items: center">
          <button
            class="btn sm"
            title="Register the 'DimControl' event source via the elevated helper (one UAC prompt)"
            onclick={registerWel}
            disabled={welRegistering}
          >
            {welRegistering ? "Registering…" : wel.registered ? "Re-register source" : "Register source"}
          </button>
          <input type="checkbox" bind:checked={draft.alerts.welExport} />
        </div>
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
      <div class="setting-row">
        <div>
          <div class="main">Bandwidth hog alert</div>
          <div class="setting-desc">
            Alert when one app keeps transferring above the rate below
            (upload + download combined, IO-counter estimate).
          </div>
        </div>
        <input type="checkbox" bind:checked={draft.alerts.bandwidthHogEnabled} />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Hog rate threshold (MB/s)</div>
          <div class="setting-desc">
            Combined upload + download per second that counts as hogging.
          </div>
        </div>
        <input
          type="number"
          min="1"
          max="10000"
          step="1"
          value={Math.max(1, Math.round(draft.alerts.hogRateBps / 1_000_000))}
          onchange={(e) =>
            (draft!.alerts.hogRateBps =
              Math.max(1, Math.round(+e.currentTarget.value || 1)) * 1_000_000)}
          style="width: 90px"
        />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Hog sustained for (seconds)</div>
          <div class="setting-desc">How long the rate must stay above the threshold.</div>
        </div>
        <input
          type="number"
          min="5"
          max="3600"
          step="5"
          bind:value={draft.alerts.hogSustainedSecs}
          style="width: 90px"
        />
      </div>
      <div class="setting-row">
        <div>
          <div class="main">Daily data quota (GB, 0 disables)</div>
          <div class="setting-desc">
            Warn once per app and day when its estimated transfer reaches
            this amount. Resets at midnight UTC.
          </div>
        </div>
        <input
          type="number"
          min="0"
          max="1000"
          step="0.5"
          value={+(draft.alerts.dailyQuotaBytes / 1_073_741_824).toFixed(1)}
          onchange={(e) =>
            (draft!.alerts.dailyQuotaBytes = Math.max(
              0,
              Math.round((+e.currentTarget.value || 0) * 1_073_741_824),
            ))}
          style="width: 90px"
        />
      </div>
    </div>

    <div class="settings-section">
      <h3>Startup whitelist</h3>
      <div class="setting-desc" style="margin-bottom: 10px">
        Executables on this list may be added to autostart without raising an
        "unknown startup item" alert. Anything else that registers itself in
        Run keys or startup folders triggers a warning on the Events page.
      </div>
      {#if whitelist.length > 0}
        <table style="font-size: 12.5px; margin-bottom: 10px">
          <thead>
            <tr>
              <th class="no-sort">Executable path</th>
              <th class="no-sort">Whitelisted since</th>
              <th class="no-sort num">Action</th>
            </tr>
          </thead>
          <tbody>
            {#each whitelist as entry (entry.appPath)}
              <tr>
                <td title={entry.appPath}>
                  <span class="mono path-clip" style="user-select: text">{entry.appPath}</span>
                </td>
                <td class="faint">{fmtDateTime(entry.addedMs)}</td>
                <td class="num">
                  <button class="btn sm" onclick={() => removeWhitelistEntry(entry.appPath)}>
                    Remove
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {:else}
        <div class="faint" style="padding: 10px 0">
          Empty — new startup items will always raise warnings.
        </div>
      {/if}
      <button class="btn" disabled={seeding} onclick={seedWhitelist}>
        {seeding ? "Whitelisting…" : "Trust all current startup items"}
      </button>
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
