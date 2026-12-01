<script lang="ts">
  import Sparkline from "./Sparkline.svelte";

  let {
    label,
    value,
    unit = "",
    sub = "",
    color = "var(--accent)",
    history = [],
  }: {
    label: string;
    value: string;
    unit?: string;
    sub?: string;
    color?: string;
    history?: number[];
  } = $props();
</script>

<div class="stat-card">
  <div class="stat-head">
    <span class="stat-label">{label}</span>
  </div>
  <div class="stat-value" style="color: {color}">{value}{#if unit}<small>{unit}</small>{/if}</div>
  <div class="stat-sub">{sub}</div>
  <Sparkline values={history} {color} />
</div>
