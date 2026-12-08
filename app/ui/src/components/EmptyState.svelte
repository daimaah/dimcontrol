<script lang="ts">
  import Icon from "./Icon.svelte";

  let {
    icon = "inbox",
    title,
    children,
  }: { icon?: string; title: string; children?: import("svelte").Snippet } = $props();
</script>

<div class="empty">
  <Icon name={icon} size={26} />
  <div class="empty-title">{title}</div>
  {#if children}
    <div class="empty-sub">{@render children()}</div>
  {/if}
</div>
