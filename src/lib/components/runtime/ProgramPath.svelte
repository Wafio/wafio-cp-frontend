<!--
  ProgramPath: the path of a program under its process name in a list. A long path is cut in the middle; a press,
  Enter or Space shows the whole of it. A path that was not confirmed on the host says so, and an empty one that
  the path is not known.
-->
<script lang="ts">
  import { middleCut } from '#lib/format.js';

  let { path, onHost = false, label = '' }: { path: string; onHost?: boolean; label?: string } = $props();

  let open = $state(false);
  const cut = $derived(middleCut(path));
</script>

<span class="program-path">
  {#if !path}
    <span class="line">Program path not known</span>
  {:else}
    {#if label}<span class="line">{label}</span>{/if}
    {#if cut === path}
      <code class="literal">{path}</code>
    {:else}
      <button
        type="button"
        aria-expanded={open}
        aria-label={open ? undefined : `Program path ${path}`}
        onclick={() => (open = !open)}><code class="literal">{open ? path : cut}</code></button
      >
    {/if}
    {#if !onHost}<span class="line">path not confirmed</span>{/if}
  {/if}
</span>

<style>
  /* The width keeps a table column from breaking the path into short pieces. */
  .program-path { display: block; min-width: 9rem; font-size: var(--fs-xs); font-weight: var(--fw-normal, 400); color: var(--text-muted); }
  code { font-size: var(--fs-xs); overflow-wrap: anywhere; }
  button { display: block; max-width: 100%; padding: 0; border: 0; background: none; color: inherit; font: inherit; text-align: left; cursor: pointer; }
  button code { text-decoration: underline dotted; text-underline-offset: 3px; }
  button:focus-visible { outline: var(--ring-width) solid var(--ring-color); outline-offset: 2px; }
  .line { display: block; }
  @media (pointer: coarse) {
    button { min-height: 44px; }
  }
</style>
