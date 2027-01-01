<!--
  CutText: a line with a long name in it. `short` has the name cut in the middle; a press, Enter or Space shows
  the whole line, as ProgramPath does with a program path.
-->
<script lang="ts">
  let { text, short }: { text: string; short: string } = $props();

  let open = $state(false);
</script>

{#if short === text}
  <span class="literal">{text}</span>
{:else}
  <button type="button" class="literal" aria-expanded={open} aria-label={open ? undefined : text} onclick={() => (open = !open)}>{open ? text : short}</button>
{/if}

<style>
  span, button { overflow-wrap: anywhere; min-width: 0; }
  button { max-width: 100%; padding: 0; border: 0; background: none; color: inherit; font: inherit; text-align: left; cursor: pointer; text-decoration: underline dotted; text-underline-offset: 3px; }
  button:focus-visible { outline: var(--ring-width) solid var(--ring-color); outline-offset: 2px; }
</style>
