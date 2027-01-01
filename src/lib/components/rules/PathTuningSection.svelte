<!--
  PathTuningSection: "Detection tuning" of a path rule in the WAF config
  (ConfigWafForm). Edits the per-path `tuning` object with the same shared
  controls as the custom Engine tuning editor (TuningTab): skip semantic
  engines for named body fields or the whole request, or log only. Path tuning
  has no scan mode: the path's inspection switch owns it.
-->
<script lang="ts">
  import TuningTarget from './TuningTarget.svelte';
  import { tuningHasEffect } from '../waf-policy/path-rules';
  import Switch from '#lib/components/ui/Switch.svelte';
  import Alert from '#lib/components/ui/Alert.svelte';
  import { targetPartsText, type PathTuningForm } from '#lib/waf-config.js';
  import { LOG_ONLY_HINT, LOG_ONLY_LABEL } from './registry';

  interface Props {
    tuning: PathTuningForm;
    /** The path of the rule. */
    path?: string;
    disabled?: boolean; // inspection is off for the path: tuning has no effect
  }

  let { tuning = $bindable(), path = '', disabled = false }: Props = $props();

  // A stored effect without the choice is a whole-request one.
  const target = $derived(tuning.target ?? (tuningHasEffect(tuning) ? 'request' : ''));
</script>

<div class="pt">
  <div class="pt-body" class:is-off={disabled} inert={disabled || undefined}>
    {#if tuning.storedParts.length > 0}<Alert tone="warning" compact message={targetPartsText(tuning.storedParts)} />{/if}
    <section class="pt-card">
      <TuningTarget
        bind:target={() => target, (v) => (tuning.target = v || undefined)}
        bind:fields={() => tuning.fields ?? [], (v) => (tuning.fields = v)}
        bind:engines={() => tuning.effect.skip_semantic, (v) => {
          // Keeps the choice on screen when the last engine is taken off.
          tuning.target ??= 'request';
          tuning.effect.skip_semantic = v;
        }}
        logOnly={tuning.effect.logOnly}
        paths={[path]}
        {disabled}
      />
    </section>

    {#if target === 'request'}
      <Switch bind:checked={() => tuning.effect.logOnly, (v) => {
        tuning.target ??= 'request';
        tuning.effect.logOnly = v;
      }} {disabled} label={LOG_ONLY_LABEL} hint={LOG_ONLY_HINT} />
    {/if}
  </div>
</div>

<style>
  .pt { display: flex; flex-direction: column; gap: var(--sp-3); min-width: 0; }
  .pt-body { display: flex; flex-direction: column; gap: var(--sp-3); min-width: 0; }
  .is-off { opacity: 0.5; }
  .pt-card {
    padding: var(--sp-3) var(--sp-4);
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    min-width: 0;
  }
</style>
