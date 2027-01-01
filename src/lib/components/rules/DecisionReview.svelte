<!--
  DecisionReview: what the operator checks before saving a tuning rule that came
  from a decision: who sent the request, to which address, which field, and what
  is no longer checked. Every value comes from the request and is shown as text.
-->
<script lang="ts">
  import Alert from '#lib/components/ui/Alert.svelte';
  import { semanticEngineLabel, type TuningFormState } from './registry';
  import { effectSentences, fieldLabel, publicWarning, shownText } from '#lib/tuning-target.js';
  import type { TuningSource } from './tuning-prefill';

  let { source, tuning }: { source: TuningSource; tuning: TuningFormState } = $props();

  const uid = $props.id();
  const sentences = $derived(
    effectSentences({
      target: tuning.target,
      fields: tuning.fields,
      engines: tuning.skipSemantic.filter((e) => e !== '*').map(semanticEngineLabel),
      everyEngine: tuning.skipSemantic.includes('*') || tuning.scanMode === 'disabled',
      logOnly: tuning.logOnly,
    }),
  );
  const paths = $derived([source.path, ...tuning.scopeConditions.filter((c) => c.fieldType === 'path' && !c.negate).map((c) => c.value)]);
  const warning = $derived(publicWarning(paths, source.signedIn));
  const passes = $derived(
    tuning.target === 'fields' ? ` If this was an attack, the same attack will pass in ${tuning.fields.length > 1 ? 'these fields' : 'this field'}.`
      : tuning.target === 'request' ? ' If this was an attack, the same attack will pass again.'
      : ' If this was an attack, do not save a rule.',
  );
</script>

<section class="dr" aria-labelledby="{uid}-title">
  <h3 id="{uid}-title">Check before you save</h3>
  <dl>
    <div><dt>Sender address</dt><dd class="mono">{shownText(source.from) || 'Not recorded'}</dd></div>
    <div><dt>Page address</dt><dd class="mono">{shownText(source.host + source.path, 200)}</dd></div>
    <div>
      <dt>Field</dt>
      <dd>
        {#if tuning.target === 'fields'}
          {tuning.fields.map(fieldLabel).join(', ') || 'None named yet'}
        {:else if tuning.target === 'request'}
          None: the whole request
        {:else}
          The decision names no field. Choose below: one field, or the whole request.
        {/if}
      </dd>
    </div>
  </dl>
  <div aria-live="polite">
    {#each sentences as sentence (sentence)}<p>{sentence}</p>{/each}
  </div>
  <p class="dr-ask">Only save this if you know the sender.{passes}</p>
  {#if warning}<Alert tone="warning" compact message={warning} />{/if}
</section>

<style>
  .dr {
    display: flex;
    flex-direction: column;
    gap: var(--sp-2);
    padding: var(--sp-3) var(--sp-4);
    background: var(--bg-card);
    border: 1px solid var(--warning);
    border-radius: var(--radius-lg);
    min-width: 0;
  }
  h3 { margin: 0; font-size: var(--fs-sm); font-weight: var(--fw-semibold); color: var(--text-primary); }
  dl { margin: 0; display: flex; flex-direction: column; gap: var(--sp-1); }
  dl div { display: grid; grid-template-columns: 9rem minmax(0, 1fr); gap: var(--sp-2); }
  dt { font-size: var(--fs-xs); font-weight: var(--fw-semibold); color: var(--text-secondary); }
  dd { margin: 0; font-size: var(--fs-sm); color: var(--text-primary); overflow-wrap: anywhere; unicode-bidi: isolate; }
  p { margin: 0; font-size: var(--fs-sm); color: var(--text-primary); line-height: 1.55; overflow-wrap: anywhere; }
  p + p { margin-top: var(--sp-1); }
  .dr-ask { font-weight: var(--fw-semibold); }
  @media (max-width: 480px) {
    dl div { grid-template-columns: minmax(0, 1fr); gap: 0; }
  }
</style>
