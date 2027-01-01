<!--
  TuningTarget: what a tuning effect leaves unchecked (named body fields or the
  whole request) and by which engines. Used by the Engine tuning editor and by
  the detection tuning of a path rule. Nothing is chosen until the operator, or
  a decision that names its fields, chooses. Field names are untrusted text.
-->
<script lang="ts">
  import SegmentedRadio from './SegmentedRadio.svelte';
  import SemanticEngineToggles from './SemanticEngineToggles.svelte';
  import Button from '#lib/components/ui/Button.svelte';
  import Select from '#lib/components/ui/Select.svelte';
  import Alert from '#lib/components/ui/Alert.svelte';
  import { semanticEngineLabel } from './registry';
  import {
    effectSentences, FIELD_KINDS, fieldError, fieldLabel, MAX_FIELDS, OLD_AGENT_NOTE, publicWarning, toField,
    type FieldKind, type TuningTargetKind,
  } from '#lib/tuning-target.js';

  interface Props {
    target: TuningTargetKind;
    fields: string[];
    engines: string[];
    logOnly?: boolean;
    /** Paths the effect applies to, for the warning about visitors who are not signed in. */
    paths?: string[];
    /** The caller already shows what is no longer checked. */
    quiet?: boolean;
    disabled?: boolean;
  }

  let { target = $bindable(), fields = $bindable(), engines = $bindable(), logOnly = false, paths = [], quiet = false, disabled = false }: Props = $props();

  const uid = $props.id();

  const TARGETS: { value: TuningTargetKind; label: string }[] = [
    { value: 'fields', label: 'One field or a few' },
    { value: 'request', label: 'The whole request' },
  ];

  let kind = $state<FieldKind>('json');
  let name = $state('');
  let problem = $state('');

  const sentences = $derived(
    effectSentences({ target, fields, engines: engines.filter((e) => e !== '*').map(semanticEngineLabel), everyEngine: engines.includes('*'), logOnly }),
  );
  const warning = $derived(target ? publicWarning(paths) : '');

  // "*" is a whole-request entry only.
  $effect(() => {
    if (target === 'fields' && engines.includes('*')) engines = engines.filter((e) => e !== '*');
  });

  // Runs when the input is left too, so a typed name is not lost by going straight to Save.
  function add() {
    const field = toField(kind, name);
    if (!field) return;
    problem = fieldError(field) ?? (fields.length >= MAX_FIELDS && !fields.includes(field) ? `At most ${MAX_FIELDS} fields.` : '');
    if (problem) return;
    if (!fields.includes(field)) fields = [...fields, field];
    name = '';
  }
</script>

<div class="tg">
  <div class="tg-field">
    <span class="tg-label" id="{uid}-target">What to leave unchecked</span>
    <SegmentedRadio options={TARGETS} bind:value={target} labelledby="{uid}-target" {disabled} />
    {#if !target}<p class="tg-note">Nothing is chosen yet, so every engine checks everything.</p>{/if}
  </div>

  {#if target === 'fields'}
    <div class="tg-field">
      <span class="tg-label" id="{uid}-fields">Fields</span>
      {#if fields.length}
        <ul class="tg-fields" aria-labelledby="{uid}-fields">
          {#each fields as field (field)}
            <li>
              <span class="tg-name">{fieldLabel(field)}</span>
              <Button variant="ghost" size="sm" {disabled} aria-label={`Remove ${fieldLabel(field)}`} onclick={() => (fields = fields.filter((f) => f !== field))}>Remove</Button>
            </li>
          {/each}
        </ul>
      {/if}
      <div class="tg-add">
        <Select options={FIELD_KINDS} bind:value={kind} aria-label="Kind of body" {disabled} />
        <input
          type="text"
          maxlength="250"
          spellcheck="false"
          autocapitalize="off"
          aria-label="Name of the field"
          aria-describedby="{uid}-name-hint"
          placeholder="content"
          bind:value={name}
          onchange={add}
          {disabled}
        />
        <Button variant="secondary" size="sm" {disabled} onclick={add}>Add field</Button>
      </div>
      <p class="tg-note" id="{uid}-name-hint">
        The exact name, capital letters included.{#if kind === 'json'}{' '}For a nested field write the path, such as posts/*/lexical, where * stands for every item of a list.{/if}
      </p>
      {#if problem}<p class="tg-error" role="alert">{problem}</p>{/if}
    </div>
  {/if}

  {#if target}
    <SemanticEngineToggles bind:value={engines} {disabled} forFields={target === 'fields'} />
    {#if !quiet}
      <div class="tg-effect" aria-live="polite">
        {#each sentences as sentence (sentence)}<p>{sentence}</p>{/each}
      </div>
      {#if warning}<Alert tone="warning" compact message={warning} />{/if}
    {/if}
  {/if}
  {#if target === 'fields'}<p class="tg-note">{OLD_AGENT_NOTE}</p>{/if}
</div>

<style>
  .tg { display: flex; flex-direction: column; gap: var(--sp-3); min-width: 0; }
  .tg-field { display: flex; flex-direction: column; align-items: flex-start; gap: var(--sp-1); min-width: 0; }
  .tg-label { font-size: var(--fs-sm); font-weight: var(--fw-semibold); color: var(--text-primary); }
  .tg-note { margin: 0; font-size: var(--fs-xs); color: var(--text-muted); line-height: 1.5; }
  .tg-error { margin: 0; font-size: var(--fs-xs); color: var(--danger); }
  .tg-fields { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--sp-1); width: 100%; }
  .tg-fields li {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--sp-2);
    padding: var(--sp-1) var(--sp-1) var(--sp-1) var(--sp-3);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    font-size: var(--fs-sm);
    color: var(--text-primary);
  }
  .tg-name { min-width: 0; overflow-wrap: anywhere; unicode-bidi: isolate; }
  .tg-add { display: flex; flex-wrap: wrap; gap: var(--sp-2); width: 100%; }
  .tg-add input {
    flex: 1;
    min-width: 10rem;
    height: 36px;
    box-sizing: border-box;
    padding: 0 var(--sp-3);
    background: var(--surface-input);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    color: var(--text-primary);
    font-size: var(--fs-base);
  }
  .tg-effect { display: flex; flex-direction: column; gap: var(--sp-1); }
  .tg-effect p { margin: 0; font-size: var(--fs-sm); color: var(--text-primary); line-height: 1.55; overflow-wrap: anywhere; }
</style>
