<!--
  Connection limit of one WAF agent: automatic or an own number, what the limit does, and a warning when it was
  reached. The number of open connections is not reported, so it is not shown.
-->
<script lang="ts">
  import { tick, untrack } from 'svelte';
  import { setAgentConnectionLimit, type FleetAgent } from '#lib/api.js';
  import {
    automaticText,
    CONNECTIONS_RANGE,
    connectionLimitError,
    parseConnectionLimit,
    parseOwnNumber,
    reachedInLastDay,
  } from '#lib/connection-limit.js';
  import { createDirtyTracker } from '#lib/dirty.svelte.js';
  import { focusFormError } from '#lib/focus-error.js';
  import { formatCount, formatNumber } from '#lib/format.js';
  import { toast } from '#lib/stores/toast.js';
  import { Alert, Button, DateTime, Field, InlineError } from '#lib/components/ui/index.js';

  let {
    projectId,
    agent,
    canConfigure,
    onchanged,
  }: {
    projectId: string;
    agent: FleetAgent;
    canConfigure: boolean;
    /** Reads the agent again. */
    onchanged: () => unknown;
  } = $props();

  const uid = $props.id();
  const report = $derived(parseConnectionLimit(agent.host_info?.connection_limit));
  const reported = $derived(Object.keys(agent.host_info ?? {}).length > 0);
  const stored = $derived(agent.max_connections ?? null);
  const usable = $derived(report !== null);

  const formOf = (value: number | null) => ({ own: value !== null, text: value === null ? '' : String(value) });
  const numberOf = (f: { own: boolean; text: string }) => (f.own ? parseOwnNumber(f.text) : null);
  let form = $state(formOf(untrack(() => agent.max_connections ?? null)));
  const tracker = createDirtyTracker(() => form, { equals: (a, b) => a.own === b.own && numberOf(a) === numberOf(b) });
  tracker.guardNavigation({ message: 'The connection limit is not saved. Leave without saving?' });

  let saving = $state(false);
  let fieldError = $state('');
  let formError = $state('');
  let formElement = $state<HTMLFormElement>();

  function adopt(value: number | null) {
    form = formOf(value);
    tracker.reset();
  }

  // The page reads the agent every few seconds: a changed setting is taken over unless the user is editing it.
  $effect(() => {
    const value = stored;
    const editable = usable;
    untrack(() => {
      if (!editable || !tracker.isDirty) adopt(value);
    });
  });

  const chosen = $derived(numberOf(form));
  const exceeds = $derived(report !== null && chosen !== null && chosen > report.automatic);
  // The server does not report the saved setting yet.
  const pending = $derived(report !== null && (numberOf(tracker.baseline) ?? report.automatic) !== report.limit);
  const reached = $derived(report !== null && reachedInLastDay(report, Date.now()));

  function clearErrors() {
    fieldError = '';
    formError = '';
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (!canConfigure || saving || !tracker.isDirty) return;
    clearErrors();
    const value = numberOf(form);
    if (form.own && value === null) {
      fieldError = `Enter a whole number ${CONNECTIONS_RANGE}.`;
      await focusFormError(formElement);
      return;
    }
    saving = true;
    const res = await setAgentConnectionLimit(projectId, agent.id, value);
    saving = false;
    if (res.error) {
      if (res.error.code === 'INVALID_CONNECTION_LIMIT' && form.own) fieldError = connectionLimitError(res.error);
      else formError = connectionLimitError(res.error);
      await focusFormError(formElement);
      if (res.error.code === 'AGENT_TOO_OLD') void onchanged();
      return;
    }
    adopt(value);
    toast.success('Connection limit saved');
    // The Save button goes away; keep the keyboard user in the form.
    await tick();
    formElement?.querySelector<HTMLInputElement>('input[type="radio"]:checked')?.focus();
    void onchanged();
  }
</script>

{#snippet exceedsWarning()}
  {#if exceeds && report}
    <Alert
      id={`${uid}-exceeds`}
      tone="warning"
      title="Larger than automatic"
      message={`This number is larger than the automatic one for this server (${formatNumber(report.automatic)}). The server can run out of memory.`}
    />
  {/if}
{/snippet}

<section class="panel" aria-labelledby={`${uid}-title`}>
  <header class="panel-head">
    <h2 id={`${uid}-title`}>Connection limit</h2>
    <p>When the limit is reached, a waiting connection is closed to make room for a new visitor, first from the address that holds the most. Live connections (WebSocket) can use at most half of this limit.</p>
  </header>

  {#if !report}
    <Alert
      tone="info"
      title={reported ? 'Update the agent' : 'No report yet'}
      message={reported
        ? 'This version of the agent does not support this setting yet. Update the agent to use it.'
        : 'This agent has not reported yet. The setting can be used after its first report.'}
    />
  {:else}
    {#if reached}
      <Alert tone="warning" title="The connection limit was reached">
        <p>Last time: <DateTime value={report.full_at} epochUnit="s" />. Since the agent started, {formatCount(report.closed_total, 'connection was', 'connections were')} closed or refused because of the limit. The agent reports about every 5 minutes.</p>
      </Alert>
    {/if}

    {#if canConfigure}
      <form bind:this={formElement} novalidate onsubmit={save}>
        <fieldset>
          <legend class="sr-only">Connection limit</legend>
          <label class="choice">
            <input type="radio" name={`${uid}-mode`} checked={!form.own} disabled={saving} onchange={() => { form.own = false; clearErrors(); }} />
            <span>{automaticText(report)}</span>
          </label>
          <label class="choice">
            <input type="radio" name={`${uid}-mode`} checked={form.own} disabled={saving} onchange={() => { form.own = true; clearErrors(); }} />
            <span>Own number</span>
          </label>
        </fieldset>
        {#if form.own}
          <div class="own">
            <Field label="Number of connections" hint={`Whole number ${CONNECTIONS_RANGE}.`} error={fieldError}>
              {#snippet children(control)}
                <input
                  {...control}
                  aria-describedby={[control['aria-describedby'], exceeds ? `${uid}-exceeds` : ''].filter(Boolean).join(' ')}
                  class="number"
                  type="text"
                  inputmode="numeric"
                  autocomplete="off"
                  disabled={saving}
                  bind:value={form.text}
                  oninput={clearErrors}
                />
              {/snippet}
            </Field>
            {@render exceedsWarning()}
          </div>
        {/if}
        <InlineError message={formError} />
        {#if tracker.isDirty}
          <div><Button type="submit" loading={saving}>Save</Button></div>
        {/if}
      </form>
    {:else}
      <p class="value">{stored === null ? automaticText(report) : `Own number: ${formatCount(stored, 'connection')}`}</p>
      {#if stored !== null}<p class="muted">{automaticText(report)}</p>{/if}
      {@render exceedsWarning()}
      <p class="muted">Only a project member or owner can change this.</p>
    {/if}

    {#if pending}
      <p class="muted">The server last reported a limit of {formatNumber(report.limit)}. A new setting shows there after the next report, in about 5 minutes. If the number stays lower than your setting, raise <code>LimitNOFILE</code> of the agent's service.</p>
    {/if}
  {/if}
</section>

<style>
  .panel { display: flex; flex-direction: column; gap: var(--sp-3); padding: var(--sp-4) var(--sp-5); background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-lg); min-width: 0; }
  h2 { margin: 0; font-size: var(--fs-md); color: var(--text-primary); }
  .panel-head p { margin: var(--sp-1) 0 0; max-width: 75ch; font-size: var(--fs-sm); color: var(--text-muted); line-height: 1.5; }
  form { display: flex; flex-direction: column; gap: var(--sp-3); }
  fieldset { display: flex; flex-direction: column; gap: var(--sp-2); margin: 0; padding: 0; border: 0; min-width: 0; }
  .choice { display: flex; align-items: center; gap: var(--sp-2); font-size: var(--fs-base); color: var(--text-primary); cursor: pointer; }
  .choice input { margin: 0; flex: none; accent-color: var(--accent); }
  .own { display: flex; flex-direction: column; gap: var(--sp-2); padding-left: var(--sp-5); max-width: 36rem; }
  .own input.number { max-width: 14rem; }
  .value { margin: 0; font-size: var(--fs-base); color: var(--text-primary); }
  .muted { margin: 0; font-size: var(--fs-sm); color: var(--text-muted); line-height: 1.5; }
</style>
