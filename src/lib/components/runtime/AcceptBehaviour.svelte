<!--
  AcceptBehaviour: "Accept as normal" for things a service does, from an incident or from the Services list.
  Mounted while it is open; the parent moves focus to what it says afterwards.
-->
<script lang="ts">
  import { tick, untrack } from 'svelte';
  import { acceptBehaviour } from '#lib/api.js';
  import { formatNumber, middleCut } from '#lib/format.js';
  import Alert from '#lib/components/ui/Alert.svelte';
  import ConfirmModal from '#lib/components/ui/ConfirmModal.svelte';
  import { coveredLabel, coverNotes, NAME_MAX, type Act } from './behaviour';
  import CutText from './CutText.svelte';

  let {
    projectId,
    host = 'This host',
    acts,
    onclose,
    onaccepted,
  }: {
    projectId: string;
    /** Name of the host the acts were seen on. */
    host?: string;
    acts: Act[];
    onclose: () => void;
    /** Runs before onclose, while the parent still holds what was open; `resolved` counts the incidents this closed. */
    onaccepted: (accepted: number, resolved: number, allHosts: boolean) => void;
  } = $props();

  const uid = $props.id();
  // The acts of one dialog are those of one service.
  const service = $derived(acts[0]?.service ?? '');
  const lines = $derived(acts.map((a) => ({ id: a.id, full: coveredLabel(a.question, a.target), short: coveredLabel(a.question, middleCut(a.target, NAME_MAX)) })));
  let chosen = $state<string[]>(untrack(() => acts.map((a) => a.id)));
  let allHosts = $state(false);
  let saving = $state(false);
  let error = $state('');
  let whole = $state<string[]>([]);
  let errorBox = $state<HTMLElement>();
  const notes = $derived(coverNotes(acts.filter((a) => chosen.includes(a.id))));
  const confirmLabel = $derived(acts.length > 1 ? `Accept ${chosen.length === 1 ? '1 thing' : `${formatNumber(chosen.length)} things`}` : 'Accept as normal');

  // shortcut: the server takes 200 entries in one call; a longer choice is refused by it and can be unticked.
  async function accept() {
    saving = true;
    error = '';
    const res = await acceptBehaviour(projectId, chosen, allHosts);
    saving = false;
    if (res.error || !res.data) {
      error = res.error?.error || 'It could not be accepted.';
      // The pressed button was disabled while saving and lost focus: what happened takes it.
      await tick();
      errorBox?.focus();
      return;
    }
    onaccepted(chosen.length, res.data.resolved_incidents?.length ?? 0, allHosts);
    onclose();
  }
</script>

<ConfirmModal open title="Accept as normal" {confirmLabel} tone="primary" loading={saving} confirmDisabled={chosen.length === 0} onconfirm={accept} {onclose}>
  <div class="accept">
    {#if acts.length === 1}
      <p><code><CutText text={service} short={middleCut(service, NAME_MAX)} /></code> <CutText text={lines[0].full} short={lines[0].short} /></p>
    {:else}
      <fieldset>
        <legend><code><CutText text={service} short={middleCut(service, NAME_MAX)} /></code></legend>
        <ul>
          {#each lines as line (line.id)}
            {@const open = whole.includes(line.id)}
            <li>
              <label>
                <input type="checkbox" bind:group={chosen} value={line.id} disabled={saving} aria-label={line.short === line.full ? undefined : line.full} />
                <span class="literal">{open ? line.full : line.short}</span>
              </label>
              {#if line.short !== line.full}
                <button type="button" class="more" aria-expanded={open} aria-label={`${open ? 'Shorten' : 'Show all'}: ${line.full}`} onclick={() => (whole = open ? whole.filter((id) => id !== line.id) : [...whole, line.id])}>{open ? 'Shorten' : 'Show all'}</button>
              {/if}
            </li>
          {/each}
        </ul>
      </fieldset>
    {/if}
    <fieldset>
      <legend>Accept for</legend>
      <label><input type="radio" name="{uid}-where" checked={!allHosts} disabled={saving} onchange={() => (allHosts = false)} /><span>{host} only</span></label>
      <label><input type="radio" name="{uid}-where" checked={allHosts} disabled={saving} onchange={() => (allHosts = true)} /><span>All hosts of this project</span></label>
    </fieldset>
    <p class="note">WAFio stops reporting this for the service, also by the built-in rules on services. Other rules, such as those on password files, still report. You can take it back under Policies, Services.</p>
    {#each notes as note (note)}<p class="note">{note}</p>{/each}
    {#if error}<div tabindex="-1" bind:this={errorBox}><Alert tone="error" compact message={error} /></div>{/if}
  </div>
</ConfirmModal>

<style>
  .accept { display: grid; gap: var(--sp-3); font-size: var(--fs-sm); color: var(--text-secondary); min-width: 0; }
  p { margin: 0; overflow-wrap: anywhere; }
  fieldset { border: 0; margin: 0; padding: 0; min-width: 0; }
  legend { padding: 0; margin-bottom: var(--sp-1); color: var(--text-muted); font-size: var(--fs-xs); overflow-wrap: anywhere; }
  ul { list-style: none; margin: 0; padding: 0; max-height: 14rem; overflow-y: auto; }
  label { display: flex; align-items: center; gap: var(--sp-2); min-height: max(2rem, var(--tap-min)); min-width: 0; color: var(--text-primary); cursor: pointer; }
  .more { margin-left: calc(max(1rem, var(--tap-box)) + var(--sp-2)); padding: 0; border: 0; background: none; color: var(--text-secondary); font: inherit; font-size: var(--fs-xs); text-decoration: underline; cursor: pointer; }
  .more:focus-visible { outline: var(--ring-width) solid var(--ring-color); outline-offset: 2px; }
  label span { overflow-wrap: anywhere; min-width: 0; }
  input { flex: none; }
  code { font-size: var(--fs-xs); }
</style>
