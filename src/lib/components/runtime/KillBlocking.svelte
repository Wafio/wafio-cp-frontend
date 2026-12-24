<!--
  KillBlocking: the switch for Kill blocking (BPF-LSM) of one host. killBlockingView decides what it shows and why
  it is locked. Both directions ask first; turning on reads the policies and the status again and names them.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { getTraceStatus, listPolicies, updateKillBlocking, type TraceStatus } from '#lib/api.js';
  import { formatNumber } from '#lib/format.js';
  import { createLifecycle, type HostScope } from '#lib/host-scope.svelte.js';
  import { killBlockingView, lsmUnsureHelp } from '#lib/trace-status.js';
  import ConfirmModal from '#lib/components/ui/ConfirmModal.svelte';
  import InlineError from '#lib/components/ui/InlineError.svelte';
  import Switch from '#lib/components/ui/Switch.svelte';
  import { killBlockingPolicies } from './policy';

  let {
    projectId,
    scope,
    hostLabel,
    status,
    canConfigure = false,
    canManage = false,
    onchanged,
  }: {
    projectId: string;
    scope: HostScope;
    hostLabel: string;
    status: TraceStatus | null;
    canConfigure?: boolean;
    canManage?: boolean;
    /** Reads the status again. */
    onchanged: () => void | Promise<unknown>;
  } = $props();

  const life = createLifecycle();
  // The view is keyed per host: it lives within one scope epoch.
  const hostEpoch = untrack(() => scope.epoch);

  const view = $derived(killBlockingView(status, canConfigure, canManage));
  const unsure = $derived(lsmUnsureHelp(status));
  const host = $derived(hostLabel || 'this host');

  let busy = $state(false);
  let error = $state<string | null>(null);
  /** The open dialog. */
  let confirm = $state.raw<{ on: false } | { on: true; blocks: string[]; kills: string[]; partial: boolean; chains: number } | null>(null);

  function stale(): boolean {
    return life.destroyed || scope.isStale(hostEpoch);
  }

  async function ask(on: boolean) {
    if (busy) return;
    error = null;
    if (!on) {
      confirm = { on: false };
      return;
    }
    busy = true;
    const [policies, fresh] = await Promise.all([listPolicies(projectId, scope.agentId, scope.hostId), getTraceStatus(projectId, scope.agentId, scope.hostId)]);
    if (stale()) return;
    busy = false;
    if (!policies.data || !fresh.data) error = policies.error?.error ?? fresh.error?.error ?? 'The policies and the status could not be read.';
    else confirm = { on, ...killBlockingPolicies(policies.data, fresh.data.lsm_candidate_ids), chains: fresh.data.correlation_rules ?? 0 };
  }

  async function apply() {
    if (!confirm) return;
    busy = true;
    const res = await updateKillBlocking(projectId, confirm.on, scope.agentId, scope.hostId);
    if (stale()) return;
    // Also after a refusal: the host is then not what the page showed.
    await onchanged();
    if (stale()) return;
    busy = false;
    confirm = null;
    error = res.error?.error ?? null;
  }
</script>

{#if view}
  <div class="kill-blocking" class:busy>
    <Switch bind:checked={() => view.checked, ask} label="Block before the kill" hint={view.line} locked={view.locked}>
      <p class="muted">{#each view.help.split('`') as part, i (i)}{#if i % 2}<code>{part}</code>{:else}{part}{/if}{/each}</p>
      {#if unsure}<p class="muted">{unsure}</p>{/if}
    </Switch>
    <InlineError message={error} />
  </div>
{/if}

<ConfirmModal
  open={confirm !== null}
  title={confirm?.on ? `Block before the kill on ${host}?` : `Stop blocking on ${host}?`}
  confirmLabel={confirm?.on ? 'Turn on blocking' : 'Turn off blocking'}
  tone="warning"
  loading={confirm !== null && busy}
  onconfirm={apply}
  onclose={() => (confirm = null)}
>
  <div class="confirm-body">
    {#if confirm?.on}
      {#if confirm.blocks.length}
        <p>These Kill policies start to block{confirm.partial ? '. One that matches part of a process name blocks only a process whose name equals a term:' : ':'}</p>
        <ul>{#each confirm.blocks as name, i (i)}<li>{name}</li>{/each}</ul>
      {/if}
      {#if confirm.kills.length}
        <p>These only kill, as now, because the kernel cannot match them exactly:</p>
        <ul>{#each confirm.kills as name, i (i)}<li>{name}</li>{/each}</ul>
      {/if}
      {#if !confirm.blocks.length && !confirm.kills.length}<p>No Kill policy is enabled on this host.</p>{/if}
      {#if confirm.chains > 0}<p>{formatNumber(confirm.chains)} kill {confirm.chains === 1 ? 'chain also blocks its' : 'chains also block their'} last step.</p>{/if}
      <p>An older kernel can refuse some of these checks. The Policies tab shows the result.</p>
    {:else}
      <p>Kill policies and kill chains still kill, after the operation has run.</p>
    {/if}
  </div>
</ConfirmModal>

<style>
  /* Pulled up so the label starts where the first row of the other panels does, despite the switch's own padding. */
  .kill-blocking { margin-top: calc(var(--sp-4) * -1); min-width: 0; overflow-wrap: anywhere; }
  /* A readable measure for the texts; the switch stays at the panel edge. */
  .kill-blocking :global(.sw-text) { max-width: 40rem; }
  .busy { cursor: progress; }
  .kill-blocking :global(.ui-inline-error) { margin-top: var(--sp-3); }
  .muted { margin: var(--sp-2) 0 0; font-size: var(--fs-xs); line-height: 1.5; color: var(--text-muted); }
  .confirm-body { display: grid; gap: var(--sp-2); font-size: var(--fs-sm); }
  .confirm-body p, .confirm-body ul { margin: 0; }
  .confirm-body ul { padding-left: var(--sp-5); }
</style>
