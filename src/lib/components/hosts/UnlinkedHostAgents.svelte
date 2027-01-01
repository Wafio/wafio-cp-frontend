<!--
  Host agents that no host owns: the notice, one row per agent and the delete
  of each. `removing` is bound so the page can pause its refresh while the
  dialog is open.
-->
<script lang="ts">
  import Alert from '#lib/components/ui/Alert.svelte';
  import Button from '#lib/components/ui/Button.svelte';
  import DataTable from '#lib/components/ui/DataTable.svelte';
  import DateTime from '#lib/components/ui/DateTime.svelte';
  import InlineError from '#lib/components/ui/InlineError.svelte';
  import StatusDot from '#lib/components/ui/StatusDot.svelte';
  import type { DataTableColumn } from '#lib/components/ui/types.js';
  import AgentDelete from '#lib/components/apps/AgentDelete.svelte';
  import type { FleetAgent } from '#lib/api.js';

  let {
    projectId,
    count,
    agents,
    error,
    canConfigure,
    removing = $bindable(null),
    onretry,
  }: {
    projectId: string;
    /** `unlinked_host_agents` of the fleet list. */
    count: number;
    /** null while the list has not loaded. */
    agents: FleetAgent[] | null;
    error: string | null;
    canConfigure: boolean;
    removing?: FleetAgent | null;
    onretry: () => void;
  } = $props();

  const columns: DataTableColumn<FleetAgent>[] = [
    { key: 'name', label: 'Agent', rowHeader: true },
    { key: 'hostname', label: 'Hostname' },
    { key: 'last_seen', label: 'Last seen', nowrap: true },
  ];
</script>

<div class="unlinked">
  <Alert
    tone="warning"
    compact
    title={`${count} host ${count === 1 ? 'agent is' : 'agents are'} not linked to a host`}
    message={`An agent is not linked when it connects without a host key (WAFIO_HOST_KEY) and no active host has its hostname as name, for example after that host was revoked or deleted. No host here then shows its firewall and runtime state. Restart it with the key of a host to link it${canConfigure ? ', or delete it' : '. A project member or owner can delete it'}.`}
  />
  {#if agents && error}<InlineError message={`Refresh failed: ${error}`} {onretry} />{/if}
  {#if agents && agents.length < count}<p class="partial">Only {agents.length} of {count} could be read.</p>{/if}
  <DataTable
    rows={agents ?? []}
    {columns}
    rowKey={(a) => a.id}
    caption="Host agents not linked to a host"
    itemLabel="agents"
    error={agents ? null : error}
    {onretry}
    emptyTitle="No host agent without a host"
    emptyMessage="The list changed. It updates on the next refresh."
    actions={canConfigure ? rowActions : undefined}
    stack
  >
    {#snippet cell(a, column)}
      {#if column.key === 'name'}
        {a.name}
      {:else if column.key === 'hostname'}
        {a.hostname || 'Not reported'}
      {:else if a.is_online}
        <StatusDot status="online" />
      {:else}
        <DateTime value={a.last_seen} relative fallback="Never" />
      {/if}
    {/snippet}
  </DataTable>
</div>

{#snippet rowActions(a: FleetAgent)}
  <Button variant="ghost" size="sm" aria-label={`Delete ${a.name}`} onclick={() => (removing = a)}>Delete</Button>
{/snippet}

<AgentDelete
  {projectId}
  bind:agent={removing}
  {canConfigure}
  deletedText="Its firewall rules and runtime security policies were removed. If it connects again, it starts without them."
>
  {#snippet consequences()}
    <p>The agent is removed together with its firewall rules and runtime security policies.</p>
    <p>The dashboard stops showing its events at once. They stay stored until data retention removes them, and its incidents stay listed.</p>
    <p>Nothing is uninstalled on its machine. Stop a running agent there first.</p>
  {/snippet}
  {#snippet forced()}
    <p>It still runs. When it registers again, it starts without its firewall rules and runtime security policies: the rules it enforces now are cleared.</p>
  {/snippet}
</AgentDelete>

<style>
  .unlinked { display: grid; gap: var(--sp-2); min-width: 0; }
  .partial { margin: 0; font-size: var(--fs-sm); color: var(--text-secondary); }
</style>
