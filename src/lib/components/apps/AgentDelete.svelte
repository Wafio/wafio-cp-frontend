<!--
  Delete one agent of a project: a typed confirmation, then "Delete anyway"
  when the control plane refuses because the agent is online. The dialog is
  open while `agent` is set.
-->
<script lang="ts">
  import { tick, type Snippet } from 'svelte';
  import { deleteProjectAgent, type FleetAgent } from '#lib/api.js';
  import ConfirmModal from '#lib/components/ui/ConfirmModal.svelte';
  import { toast } from '#lib/stores/toast.js';
  import { agentDeleteError, isAgentOnlineRefusal } from './inventory.js';

  let {
    projectId,
    agent = $bindable(null),
    canConfigure,
    deletedText,
    ondeleted,
    consequences,
    forced,
  }: {
    projectId: string;
    agent?: FleetAgent | null;
    canConfigure: boolean;
    /** Success message after the delete. */
    deletedText: string;
    ondeleted?: () => void;
    /** What the first confirmation says the delete does. */
    consequences: Snippet;
    /** What "Delete anyway" says about an agent that still runs. */
    forced: Snippet;
  } = $props();

  /** The agent the control plane refused to delete because it is online. */
  let onlineId = $state<string | null>(null);
  let deleting = $state(false);
  const forcing = $derived(agent !== null && onlineId === agent.id);
  const service = $derived(agent?.kind === 'waf' ? 'wafio-waf-agent' : 'wafio-host-agent');

  function close() {
    agent = null;
    onlineId = null;
  }

  async function remove(force: boolean) {
    const target = agent;
    if (!target || !canConfigure || deleting) return;
    deleting = true;
    const res = await deleteProjectAgent(projectId, target.id, { force });
    deleting = false;
    if (res.error) {
      if (!force && isAgentOnlineRefusal(res.error)) {
        onlineId = target.id;
        return;
      }
      toast.error(agentDeleteError(res.error), 'Agent not deleted');
      return;
    }
    close();
    toast.success(deletedText, `${target.name} deleted`);
    ondeleted?.();
    // The row and its button go with the reload, so focus moves to the page heading.
    await tick();
    const heading = document.querySelector<HTMLElement>('h1');
    heading?.setAttribute('tabindex', '-1');
    heading?.focus({ preventScroll: true });
  }
</script>

<ConfirmModal
  open={agent !== null && !forcing}
  tone="danger"
  title={`Delete ${agent?.name ?? 'agent'}?`}
  confirmLabel="Delete agent"
  requireText={agent?.name ?? ''}
  loading={deleting}
  onconfirm={() => void remove(false)}
  onclose={close}
>
  <div class="confirm-text">{@render consequences()}</div>
</ConfirmModal>

<ConfirmModal
  open={forcing}
  tone="danger"
  title={`${agent?.name ?? 'The agent'} is online`}
  confirmLabel="Delete anyway"
  loading={deleting}
  onconfirm={() => void remove(true)}
  onclose={close}
>
  <div class="confirm-text">
    {@render forced()}
    <p>To keep it from registering again, stop it on its machine first (<code>systemctl stop {service}</code>), wait until it shows offline, then delete it.</p>
  </div>
</ConfirmModal>

<style>
  .confirm-text { margin: 0; color: var(--text-secondary); line-height: 1.5; display: flex; flex-direction: column; gap: var(--sp-2); }
  .confirm-text :global(p) { margin: 0; }
  code { font-family: var(--font-mono); overflow-wrap: anywhere; }
</style>
