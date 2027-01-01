<!--
  ProxyWarningBadge: small list indicator for an app's proxy_warnings: the proxy trust settings, an agent that is
  too old for the policy, and in red settings the agent did not take and the programs or search engines bad bot
  protection refused. Renders nothing without warnings; the messages are in the
  title and the accessible name.
-->
<script lang="ts">
  import type { ProxyWarning } from '#lib/api.js';
  import { Badge } from '#lib/components/ui/index.js';
  import { configWarningTone } from '#lib/tone.js';
  import { isBotWarning, isRefusedWarning } from './bot-card';

  let { warnings = undefined }: { warnings?: ProxyWarning[] | null } = $props();

  const all = $derived((warnings ?? []).filter((w) => w && typeof w.message === 'string'));
  const list = $derived(all.filter((w) => !isBotWarning(w) && !isRefusedWarning(w) && w.code !== 'POLICY_NEEDS_NEWER_AGENT'));
  const agentText = $derived(all.filter((w) => w.code === 'POLICY_NEEDS_NEWER_AGENT').map((w) => w.message).join(' '));
  const refused = $derived(all.find(isRefusedWarning));
  const text = $derived(list.map((w) => w.message).join(' '));
  const bots = $derived(all.filter(isBotWarning));
  const botText = $derived(bots.map((w) => w.message).join(' '));
  const botLabel = $derived(bots.some((w) => w.code === 'BOT_SEARCH_ENGINE_REFUSED') ? 'Search engine refused' : 'Bots refused');
</script>

{#if refused}
  <span class="pw"><Badge tone="danger" title={refused.message}>{refused.code === 'APP_NOT_SERVED' ? 'Not served' : 'Settings refused'}</Badge><span class="sr-only">: {refused.message}</span></span>
{/if}
{#if list.length}
  <span class="pw"><Badge tone={configWarningTone(list[0].code)} title={text}>Review proxy trust</Badge><span class="sr-only">: {text}</span></span>
{/if}
{#if agentText}
  <span class="pw"><Badge tone="warning" title={agentText}>Update agent</Badge><span class="sr-only">: {agentText}</span></span>
{/if}
{#if bots.length}
  <span class="pw"><Badge tone="danger" title={botText}>{botLabel}</Badge><span class="sr-only">: {botText}</span></span>
{/if}

<style>
  .pw { display: inline-flex; margin-left: var(--sp-2); vertical-align: middle; }
</style>
