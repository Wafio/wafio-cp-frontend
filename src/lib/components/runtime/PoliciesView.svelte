<!--
  PoliciesView: Enforcement, Detection, Correlations, Templates and Services as URL
  sections (?section=) under the Policies tab. A control plane without behaviour
  alerts has no Services section.
-->
<script lang="ts">
  import type { DetectionRule, EnforcementPolicy, TraceStatus } from '#lib/api.js';
  import type { HostScope } from '#lib/host-scope.svelte.js';
  import Tabs from '#lib/components/ui/Tabs.svelte';
  import { tabDomIds } from '#lib/components/ui/tabs.js';
  import CorrelationRules from './CorrelationRules.svelte';
  import DetectionRules from './DetectionRules.svelte';
  import EnforcementPolicies from './EnforcementPolicies.svelte';
  import PolicyTemplates from './PolicyTemplates.svelte';
  import ServicesView from './ServicesView.svelte';
  import { POLICY_SECTIONS, type PolicySection, type RuleFilter } from './url';

  let {
    projectId,
    scope,
    section,
    canConfigure = false,
    canManage = false,
    policiesVersion = 0,
    rulesVersion = 0,
    status = null,
    onsection,
    oneditpolicy,
    oneditrule,
    onpoliciesimported,
    ruleFilter = '',
    onrulefilter,
    services = false,
    hostLabel = '',
  }: {
    projectId: string;
    scope: HostScope;
    section: PolicySection;
    canConfigure?: boolean;
    canManage?: boolean;
    policiesVersion?: number;
    rulesVersion?: number;
    status?: TraceStatus | null;
    onsection: (section: PolicySection) => void;
    oneditpolicy: (policy: EnforcementPolicy | null) => void;
    oneditrule: (rule: DetectionRule | null) => void;
    onpoliciesimported: () => void;
    ruleFilter?: RuleFilter;
    onrulefilter: (filter: RuleFilter) => void;
    /** The control plane knows what services do. */
    services?: boolean;
    hostLabel?: string;
  } = $props();

  const tabs = $derived(POLICY_SECTIONS.filter((t) => services || t.id !== 'services'));
  const shown = $derived(section === 'services' && !services ? 'enforcement' : section);
  let value = $state<string>('enforcement');
  const panelIds = $derived(tabDomIds('runtime-policies', shown));
  $effect.pre(() => {
    value = shown;
  });
</script>

<!-- Panels follow the committed section (URL), like the page tabs. -->
<Tabs {tabs} bind:value onchange={(id) => onsection(id as PolicySection)} label="Policy sections" size="sm" id="runtime-policies" panels="external" />
<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<div class="section-body" role="tabpanel" id={panelIds.panel} aria-labelledby={panelIds.tab} tabindex="0">
      {#if shown === 'enforcement'}
        <EnforcementPolicies {projectId} {scope} {canConfigure} version={policiesVersion} traceStatus={status} onedit={oneditpolicy} ontemplates={() => onsection('templates')} />
      {:else if shown === 'detection'}
        <DetectionRules {projectId} {scope} {canConfigure} version={rulesVersion} onedit={oneditrule} filter={ruleFilter} onfilter={onrulefilter} />
      {:else if shown === 'correlations'}
        <CorrelationRules {projectId} {canManage} />
      {:else if shown === 'templates'}
        <PolicyTemplates {projectId} {scope} {canConfigure} onimported={onpoliciesimported} />
      {:else if shown === 'services'}
        <ServicesView {projectId} hostId={scope.hostId} {hostLabel} {canConfigure} />
      {/if}
</div>

<style>
  .section-body { padding-top: var(--sp-4); min-width: 0; }
</style>
