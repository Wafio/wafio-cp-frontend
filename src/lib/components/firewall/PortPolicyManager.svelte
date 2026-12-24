<!--
  PortPolicyManager: port-rule switch and default policies with the lockout
  guards, per Deny all direction what happens to protocols other than TCP and
  UDP, and under egress Deny all who may reach the control plane. Edits the
  Settings draft; the hints update as you type, and the full lockout check runs
  again when you save.
-->
<script lang="ts">
  import './controls.css';
  import Button from '#lib/components/ui/Button.svelte';
  import Switch from '#lib/components/ui/Switch.svelte';
  import ChoiceGroup from '#lib/components/waf-policy/ChoiceGroup.svelte';
  import type { EBPFPortPolicy, EBPFPortPolicyConfig } from '#lib/api.js';
  import { DEFAULT_CONTROL_PLANE_PORT, egressAllows, guardedSSHPorts, permanentIngressAllows, portRuleLabel, sshAllowed } from './rules';
  import { applyDefaultPick, CONTROL_PLANE_EGRESS, OTHER_PROTOCOLS } from './settings';

  let {
    value = $bindable<EBPFPortPolicyConfig>(),
    saved = null,
    otherSupported = undefined,
    controlPlaneSupported = undefined,
    controlPlanePort = DEFAULT_CONTROL_PLANE_PORT,
    conntrack,
    portRules = [],
    sshPorts = null,
    disabled = false,
    onaddrule,
  }: {
    value: EBPFPortPolicyConfig;
    /** What the host has stored; the essential preselection compares against it. */
    saved?: EBPFPortPolicyConfig | null;
    /** `other_protocols_supported`; undefined = older control plane, the choice is not shown. */
    otherSupported?: boolean;
    /** `control_plane_egress_supported`, likewise. */
    controlPlaneSupported?: boolean;
    /** Agent gRPC port of the control plane. */
    controlPlanePort?: number;
    /** Connection tracking in the same draft. */
    conntrack: boolean;
    portRules?: readonly EBPFPortPolicy[];
    /** sshd ports the host agent reported; empty = 22. */
    sshPorts?: readonly number[] | null;
    disabled?: boolean;
    /** Opens Add rules for a port rule. */
    onaddrule: () => void;
  } = $props();

  const uid = $props.id();
  const ingressAllows = $derived(permanentIngressAllows(portRules));
  const sshOpen = $derived(sshAllowed(portRules, sshPorts));
  const sshText = $derived(guardedSSHPorts(sshPorts).map((p) => `${p}/tcp`).join(', '));
  const outbound = $derived(egressAllows(portRules));
  const ingressDeny = $derived(value.enabled && value.default_ingress === 'deny');
  const egressDeny = $derived(value.enabled && value.default_egress === 'deny');
  // An agent that applies neither can still go back to allow.
  const otherOptions = $derived(OTHER_PROTOCOLS.map((option) => ({ ...option, disabled: !otherSupported && option.value !== 'allow' })));
  const controlPlaneOptions = $derived(CONTROL_PLANE_EGRESS.map((option) => ({ ...option, disabled: !controlPlaneSupported && option.value !== 'any_process' })));

  const DEFAULTS = [
    { direction: 'ingress', name: 'in', title: 'Ingress default', note: 'ports without a rule, new inbound connections' },
    { direction: 'egress', name: 'out', title: 'Egress default', note: 'remote ports without a rule' },
  ] as const;
  const PICKS = [['allow', 'Allow all'], ['deny', 'Deny all']] as const;
</script>

{#snippet others(direction: 'ingress' | 'egress', legend: string)}
  <ChoiceGroup
    {legend}
    name={`${uid}-other-${direction}`}
    options={otherOptions}
    columns={3}
    disabled={disabled || !value.enabled}
    hint={!otherSupported
      ? "This host's agent does not apply this choice: under Deny all it passes every protocol other than TCP and UDP. Update the host agent to choose Essential or Deny."
      : direction === 'egress' && value.other_protocols_egress !== 'allow'
        ? 'A ping that this host starts needs an egress ALLOW rule for ICMP (ICMPv6 for IPv6).'
        : undefined}
    bind:value={value[`other_protocols_${direction}`]}
  />
{/snippet}

<div class="ppm">
  <Switch bind:checked={value.enabled} {disabled} label="Apply port rules" hint="Evaluate the port rules in Access rules and the default policies below (ingress at XDP, egress at TC)." />

  <div class="ppm-defaults">
    {#each DEFAULTS as { direction, name, title, note } (direction)}
      <fieldset class="ppm-group" disabled={disabled || !value.enabled}>
        <legend>{title} <span class="fw-muted">({note})</span></legend>
        <div class="fw-segmented">
          {#each PICKS as [picked, label] (picked)}
            <label><input type="radio" name={`${uid}-${name}`} value={picked} bind:group={value[`default_${direction}`]} onchange={() => applyDefaultPick(value, saved, direction, picked, otherSupported, controlPlaneSupported)} />{label}</label>
          {/each}
        </div>
      </fieldset>
    {/each}
  </div>

  {#if ingressDeny}
    <ul class="ppm-checks" aria-label="Ingress deny all requirements">
      <li class:ok={conntrack} class:bad={!conntrack}>
        <strong>{conntrack ? 'Met' : 'Missing'}:</strong> connection tracking {conntrack ? 'is on' : 'is off. Turn it on under Protections'}.
      </li>
      <li class:ok={sshOpen} class:bad={!sshOpen}>
        <strong>{sshOpen ? 'Met' : 'Missing'}:</strong>
        {#if sshOpen}
          SSH ({sshText}) stays open{ingressAllows.length ? `; permanent ingress ALLOW rules: ${ingressAllows.map((rule) => portRuleLabel(rule)).join(', ')}` : ''}.
        {:else}
          no permanent ingress TCP ALLOW for the SSH port ({sshText}) that no other rule overrides, so SSH would be dropped and the control plane refuses Deny all.
          <Button variant="outline" size="sm" {disabled} onclick={onaddrule}>Add an SSH rule</Button>
        {/if}
      </li>
    </ul>
  {/if}
  {#if otherSupported !== undefined && value.default_ingress === 'deny'}
    {@render others('ingress', 'Ingress: protocols other than TCP and UDP')}
  {/if}
  {#if egressDeny}
    <p class="ppm-warn">
      {#if !conntrack}<strong>Missing:</strong> connection tracking is off. Egress Deny all needs it; turn it on under Protections.{/if}
      Replies to inbound connections (SSH sessions included), the agent's control-plane connection, DHCP client requests and IPv6 neighbour discovery always pass. Other outbound TCP and UDP traffic needs an egress ALLOW rule; allow DNS (53/udp) to keep name resolution working.
      {outbound.length ? `Open outbound by rule: ${outbound.map((rule) => portRuleLabel(rule)).join(', ')}.` : 'No egress ALLOW rule exists yet.'}
    </p>
  {/if}
  {#if otherSupported !== undefined && value.default_egress === 'deny'}
    {@render others('egress', 'Egress: protocols other than TCP and UDP')}
  {/if}
  {#if controlPlaneSupported !== undefined && value.default_egress === 'deny'}
    <!-- Not tied to "Apply port rules": the pass to the control plane also skips the egress blocklist. -->
    <ChoiceGroup
      legend="Who may reach the control plane"
      name={`${uid}-control-plane`}
      options={controlPlaneOptions}
      columns={2}
      {disabled}
      hint={!controlPlaneSupported
        ? "This host's agent does not apply this choice: every program can reach the control plane. Update the host agent."
        : value.control_plane_egress === 'agents_only'
          ? `Containers with a network of their own are not checked. Containers on the bridge of the protected interface or with a macvlan of it are checked by their numeric user, so root in one of them can connect. A WAF agent that runs under another user than its service, for example in a container on the host network, needs an outbound ALLOW rule for ${controlPlanePort}/tcp, which lets every other program through as well.`
          : undefined}
      value={value.control_plane_egress ?? 'any_process'}
      onchange={(picked) => (value.control_plane_egress = picked)}
    />
  {/if}
</div>

<style>
  .ppm { display: grid; gap: var(--sp-4); }
  .ppm-defaults { display: flex; flex-wrap: wrap; gap: var(--sp-4) var(--sp-6); }
  .ppm-group { border: 0; margin: 0; padding: 0; min-width: 0; display: grid; gap: var(--sp-2); }
  .ppm-group legend { padding: 0; margin-bottom: var(--sp-2); font-size: var(--fs-xs); font-weight: var(--fw-medium); color: var(--text-secondary); }
  .ppm-group:disabled { opacity: 0.6; }
  .ppm-checks { display: grid; gap: var(--sp-2); margin: 0; padding: 0; list-style: none; font-size: var(--fs-xs); color: var(--text-secondary); line-height: 1.5; }
  .ppm-checks li { display: flex; flex-wrap: wrap; align-items: center; gap: var(--sp-2); padding-left: var(--sp-3); border-left: 2px solid var(--border); }
  .ppm-checks li.ok { border-left-color: var(--success); }
  .ppm-checks li.ok strong { color: var(--success); }
  .ppm-checks li.bad { border-left-color: var(--danger); }
  .ppm-checks li.bad strong { color: var(--danger); }
  .ppm-warn { margin: 0; padding-left: var(--sp-3); border-left: 2px solid var(--warning); font-size: var(--fs-xs); color: var(--text-secondary); line-height: 1.5; }
  .ppm-warn strong { color: var(--warning); }
</style>
