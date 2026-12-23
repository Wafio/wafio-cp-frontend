// Choices of host policies: what a default deny does with protocols other than TCP and UDP, rules for
// protocols without ports, how far a runtime policy reaches, and the ICMP type of firewall events.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import { renderComponent } from './support/ssr';
import { countChanges, normalizePortPolicy, otherProtocolsAfterDefault } from '../src/lib/components/firewall/settings';
import { firewallState, otherProtocolChanges } from '../src/lib/components/firewall/lockout';
import { buildAccessRules, describeAdd, icmpTypeText, portRuleLabel, protocolOptions, resolveProtocol } from '../src/lib/components/firewall/rules';
import { accessRuleToApply, describeRemove, removeRuleToApply } from '../src/lib/host-fleet';
import { defaultPolicyDraft, draftFromPolicy, expectsNormalWorkAlerts, policySaveBody, policyToggleBody, showsCoverage } from '../src/lib/components/runtime/policy';
import { POLICY_TEMPLATES, templateToPolicyBody } from '../src/lib/policyTemplates';
import type { EnforcementPolicy } from '../src/lib/api';

Bun.plugin({
  name: 'app-environment-stub',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { default: PortPolicyManager } = await import('../src/lib/components/firewall/PortPolicyManager.svelte');
const { default: PortRuleForm } = await import('../src/lib/components/firewall/PortRuleForm.svelte');
const { default: PolicyEditor } = await import('../src/lib/components/runtime/PolicyEditor.svelte');

const denyIngress = { enabled: true, default_ingress: 'deny', default_egress: 'allow' };

describe('protocols other than TCP and UDP', () => {
  test('essential is preselected only when a saved allow turns into deny', () => {
    const saved = { default: 'allow', other: 'allow' as const };
    expect(otherProtocolsAfterDefault('deny', saved, true)).toBe('essential');
    expect(otherProtocolsAfterDefault('allow', saved, true)).toBe('allow');
    expect(otherProtocolsAfterDefault('deny', { default: 'deny', other: 'allow' }, true)).toBe('allow');
    expect(otherProtocolsAfterDefault('deny', { default: 'allow', other: 'deny' }, true)).toBe('deny');
    expect(otherProtocolsAfterDefault('deny', saved, false)).toBe('allow');
  });

  test('the draft shows the stored value, absent as allow, and carries nothing for an older control plane', () => {
    expect(normalizePortPolicy(denyIngress, true)).toEqual({ ...denyIngress, other_protocols_ingress: 'allow', other_protocols_egress: 'allow' });
    expect(normalizePortPolicy({ ...denyIngress, other_protocols_ingress: 'deny' }, false).other_protocols_ingress).toBe('deny');
    const old = normalizePortPolicy(denyIngress, undefined);
    expect(Object.keys(old).sort()).toEqual(['default_egress', 'default_ingress', 'enabled']);
    expect(countChanges(old, normalizePortPolicy(denyIngress))).toBe(0);
  });

  test('the confirmation names a changed choice', () => {
    const before = firewallState({ enabled: true }, normalizePortPolicy(denyIngress, true));
    expect(otherProtocolChanges(before, before)).toEqual([]);
    expect(otherProtocolChanges(before, { ...before, other_protocols_ingress: 'essential' })).toEqual(['Ingress, protocols other than TCP and UDP: Essential']);
  });

  const manager = (props: Record<string, unknown>) =>
    renderComponent(PortPolicyManager, { value: normalizePortPolicy(denyIngress, props.otherSupported as boolean | undefined), conntrack: true, onaddrule: () => {}, ...props } as never);

  test('a deny all direction offers the three choices', async () => {
    const html = await manager({ otherSupported: true });
    expect(html).toContain('Ingress: protocols other than TCP and UDP');
    expect(html).not.toContain('Egress: protocols other than TCP and UDP');
    expect(html).toContain('VPN tunnels such as IPsec or GRE need a rule.');
  });

  test('an older agent gets a reason and only allow, an older control plane nothing', async () => {
    const unsupported = await manager({ otherSupported: false });
    expect(unsupported).toContain('does not apply this choice');
    expect(unsupported.match(/<input[^>]*value="essential"[^>]*>/)?.[0]).toContain('disabled');
    expect(unsupported.match(/<input[^>]*value="allow"[^>]*name="[^"]*other[^>]*>/)?.[0] ?? '').not.toContain('disabled');
    expect(await manager({ otherSupported: undefined })).not.toContain('protocols other than TCP and UDP');
  });
});

describe('rules for protocols without ports', () => {
  test('a port 0 rule is listed by its protocol and matches its delete key', () => {
    const [gre, numbered] = buildAccessRules({
      ports: [
        { port: 0, proto: 'gre', direction: 'ingress', action: 'allow' },
        { port: 0, proto: '103', direction: 'both', action: 'allow' },
      ],
    });
    expect(gre).toMatchObject({ key: 'port:0/gre/ingress', label: 'GRE', proto: undefined });
    expect(numbered.label).toBe('protocol 103');
    expect(portRuleLabel({ port: 22, proto: 'tcp' })).toBe('22/tcp');
  });

  test('a typed number is checked, TCP and UDP are refused', () => {
    expect(resolveProtocol('esp', '')).toEqual({ proto: 'esp', error: null });
    expect(resolveProtocol('number', ' 103 ')).toEqual({ proto: '103', error: null });
    for (const bad of ['', '0', '256', '6', '17', 'gre', '1.5']) expect(resolveProtocol('number', bad).error).not.toBeNull();
  });

  test('add and remove send port 0 with the protocol, also to many hosts', () => {
    const add = { type: 'port' as const, ports: [0], proto: 'esp', direction: 'ingress' as const, action: 'allow' as const };
    expect(accessRuleToApply(add).payload).toEqual({ op: 'port_policies.add', policies: [{ port: 0, proto: 'esp', direction: 'ingress', action: 'allow' }] });
    expect(describeAdd(add)).toBe('Allow ESP, ingress, permanent');
    const remove = { type: 'port' as const, ports: [0], proto: 'esp', direction: 'both' as const };
    expect(removeRuleToApply(remove).policies).toEqual([{ port: 0, proto: 'esp', direction: 'both' }]);
    expect(describeRemove(remove)).toBe('Remove the ESP rule (both directions)');
  });

  test('the list offers them only as far as the control plane and the agent take them', () => {
    expect(protocolOptions(undefined).map((o) => o.value)).toEqual(['tcp', 'udp', 'any']);
    expect(protocolOptions(false).filter((o) => o.disabled)).toHaveLength(11);
    expect(protocolOptions(true).filter((o) => o.disabled)).toHaveLength(0);
  });

  test('the form of a protocol without ports has no port field', async () => {
    const form = (proto: string) => renderComponent(PortRuleForm, { proto, portless: true } as never);
    expect(await form('tcp')).toContain('>Ports</label>');
    const gre = await form('gre');
    expect(gre).not.toContain('>Ports</label>');
    expect(gre).toContain('blocklists still apply');
  });
});

describe('runtime policy coverage', () => {
  const stored = { id: 1, name: 'p', event_types: ['setuid'], action: 'kill' } as EnforcementPolicy;

  test('new policies and templates start with full, stored ones keep their value', () => {
    expect(defaultPolicyDraft().enforcement_coverage).toBe('full');
    expect(templateToPolicyBody(POLICY_TEMPLATES[0]).enforcement_coverage).toBe('full');
    expect(draftFromPolicy(stored).enforcement_coverage).toBe('standard');
    expect(draftFromPolicy({ ...stored, enforcement_coverage: 'full' }).enforcement_coverage).toBe('full');
  });

  test('the alert-only note is for full mprotect and dup3 policies', () => {
    expect(expectsNormalWorkAlerts({ enforcement_coverage: 'full', event_types: ['mprotect'] })).toBe(true);
    expect(expectsNormalWorkAlerts({ enforcement_coverage: 'full', event_types: ['dup3'] })).toBe(true);
    expect(expectsNormalWorkAlerts({ enforcement_coverage: 'standard', event_types: ['dup3'] })).toBe(false);
    expect(expectsNormalWorkAlerts({ enforcement_coverage: 'full', event_types: ['execve'] })).toBe(false);
    // No event type means every type.
    expect(expectsNormalWorkAlerts({ enforcement_coverage: 'full', event_types: [] })).toBe(true);
  });

  test('a save carries the choice as shown, and no key when none was shown', () => {
    const draft = draftFromPolicy(stored);
    expect(policySaveBody(draft, true).enforcement_coverage).toBe('standard');
    expect(policySaveBody({ ...draft, enforcement_coverage: 'full' }, true).enforcement_coverage).toBe('full');
    expect(Object.keys(policySaveBody(defaultPolicyDraft(), false))).not.toContain('enforcement_coverage');
  });

  test('the status switch changes the status only', () => {
    expect(policyToggleBody(stored, true)).toEqual({ ...stored, enabled: true, kill_acknowledged: true });
    expect(policyToggleBody({ ...stored, enforcement_coverage: 'standard' }, false)).toEqual({ ...stored, enforcement_coverage: 'standard', enabled: false });
  });

  test('the coverage key or a stored value shows the choice, an older control plane does not', () => {
    expect(showsCoverage({ enforcement_coverage_supported: null } as never, null)).toBe(true);
    expect(showsCoverage(null, { ...stored, enforcement_coverage: 'standard' })).toBe(true);
    expect(showsCoverage({ running: true } as never, stored)).toBe(false);
  });

  const editor = (status: Record<string, unknown> | null) =>
    renderComponent(PolicyEditor, { open: true, projectId: 'p', scope: { hostId: 'h', agentId: 'a' }, eventTypes: [], range: '1h', canConfigure: true, status, onclose: () => {}, onsaved: () => {} } as never);

  test('the editor shows the choice where it is stored, and says when the agent is too old', async () => {
    const current = await editor({ enforcement_coverage_supported: true });
    expect(current).toContain('Coverage');
    expect(current).toMatch(/<input[^>]*value="full"[^>]*checked/);
    expect(current).not.toContain('does not apply full coverage');
    expect(await editor({ enforcement_coverage_supported: false })).toContain('applies standard coverage until it is updated');
    const offline = await editor({ enforcement_coverage_supported: null });
    expect(offline).toContain('value="full"');
    expect(offline).not.toContain('does not apply full coverage');
    expect(await editor({})).not.toContain('value="full"');
  });
});

describe('ICMP type of firewall events', () => {
  test('reads by name per family, echo reply (0) included', () => {
    expect(icmpTypeText('ICMP', 0)).toBe('echo reply (type 0)');
    expect(icmpTypeText('ICMP', 8)).toBe('echo request (type 8)');
    expect(icmpTypeText('ICMPv6', 128)).toBe('echo request (type 128)');
    expect(icmpTypeText('ICMP', 200)).toBe('type 200');
  });
});
