// Choices of host policies: what a default deny does with protocols other than TCP and UDP, rules for
// protocols without ports, how far a runtime policy reaches, and the ICMP type of firewall events.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import { renderComponent } from './support/ssr';
import { applyDefaultPick, countChanges, normalizePortPolicy, otherProtocolsAfterDefault, portPolicyBody, settingsReview, shownProtocolSupport, type SettingsDraft } from '../src/lib/components/firewall/settings';
import { controlPlaneChanges, firewallState, lockoutChecks, otherProtocolChanges, type LockoutContext } from '../src/lib/components/firewall/lockout';
import { buildAccessRules, describeAdd, icmpTypeText, portRuleLabel, protocolOptions, resolveProtocol } from '../src/lib/components/firewall/rules';
import { accessRuleToApply, describeRemove, removeRuleToApply } from '../src/lib/host-fleet';
import { defaultPolicyDraft, draftFromPolicy, expectsNormalWorkAlerts, policySaveBody, policyToggleBody, showsCoverage } from '../src/lib/components/runtime/policy';
import { POLICY_TEMPLATES, templateToPolicyBody } from '../src/lib/policyTemplates';
import type { EBPFPortPolicy, EBPFPortPolicyConfig, EnforcementPolicy } from '../src/lib/api';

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

describe('who may reach the control plane', () => {
  const allowEgress: EBPFPortPolicyConfig = { enabled: true, default_ingress: 'allow', default_egress: 'allow' };
  const denyEgress: EBPFPortPolicyConfig = { ...allowEgress, default_egress: 'deny' };
  const picked = (saved: EBPFPortPolicyConfig, pick: 'allow' | 'deny', supported: boolean | undefined, direction: 'ingress' | 'egress' = 'egress') => {
    const value: EBPFPortPolicyConfig = { ...saved, [`default_${direction}`]: pick };
    applyDefaultPick(value, saved, direction, pick, undefined, supported);
    return value.control_plane_egress;
  };

  test('agents only is preselected when a saved allow turns into deny and nobody has chosen', () => {
    expect(picked(allowEgress, 'deny', true)).toBe('agents_only');
    expect(picked(allowEgress, 'allow', true)).toBeUndefined();
    expect(picked(denyEgress, 'deny', true)).toBeUndefined();
    expect(picked({ ...allowEgress, control_plane_egress: 'any_process' }, 'deny', true)).toBe('any_process');
    expect(picked(allowEgress, 'deny', false)).toBeUndefined();
    expect(picked(allowEgress, 'deny', undefined)).toBeUndefined();
    expect(picked(allowEgress, 'deny', true, 'ingress')).toBeUndefined();
    const value: EBPFPortPolicyConfig = { ...allowEgress, default_egress: 'deny' };
    applyDefaultPick(value, allowEgress, 'egress', 'deny', undefined, true);
    applyDefaultPick(value, allowEgress, 'egress', 'allow', undefined, true);
    expect(JSON.stringify({ ...value, default_egress: 'allow' })).toBe(JSON.stringify(allowEgress));
  });

  test('a policy stored without the field is shown and saved without it', () => {
    const stored = normalizePortPolicy(denyEgress);
    expect(JSON.stringify(stored)).toBe(JSON.stringify(denyEgress));
    expect(JSON.stringify(portPolicyBody(stored, { ...stored }))).toBe(JSON.stringify(denyEgress));
  });

  test('a save carries a changed choice only', () => {
    const chosen = normalizePortPolicy({ ...denyEgress, control_plane_egress: 'agents_only' });
    expect(chosen.control_plane_egress).toBe('agents_only');
    expect('control_plane_egress' in portPolicyBody(chosen, { ...chosen })).toBe(false);
    expect(portPolicyBody(chosen, { ...chosen, control_plane_egress: 'any_process' }).control_plane_egress).toBe('any_process');
  });

  test('the confirmation names the change in both directions', () => {
    const draft = (portPolicy: EBPFPortPolicyConfig, monitor = false): SettingsDraft =>
      ({ config: { global: { enabled: true, monitor_only: monitor, enable_conntrack: true }, rate: {}, anomaly: {}, port_scan: {} } as never, portPolicy });
    const agents: EBPFPortPolicyConfig = { ...denyEgress, control_plane_egress: 'agents_only' };
    const tighten = settingsReview(draft(denyEgress), draft(agents), {});
    expect(tighten.changes).toEqual(['Control plane: any process -> WAFio agents only']);
    expect(tighten.tier).toBe('simple');
    const loosen = settingsReview(draft(agents), draft({ ...denyEgress, control_plane_egress: 'any_process' }), {});
    expect(loosen.changes).toEqual(['Control plane: WAFio agents only -> any process']);
    expect(loosen.tier).toBe('simple');
    expect(settingsReview(draft(denyEgress), draft({ ...denyEgress, control_plane_egress: 'any_process' }), {}).changes).toEqual([]);
    const watching = firewallState(draft(agents, true).config.global, agents);
    expect(controlPlaneChanges(watching, { ...watching, monitor_only: false })).toEqual(['Control plane: any process -> WAFio agents only']);
  });

  const global = { enabled: true, monitor_only: false, enable_conntrack: true };
  const warned = (previous: EBPFPortPolicyConfig, next: EBPFPortPolicyConfig, ctx: LockoutContext) => {
    const check = lockoutChecks(firewallState(global, previous), firewallState(global, next), ctx).find((c) => c.id === 'egress-control-plane' && c.status === 'warn');
    return !check ? '' : check.detail?.startsWith('This rule lets every program') ? 'open' : 'missing';
  };
  const rule = (action: string, proto: string, direction: string, extra: Partial<EBPFPortPolicy> = {}): EBPFPortPolicy => ({ port: 9090, proto, direction, action, ...extra });

  test('the control-plane warning under egress deny all, the same table as in the control plane', () => {
    const allow = rule('allow', 'tcp', 'egress');
    const temporary = { ttl_ms: 60_000 };
    const cases: [string, string | undefined, boolean, 'allow' | 'deny', EBPFPortPolicy[], string][] = [
      ['any process, no rule', 'any_process', false, 'deny', [], 'missing'],
      ['any process, rule', 'any_process', false, 'deny', [allow], ''],
      ['no stored choice, no rule', undefined, false, 'deny', [], 'missing'],
      ['agents only, no rule', 'agents_only', false, 'deny', [], ''],
      ['agents only, rule', 'agents_only', false, 'deny', [allow], 'open'],
      ['any protocol, both directions', 'agents_only', false, 'deny', [rule('allow', 'any', 'both')], 'open'],
      ['log rule', 'agents_only', false, 'deny', [rule('log', 'tcp', 'egress')], 'open'],
      ['temporary rule', 'agents_only', false, 'deny', [rule('allow', 'tcp', 'egress', temporary)], 'open'],
      ['rule behind a temporary drop', 'agents_only', false, 'deny', [rule('drop', 'tcp', 'egress', temporary), rule('allow', 'any', 'egress')], 'open'],
      ['rule behind a drop', 'agents_only', false, 'deny', [rule('drop', 'tcp', 'egress'), rule('allow', 'any', 'egress')], ''],
      ['expired rule', 'agents_only', false, 'deny', [rule('allow', 'tcp', 'egress', { expires_at: '2020-01-01T00:00:00Z' })], ''],
      ['udp rule', 'agents_only', false, 'deny', [rule('allow', 'udp', 'egress')], ''],
      ['ingress rule', 'agents_only', false, 'deny', [rule('allow', 'tcp', 'ingress')], ''],
      ['rule for another port', 'agents_only', false, 'deny', [{ ...allow, port: 443 }], ''],
      ['default allow', 'agents_only', false, 'allow', [allow], ''],
      ['older agent, no rule', 'agents_only', true, 'deny', [], 'missing'],
      ['older agent, rule', 'agents_only', true, 'deny', [allow], ''],
    ];
    for (const [name, control_plane_egress, oldAgent, default_egress, portRules, want] of cases) {
      const got = warned(allowEgress, { ...allowEgress, default_egress, control_plane_egress: control_plane_egress as never }, { portRules, controlPlaneSupported: !oldAgent });
      expect({ name, got }).toEqual({ name, got: want });
    }
  });

  test('choosing agents only under a saved deny all warns about a rule that overrides it', () => {
    const agents: EBPFPortPolicyConfig = { ...denyEgress, control_plane_egress: 'agents_only' };
    const portRules = [rule('allow', 'tcp', 'egress')];
    expect(warned(denyEgress, agents, { portRules })).toBe('open');
    expect(warned(denyEgress, agents, { portRules: [] })).toBe('');
    expect(warned(denyEgress, agents, { portRules, controlPlaneSupported: false })).toBe('');
    expect(warned(denyEgress, agents, { portRules, controlPlanePort: 19090 })).toBe('');
    expect(warned(denyEgress, agents, { portRules: [rule('allow', 'tcp', 'egress', { port: 19090 })], controlPlanePort: 19090 })).toBe('open');
  });

  const manager = (value: EBPFPortPolicyConfig, controlPlaneSupported: boolean | undefined) =>
    renderComponent(PortPolicyManager, { value, conntrack: true, controlPlaneSupported, onaddrule: () => {} } as never);
  const radio = (html: string, value: string) => html.match(new RegExp(`<input[^>]*value="${value}"[^>]*>`))?.[0] ?? '';

  test('the choice shows under egress deny all, any process when nobody has chosen', async () => {
    const html = await manager(denyEgress, true);
    expect(html).toContain('Who may reach the control plane');
    expect(radio(html, 'any_process')).toContain('checked');
    expect(radio(html, 'agents_only')).not.toContain('disabled');
    expect(html).not.toContain('macvlan containers');
    const agents = await manager({ ...denyEgress, control_plane_egress: 'agents_only' }, true);
    expect(agents).toContain('are checked by their numeric user, so root in one of them can connect.');
    expect(agents).toContain('needs an outbound ALLOW rule for 9090/tcp');
    expect(await manager(allowEgress, true)).not.toContain('Who may reach the control plane');
    expect(await manager(denyEgress, undefined)).not.toContain('Who may reach the control plane');
  });

  test('an older agent gets a reason and cannot be set to agents only', async () => {
    const html = await manager(denyEgress, false);
    expect(html).toContain('every program can reach the control plane. Update the host agent.');
    expect(radio(html, 'agents_only')).toContain('disabled');
    expect(radio(html, 'any_process')).not.toContain('disabled');
    const answer = { hostId: 'a', supported: true, controlPlane: false };
    expect(shownProtocolSupport(answer, 'a', false, 'controlPlane')).toBe(false);
    expect(shownProtocolSupport(answer, 'a', true, 'controlPlane')).toBe(true);
    expect(shownProtocolSupport(answer, 'b', false, 'controlPlane')).toBeUndefined();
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
