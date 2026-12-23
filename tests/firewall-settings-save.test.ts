// Saving firewall settings: what is confirmed, what is warned about before the save, and what is
// sent when someone else changed the host while the page was open.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import { renderComponent } from './support/ssr';
import { applyDefaultPick, changedParts, normalizePortPolicy, portPolicyBody, rebaseDraft, neverReported, settingsRequests, settingsReview, shownProtocolSupport, writeAfterRead, type SettingsDraft } from '../src/lib/components/firewall/settings';
import { buildAccessRules, egressAllows, portRuleTarget, protocolAllowed, removalStopsTunnel } from '../src/lib/components/firewall/rules';
import type { EBPFPortPolicy, EBPFPortPolicyConfig } from '../src/lib/api';

Bun.plugin({
  name: 'app-environment-stub',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { default: PortPolicyManager } = await import('../src/lib/components/firewall/PortPolicyManager.svelte');

function draft(port: Partial<EBPFPortPolicyConfig> = {}, global: Record<string, boolean> = {}, pps = 100): SettingsDraft {
  return {
    config: { global: { enabled: true, monitor_only: false, enable_conntrack: true, ...global }, rate: { max_pps: pps }, anomaly: {}, port_scan: {} } as never,
    portPolicy: normalizePortPolicy({ enabled: true, default_ingress: 'deny', default_egress: 'allow', ...port }, true),
  };
}

const ssh: EBPFPortPolicy = { port: 22, proto: 'tcp', direction: 'ingress', action: 'allow' };
const allow = (proto: string, direction = 'ingress'): EBPFPortPolicy => ({ port: 0, proto, direction, action: 'allow' });
const ids = (review: ReturnType<typeof settingsReview>) => review.checks.map((check) => check.id).filter((id) => /^(tunnels|ping)-/.test(id));
const PROTOCOL_LINE = 'protocols other than TCP and UDP';

describe('a stricter choice is confirmed, named and warned about before it is saved', () => {
  test('deny all already saved, deny picked for the other protocols', () => {
    const review = settingsReview(draft(), draft({ other_protocols_ingress: 'deny' }), { portRules: [ssh] });
    expect(review.tier).toBe('typed');
    expect(review.changes).toEqual([`Ingress, ${PROTOCOL_LINE}: Deny`]);
    expect(ids(review)).toEqual(['tunnels-ingress', 'ping-ingress']);
    const ping = review.checks.find((check) => check.id === 'ping-ingress');
    expect(ping?.title).toBe('Ping to and from this host stops');
    expect(ping?.detail).toContain('for ICMP or ICMPv6.');
  });

  test('allow all to deny all with essential names the tunnels, not ping to this host', () => {
    const review = settingsReview(draft({ default_ingress: 'allow' }), draft({ other_protocols_ingress: 'essential' }), { portRules: [ssh] });
    expect(review.changes).toContain(`Ingress, ${PROTOCOL_LINE}: Essential`);
    expect(ids(review)).toEqual(['tunnels-ingress']);
    expect(review.checks.find((check) => check.id === 'tunnels-ingress')?.title).toBe('No ingress ALLOW rule for IPsec (ESP), GRE, IPIP');
  });

  test('a stored deny is named when deny all, the port rules or enforce make it act', () => {
    const stored = { other_protocols_ingress: 'deny' as const };
    for (const before of [draft({ ...stored, default_ingress: 'allow' }), draft({ ...stored, enabled: false }), draft(stored, { monitor_only: true })]) {
      const review = settingsReview(before, draft(stored), { portRules: [ssh] });
      expect(review.changes).toContain(`Ingress, ${PROTOCOL_LINE}: Deny`);
      expect(ids(review)).toContain('ping-ingress');
    }
  });

  test('allow rules in that direction silence the warnings, one family at a time', () => {
    const rules = [ssh, allow('esp'), allow('47', 'both'), allow('ipip'), allow('icmp'), allow('icmpv6', 'egress')];
    const review = settingsReview(draft(), draft({ other_protocols_ingress: 'deny' }), { portRules: rules });
    expect(ids(review)).toEqual(['ping-ingress']);
    expect(review.checks.find((check) => check.id === 'ping-ingress')?.title).toBe('Ping to and from this host over IPv6 stops');
  });

  test('egress essential warns about tunnels and pings this host starts', () => {
    const review = settingsReview(draft({ default_ingress: 'allow' }), draft({ default_ingress: 'allow', default_egress: 'deny', other_protocols_egress: 'essential' }), {});
    expect(ids(review)).toEqual(['tunnels-egress', 'ping-egress']);
    expect(review.checks.find((check) => check.id === 'ping-egress')?.title).toBe('Ping from this host stops');
  });

  test('a looser choice is confirmed too, without warnings', () => {
    const review = settingsReview(draft({ other_protocols_ingress: 'deny' }), draft({ other_protocols_ingress: 'essential' }), {});
    expect(review.tier).toBe('simple');
    expect(review.changes).toEqual([`Ingress, ${PROTOCOL_LINE}: Essential`]);
    expect(review.checks).toEqual([]);
  });

  test('deny both ways on a fresh host: one ping line, the tunnels first', () => {
    const next = { default_egress: 'deny' as const, other_protocols_ingress: 'deny' as const, other_protocols_egress: 'deny' as const };
    const review = settingsReview(draft({ default_ingress: 'allow' }), draft(next), {});
    const warnings = review.checks.filter((check) => check.status === 'warn').map((check) => check.id);
    expect(warnings.slice(0, 2)).toEqual(['tunnels-ingress', 'tunnels-egress']);
    expect(ids(review)).toEqual(['tunnels-ingress', 'tunnels-egress', 'ping-ingress-egress']);
    expect(review.checks.find((check) => check.id === 'ping-ingress-egress')?.detail).toContain('for ICMP or ICMPv6 in either direction.');
  });

  test('a temporary rule does not count as allowed', () => {
    const temporary = { ...allow('gre'), expires_at: '2099-01-01T00:00:00Z' };
    expect(protocolAllowed([temporary], 'gre', 'ingress')).toBe(false);
    expect(protocolAllowed([allow('gre')], 'gre', 'ingress')).toBe(true);
  });

  test('rules without a port do not count as open outbound TCP and UDP', () => {
    expect(egressAllows([allow('icmp', 'egress')])).toEqual([]);
  });
});

describe('a save does not put back what someone else changed', () => {
  test('untouched values follow the host, edited ones stay', () => {
    const merged = rebaseDraft(draft(), draft({}, {}, 200), draft({ default_egress: 'deny', other_protocols_ingress: 'essential' }, { enable_conntrack: false }));
    expect(merged.config.rate.max_pps).toBe(200);
    expect(merged.config.global.enable_conntrack).toBe(false);
    expect(merged.portPolicy).toMatchObject({ default_egress: 'deny', other_protocols_ingress: 'essential' });
    expect(changedParts(draft({ default_egress: 'deny', other_protocols_ingress: 'essential' }, { enable_conntrack: false }), merged)).toEqual({ config: true, portPolicy: false });
  });

  test('a setting the control plane gained during the edit is taken over', () => {
    const old = { ...draft(), portPolicy: normalizePortPolicy({ enabled: true, default_ingress: 'deny' }) };
    const merged = rebaseDraft(old, old, draft({ other_protocols_ingress: 'essential' }));
    expect(merged.portPolicy.other_protocols_ingress).toBe('essential');
  });

  test('only a changed choice is sent, the three basics always', () => {
    const host = draft({ other_protocols_ingress: 'essential' }).portPolicy;
    expect(portPolicyBody(host, { ...host, default_egress: 'deny' })).toEqual({ enabled: true, default_ingress: 'deny', default_egress: 'deny' });
    expect(portPolicyBody(host, { ...host, other_protocols_ingress: 'allow' }).other_protocols_ingress).toBe('allow');
  });
});

describe('what a save writes, and when', () => {
  test('the changed documents only, the config first under ingress deny all', () => {
    const before = draft({ default_ingress: 'allow', other_protocols_ingress: 'essential' });
    const after = draft({ other_protocols_ingress: 'essential' }, {}, 200);
    expect(settingsRequests(before, after)).toEqual([
      { part: 'config', body: after.config },
      { part: 'portPolicy', body: { enabled: true, default_ingress: 'deny', default_egress: 'allow' } },
    ]);
    expect(settingsRequests(after, before).map((request) => request.part)).toEqual(['portPolicy', 'config']);
    expect(settingsRequests(after, after)).toEqual([]);
  });

  async function confirmed(shown: string[], onHost: string[], readable = true) {
    const calls: string[] = [];
    let lines = shown;
    const result = await writeAfterRead(
      async () => { calls.push('read'); lines = onHost; return readable; },
      () => lines,
      shown,
      async () => { calls.push('write'); return true; },
    );
    return { result, calls };
  }

  test('the host is read before the write, and nothing is written when the read fails', async () => {
    expect(await confirmed(['Turn port rules on'], ['Turn port rules on'])).toEqual({ result: 'done', calls: ['read', 'write'] });
    expect(await confirmed(['Turn port rules on'], ['Turn port rules on'], false)).toEqual({ result: 'unread', calls: ['read'] });
  });

  test('a change that now says more than what was confirmed is not written', async () => {
    const stored = ['Turn port rules on', `Ingress, ${PROTOCOL_LINE}: Deny`];
    expect(await confirmed(['Turn port rules on'], stored)).toEqual({ result: 'changed', calls: ['read'] });
    expect((await confirmed(['Turn port rules on'], [])).result).toBe('done');
  });
});

describe('default policy controls', () => {
  test('picking a default changes the choice of that direction only', () => {
    const saved = draft({ default_ingress: 'allow' }).portPolicy;
    const value = { ...saved, default_egress: 'deny' };
    applyDefaultPick(value, saved, 'egress', 'deny', true);
    expect(value).toMatchObject({ other_protocols_egress: 'essential', other_protocols_ingress: 'allow' });
  });

  test('each radio group shows the default of its own direction', async () => {
    const value = draft({ default_ingress: 'allow', default_egress: 'deny' }).portPolicy;
    const html = await renderComponent(PortPolicyManager, { value, conntrack: true, otherSupported: true, onaddrule: () => {} } as never);
    const checked = [...html.matchAll(/<input[^>]*name="[^"]*-(in|out)"[^>]*>/g)].filter((m) => m[0].includes('checked')).map((m) => `${m[1]} ${m[0].match(/value="(\w+)"/)?.[1]}`);
    expect(checked).toEqual(['in allow', 'out deny']);
  });
});

describe('removing a rule without ports', () => {
  const policy = draft({ other_protocols_ingress: 'essential' }).portPolicy;

  test('the delete names the protocol of the row', () => {
    const [row] = buildAccessRules({ ports: [allow('gre')] });
    expect(portRuleTarget(row)).toEqual({ port: 0, proto: 'gre', direction: 'ingress' });
  });

  test('removing the only allow rule of a tunnel protocol under deny all warns', () => {
    expect(removalStopsTunnel(allow('gre'), [allow('gre')], policy)).toBe(true);
    expect(removalStopsTunnel(allow('51'), [allow('51')], policy)).toBe(true);
    expect(removalStopsTunnel(allow('gre'), [allow('gre'), allow('gre', 'both')], policy)).toBe(false);
    expect(removalStopsTunnel(allow('icmp'), [allow('icmp')], policy)).toBe(false);
    expect(removalStopsTunnel(allow('gre'), [allow('gre')], { ...policy, other_protocols_ingress: 'allow' })).toBe(false);
  });
});

describe('what the choices show', () => {
  const unsupported = { hostId: 'a', supported: false };

  test('the answer of another host says nothing', () => {
    expect(shownProtocolSupport(unsupported, 'b', false)).toBeUndefined();
    expect(shownProtocolSupport(null, 'a', false)).toBeUndefined();
    expect(shownProtocolSupport(unsupported, 'a', false)).toBe(false);
  });

  test('never reported: the field of the status, else the host record of an agent that is not running', () => {
    expect(neverReported({ never_reported: true }, { host_info: {} })).toBe(true);
    expect(neverReported({ never_reported: false }, {})).toBe(false);
    expect(neverReported({}, {})).toBe(true);
    expect(neverReported({ running: true }, {})).toBe(false);
    expect(neverReported(null, null)).toBe(false);
  });

  test('a host that never reported is not told that its agent does not apply the choice', () => {
    expect(shownProtocolSupport(unsupported, 'a', true)).toBe(true);
    expect(shownProtocolSupport({ hostId: 'a', supported: undefined }, 'a', true)).toBeUndefined();
  });
});
