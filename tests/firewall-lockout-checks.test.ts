// Pins the checks of every switch change against a spread of host contexts.
import { createHash } from 'node:crypto';
import { describe, expect, test } from 'bun:test';
import type { EBPFAllowlistEntry, EBPFIPListEntry, EBPFPortPolicy } from '../src/lib/api';
import { lockoutChecks, type FirewallState, type LockoutContext } from '../src/lib/components/firewall/lockout';

const NOW = Date.parse('2026-10-01T00:00:00Z');
const PAST = '2026-09-01T00:00:00Z';
const FUTURE = '2026-11-01T00:00:00Z';

const rule = (port: number, proto: string, direction: string, action: string, extra: Partial<EBPFPortPolicy> = {}): EBPFPortPolicy => ({ port, proto, direction, action, ...extra });
const listEntry = (ip: string, extra: Partial<EBPFIPListEntry> = {}): EBPFIPListEntry => ({ ip, added_at: PAST, hit_count: 0, ...extra });
const allow = (ip: string, extra: Partial<EBPFAllowlistEntry> = {}): EBPFAllowlistEntry => ({ ...listEntry(ip), ...extra });

const CONTEXTS: Record<string, LockoutContext> = {
  empty: { now: NOW },
  'agent offline': { now: NOW, agentOnline: false },
  'agent online, nothing configured': { now: NOW, agentOnline: true, sshPorts: [], wouldDropPackets: 0 },
  'ssh and control plane open': {
    now: NOW,
    agentOnline: true,
    sshPorts: [22],
    portRules: [rule(22, 'tcp', 'ingress', 'allow'), rule(9090, 'tcp', 'egress', 'allow'), rule(53, 'udp', 'egress', 'allow'), rule(443, 'tcp', 'egress', 'allow')],
    allowlist: [allow('10.0.0.0/8'), allow('192.168.1.1', { ports: [{ proto: 'tcp', from: 22 }] })],
    wouldDropPackets: 12,
    counts: { blocklist: 4, egress: 1, geo: 2, ports: 4 },
  },
  'ssh on another port, expiring rules': {
    now: NOW,
    sshPorts: [2222, 22],
    portRules: [rule(2222, 'tcp', 'ingress', 'allow', { expires_at: FUTURE }), rule(22, 'tcp', 'ingress', 'allow'), rule(22, 'tcp', 'ingress', 'drop', { expires_at: FUTURE }), rule(9091, 'tcp', 'egress', 'allow', { expires_at: PAST })],
    allowlist: [allow('10.1.0.0/16', { expires_at: FUTURE }), allow('10.2.0.0/16', { ports: [{ proto: 'udp', from: 53 }] }), allow('10.3.0.1', { expires_at: PAST })],
    controlPlanePort: 9091,
    wouldDropPackets: null,
    counts: { ports: 1 },
  },
  'wildcard blocklists': {
    now: NOW,
    sshPorts: [22],
    portRules: [rule(22, 'any', 'both', 'allow')],
    blocklist: [listEntry('0.0.0.0/0'), listEntry('::/0'), listEntry('203.0.113.7')],
    egressList: [listEntry('::/0')],
    allowlist: [allow('10.0.0.0/8', { lockout_escape: true })],
  },
  'wildcard blocklist with a v4 escape only': {
    now: NOW,
    sshPorts: [],
    blocklist: [listEntry('0.0.0.0/0'), listEntry('::/0')],
    allowlist: [allow('10.0.0.0/8'), allow('2001:db8::/32', { ports: [{ proto: 'tcp', from: 8080 }] })],
  },
};

function states(): FirewallState[] {
  const out: FirewallState[] = [];
  for (const enabled of [false, true])
    for (const monitor_only of [false, true])
      for (const enable_conntrack of [false, true])
        for (const port_policy_enabled of [false, true])
          for (const default_ingress of ['allow', 'deny'])
            for (const default_egress of ['allow', 'deny'])
              out.push({ enabled, monitor_only, enable_conntrack, port_policy_enabled, default_ingress, default_egress });
  return out;
}

describe('lockout checks', () => {
  test('every change in every context', () => {
    const all = states();
    const summary: Record<string, { changes: number; sha256: string }> = {};
    for (const [name, ctx] of Object.entries(CONTEXTS)) {
      const results: unknown[] = [];
      let changes = 0;
      for (const previous of all) {
        for (const next of all) {
          const checks = lockoutChecks(previous, next, ctx);
          if (checks.length) changes++;
          results.push(checks);
        }
      }
      summary[name] = { changes, sha256: createHash('sha256').update(JSON.stringify(results)).digest('hex') };
    }
    expect(summary).toMatchSnapshot();
  });

  test('a spread of changes keeps its text', () => {
    const base: FirewallState = { enabled: true, monitor_only: true, enable_conntrack: true, port_policy_enabled: true, default_ingress: 'allow', default_egress: 'allow' };
    const ctx = CONTEXTS['ssh and control plane open'];
    const cases: [string, FirewallState][] = [
      ['enforce', { ...base, monitor_only: false }],
      ['ingress deny', { ...base, default_ingress: 'deny' }],
      ['both deny, enforce', { ...base, monitor_only: false, default_ingress: 'deny', default_egress: 'deny' }],
      ['disable', { ...base, enabled: false }],
      ['conntrack off', { ...base, enable_conntrack: false }],
    ];
    expect(Object.fromEntries(cases.map(([name, next]) => [name, lockoutChecks(base, next, ctx)]))).toMatchSnapshot();
  });
});
