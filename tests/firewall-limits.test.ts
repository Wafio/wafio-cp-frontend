/** The limits of the host firewall: what a save refuses, and what the confirmation names before packets drop. */
import './support/runes';
import { describe, expect, test } from 'bun:test';
import type { EBPFFullConfig } from '../src/lib/api';
import { eventReasonLabel } from '../src/lib/components/firewall/geo-policy';
import { firewallWarningText, notAppliedWarning } from '../src/lib/components/firewall/guard-codes';
import { firewallState, lockoutChecks } from '../src/lib/components/firewall/lockout';
import { droppingLimits, normalizeConfig, normalizePortPolicy, settingsReview, validateSettings, type SettingsDraft } from '../src/lib/components/firewall/settings';

const base = {
  global: { enabled: true, monitor_only: false, enable_conntrack: true, enable_synflood: true, enable_ratelimit: true, enable_geoblock: false, log_allowed: false, log_blocked: true, max_payload_bytes: 0 },
  rate: { window_ms: 1000, max_pps: 100, max_bps: 0, max_syn_pps: 50, burst_pps: 0, burst_syn: 0, drop_on_limit: false },
  anomaly: { detect_xmas: true, detect_null: true, detect_fin_only: true, drop_on_detect: false },
  port_scan: { enabled: false, window_ms: 0, max_unique_ports: 0, drop_on_detect: false }
} as unknown as EBPFFullConfig;
const draft = (edit: (config: EBPFFullConfig) => void = () => {}): SettingsDraft => {
  const config = normalizeConfig(structuredClone(base))!;
  edit(config);
  return { config, portPolicy: normalizePortPolicy({ enabled: false }) };
};
const payload = (bytes: number) => draft((config) => (config.global.max_payload_bytes = bytes));

describe('Maximum payload', () => {
  test('a new limit under one full packet is refused; a stored one can stay', () => {
    expect(validateSettings(payload(1000), draft())['global.max_payload_bytes']).toContain('SSH included');
    expect(validateSettings(payload(1000), payload(1000))).toEqual({});
    for (const bytes of [0, 1500, 9000]) expect(validateSettings(payload(bytes), draft())).toEqual({});
    expect(validateSettings(payload(99_999_999_999), draft())['global.max_payload_bytes']).toContain('4,294,967,295');
  });

  test('the switch to Enforce names a stored limit that cuts SSH', () => {
    const now = firewallState({ ...base.global, monitor_only: true }, normalizePortPolicy({ enabled: false }));
    const checks = lockoutChecks(now, { ...now, monitor_only: false }, { limits: droppingLimits(payload(1000).config) });
    expect(checks.find((check) => check.id === 'impact')?.detail).toContain('a maximum payload of 1000 bytes, which cuts normal connections, SSH included');
  });
});

describe('Enforce with a stored packet limit under one full packet', () => {
  const monitoring = (bytes: number) => draft((config) => Object.assign(config.global, { monitor_only: true, max_payload_bytes: bytes }));
  const enforcing = (bytes: number, edit: (config: EBPFFullConfig) => void = () => {}) => draft((config) => { config.global.max_payload_bytes = bytes; edit(config); });
  const payloadCheck = (from: SettingsDraft, to: SettingsDraft) => settingsReview(from, to, {}).checks.find((check) => check.id === 'payload');

  test('the switch is blocked, by Monitor only as by enabling', () => {
    expect(payloadCheck(monitoring(1000), enforcing(1000))).toMatchObject({ status: 'fail', title: 'New SSH logins would fail' });
    const off = draft((config) => Object.assign(config.global, { enabled: false, max_payload_bytes: 1499 }));
    expect(payloadCheck(off, enforcing(1499))?.status).toBe('fail');
    expect(payloadCheck(off, enforcing(1499))?.detail).toContain('0 (no limit) or to 1,500');
    for (const bytes of [0, 1500]) expect(payloadCheck(monitoring(1000), enforcing(bytes))).toBeUndefined();
    expect(payloadCheck(monitoring(1000), monitoring(1000))).toBeUndefined();
  });

  test('a host that enforces already saves other settings, with a warning', () => {
    const review = settingsReview(enforcing(1000), enforcing(1000, (config) => (config.global.log_allowed = true)), {});
    expect(review.checks.map((check) => [check.id, check.status])).toEqual([['payload', 'warn']]);
  });
});

describe('limits that start to drop', () => {
  test('ask first on a host that enforces, and are named', () => {
    const review = settingsReview(draft(), draft((config) => (config.rate.drop_on_limit = true)), {});
    expect(review.tier).toBe('simple');
    expect(review.checks.map((check) => check.detail)).toEqual(['SYN flood protection at 50 SYN per second; rate limiting at 100 packets per second.']);
    expect(settingsReview(draft(), draft((config) => (config.global.log_allowed = true)), {}).checks).toEqual([]);
  });

  test('a tighter number asks, a looser one does not', () => {
    const dropping = (patch: Record<string, number>, payloadBytes = 9000) => draft((config) => {
      Object.assign(config.rate, { drop_on_limit: true, ...patch });
      config.global.max_payload_bytes = payloadBytes;
      Object.assign(config.port_scan!, { enabled: true, drop_on_detect: true, max_unique_ports: 20, window_ms: 10_000 });
    });
    const asked = (next: SettingsDraft) => settingsReview(dropping({}), next, {}).checks.map((check) => check.detail);
    expect(asked(dropping({ max_pps: 1 }))).toEqual(['Rate limiting at 1 packets per second.']);
    expect(asked(dropping({ max_syn_pps: 10 }))).toEqual(['SYN flood protection at 10 SYN per second.']);
    expect(asked(dropping({ max_bps: 5000 }))).toEqual(['Rate limiting at 100 packets and 5,000 bytes per second.']);
    expect(asked(dropping({ window_ms: 100 }))).toHaveLength(1);
    expect(asked(dropping({}, 2000))).toEqual(['A maximum payload of 2000 bytes.']);
    for (const looser of [dropping({ max_pps: 1000 }), dropping({ max_syn_pps: 500, burst_syn: 5 }), dropping({ burst_pps: 10 }), dropping({}, 0)]) {
      expect(asked(looser)).toEqual([]);
    }
    const ports = (max: number) => ({ ...dropping({}), config: { ...dropping({}).config, port_scan: { ...dropping({}).config.port_scan!, max_unique_ports: max } } });
    expect(asked(ports(5))).toEqual(['Port scan detection at 5 ports in 10,000 ms.']);
    expect(asked(ports(30))).toEqual([]);
  });

  test('a limit of 0 or a switch that is off drops nothing', () => {
    expect(droppingLimits(draft((config) => Object.assign(config.rate, { drop_on_limit: true, max_pps: 0, max_syn_pps: 0 })).config)).toEqual([]);
  });

  test('a limit that comes to 0 in a window is refused, unless it is stored already', () => {
    const small = (burst: number) => draft((config) => Object.assign(config.rate, { window_ms: 10, max_syn_pps: 50, burst_syn: burst }));
    expect(validateSettings(small(0))['rate.max_syn_pps']).toContain('stop every new connection');
    expect(validateSettings(small(5))['rate.max_syn_pps']).toBeUndefined();
    const bytes = (n: number) => validateSettings(draft((config) => Object.assign(config.rate, { window_ms: 10, max_bps: n })))['rate.max_bps'];
    expect(bytes(149_999)).toContain('less than one packet');
    // 0 is the window the agent uses by itself, 1 s.
    const second = (n: number) => validateSettings(draft((config) => Object.assign(config.rate, { window_ms: 0, max_bps: n })))['rate.max_bps'];
    expect(second(1000)).toContain('less than one packet');
    expect(second(1500)).toBeUndefined();
    expect(bytes(150_000)).toBeUndefined();
    // Stored by an older version: another setting can still be saved.
    expect(validateSettings(small(0), small(0))).toEqual({});
  });
});

test('port scan detection starts with values a save accepts', () => {
  const first = draft((config) => (config.port_scan!.enabled = true));
  expect(validateSettings(first)).toEqual({});
  expect(first.config.port_scan).toMatchObject({ window_ms: 10_000, max_unique_ports: 20, drop_on_detect: true });
});

test('an anomaly event carries the name of its switch', () => {
  expect(eventReasonLabel({ reason: 'conntrack' } as never)).toBe('Protocol anomaly');
});

test('a save the firewall does not run is told apart from other warnings', () => {
  const stored = { code: 'FIREWALL_NOT_RUNNING', message: 'Saved, not applied: firewall unavailable.' };
  expect(notAppliedWarning([{ code: 'GEO_ALLOW_NO_ESCAPE', message: 'x' }, stored])).toBe(stored.message);
  expect(notAppliedWarning([])).toBeNull();
  expect(firewallWarningText(stored)).toBe(stored.message);
});
