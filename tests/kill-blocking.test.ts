import { describe, expect, test } from 'bun:test';
import type { TraceStatus } from '../src/lib/api';
import { correlationSummary, enforcementSummary, killBlockingOff, lsmSummary, lsmUnsureHelp } from '../src/lib/trace-status';
import { killBlocking } from '../src/lib/components/runtime/policy';

const base: TraceStatus = {
  running: true,
  probes: 40,
  probe_names: [],
  events_total: 0,
  events_dropped: 0,
  uptime_ms: 1,
  ringbuf_size_mb: 16,
  enforcement: true,
  policies_total: 2,
};

const blocking: TraceStatus = { ...base, lsm_state: 'active', lsm_policies: 1, lsm_policy_ids: [7], lsm_denied: 3 };

describe('lsmSummary', () => {
  test('an older agent does not report it', () => {
    expect(lsmSummary(base)).toBe('Not reported');
    expect(lsmSummary(null)).toBe('Not reported');
  });
  test('active names the blocking policies and the blocked operations', () => {
    expect(lsmSummary(blocking)).toBe('On · 1 Kill policy blocks before the kill · 3 operations blocked');
    expect(lsmSummary({ ...blocking, lsm_state: 'unverified', lsm_policies: 2 })).toContain('2 Kill policies block');
  });
  test('operations the kernel could not check are counted and explained only when there are any', () => {
    expect(lsmSummary({ ...blocking, lsm_unsure: 12 })).toBe('On · 1 Kill policy blocks before the kill · 3 operations blocked · 12 could not be checked');
    expect(lsmSummary({ ...blocking, lsm_state: 'unverified', lsm_unsure: 12 })).toEndWith('could not be read) · 12 could not be checked');
    expect(lsmUnsureHelp({ ...blocking, lsm_unsure: 12 })).toContain('The operation ran, and the kill follows it');
    for (const status of [blocking, { ...blocking, lsm_unsure: 0 }, { ...blocking, lsm_state: 'off', lsm_unsure: 12 }, base, null]) {
      expect(lsmUnsureHelp(status)).toBeNull();
    }
    expect(lsmSummary({ ...blocking, lsm_unsure: 0 })).not.toContain('could not be checked');
  });
  test('without a blocking Kill policy it says who uses it, not "0 operations blocked"', () => {
    expect(lsmSummary({ ...blocking, lsm_policies: 0, correlation_rules: 2 })).toBe('On · only kill chains use it');
    expect(lsmSummary({ ...blocking, lsm_policies: 0 })).toBe('On · no Kill policy or kill chain uses it');
  });
  test('every other state says Kill only kills', () => {
    for (const state of ['off', 'kernel_lacks_bpf', 'missing_object', 'failed']) {
      expect(lsmSummary({ ...base, lsm_state: state })).toContain('Kill only kills');
    }
    expect(lsmSummary({ ...base, lsm_state: 'off' })).toContain('lsm enable');
  });
});

describe('killBlocking', () => {
  const kill = { id: 7, action: 'kill', enabled: true };
  const standardText = { label: 'Blocks, then kills', help: 'The kernel fails the matching operation before it takes effect (BPF-LSM), then the process is killed.' };
  test('a Kill policy the host compiled blocks, then kills', () => {
    expect(killBlocking(kill, blocking)).toEqual(standardText);
    expect(killBlocking({ ...kill, enforcement_coverage: 'standard' }, blocking)).toEqual(standardText);
  });
  test('with full coverage links and long paths are blocked, the other added calls are killed after they run', () => {
    const full = { ...kill, enforcement_coverage: 'full' as const };
    const text = {
      label: 'Blocks or kills',
      help: 'The kernel fails the operations standard coverage matches, links onto a watched path and very long paths before they take effect (BPF-LSM), then the process is killed. The other calls full coverage adds, such as setresuid instead of setuid, are not blocked: the kill follows the call.',
    };
    expect(killBlocking(full, { ...blocking, enforcement_coverage_supported: true })).toEqual(text);
    // Offline agent: support is unknown, the stored choice counts.
    expect(killBlocking(full, { ...blocking, enforcement_coverage_supported: null })).toEqual(text);
    expect(killBlocking(full, { ...blocking, enforcement_coverage_supported: false })).toEqual(standardText);
  });
  test('a Kill policy the kernel cannot match only kills', () => {
    expect(killBlocking({ ...kill, id: 8 }, blocking)?.label).toBe('Kills only');
  });
  test.each([
    ['off', 'wafio-host-agent lsm enable turns it on.'],
    ['kernel_lacks_bpf', 'wafio-host-agent lsm enable and a reboot turn Kill blocking on.'],
    ['missing_object', '(see the agent log)'],
    ['failed', '(see the agent log)'],
  ])('on a host that reports %s a Kill policy only kills, and the help says why', (lsm_state, words) => {
    const status = { ...base, lsm_state };
    const help = killBlockingOff(status);
    expect(help).toContain(words);
    expect(help).toContain('the operation is not blocked');
    expect(killBlocking(kill, status)).toEqual({ label: 'Kills only', help: help! });
    expect(killBlocking({ ...kill, enforcement_coverage: 'full' }, status)?.label).toBe('Kills only');
    expect(killBlocking({ ...kill, action: 'alert' }, status)).toBeNull();
    expect(killBlocking({ ...kill, enabled: false }, status)).toBeNull();
    expect(killBlockingOff({ ...status, running: false })).toBeNull();
  });
  test('a host that blocks has no such help', () => {
    expect(killBlockingOff(blocking)).toBeNull();
    expect(killBlockingOff({ ...blocking, lsm_state: 'unverified' })).toBeNull();
  });
  test('no label for other actions, disabled policies, a stopped trace or an agent that does not report', () => {
    expect(killBlocking({ ...kill, action: 'alert' }, blocking)).toBeNull();
    expect(killBlocking({ ...kill, enabled: false }, blocking)).toBeNull();
    expect(killBlocking(kill, { ...base, running: false, lsm_state: '' })).toBeNull();
    expect(killBlocking(kill, base)).toBeNull();
    expect(killBlocking(kill, null)).toBeNull();
  });
});

describe('enforcementSummary', () => {
  test('counts the kill chains next to the policies', () => {
    expect(enforcementSummary({ ...base, enforcement: true, policies_total: 0, correlation_rules: 2 })).toBe('Enforcing · 0 policies · 2 kill chains');
    expect(enforcementSummary({ ...base, enforcement: true, policies_total: 1 }, true)).toBe('Enforcing · 1 policy loaded');
    expect(enforcementSummary({ ...base, enforcement: false, correlation_rules: 1 })).toBe('Detection only');
  });
});

describe('correlationSummary', () => {
  test('older agents, none, and kill chains', () => {
    expect(correlationSummary(base)).toBe('Not reported');
    expect(correlationSummary({ ...base, correlation_rules: 0 })).toBe('No chain set to kill');
    expect(correlationSummary({ ...base, correlation_rules: 2, correlation_kills: 1, lsm_denied_armed: 3 })).toBe('2 chains kill · 1 process killed · 3 last steps blocked');
  });
});
