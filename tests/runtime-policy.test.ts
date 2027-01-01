import { describe, expect, test } from 'bun:test';
import type { EnforcementPolicy, TraceConfig, TraceEvent } from '../src/lib/api';
import {
  defaultPolicyDraft,
  draftFromEvent,
  draftFromPolicy,
  hasEnforcingPolicies,
  isPolicyAction,
  kernelWillDowngrade,
  needsKillAcknowledgement,
  policyMatchesEvent,
  policyMatchSummary,
  policyPlacement,
  policySaveBody,
  policySaveTier,
  previewMatches,
  sudoWarning,
  policiesLosingEvents,
  traceConfigLosses,
  traceConfigSaveTier,
  validatePolicyDraft,
} from '../src/lib/components/runtime/policy';
import { POLICY_TEMPLATES } from '../src/lib/policyTemplates';
import { DETECTION_FIELDS, compatibleOp, draftFromRule, draftToBody, emptyRuleDraft, formatConditions, opsForField } from '../src/lib/components/runtime/detection';

function event(over: Partial<TraceEvent> = {}): TraceEvent {
  return {
    timestamp: '2026-09-27T09:00:00Z',
    timestamp_ns: 0,
    cgroup_id: 0,
    pid: 10,
    tid: 10,
    ppid: 1,
    uid: 0,
    gid: 0,
    event_type: 1,
    event_name: 'execve',
    category: 'process',
    severity: 3,
    severity_name: 'high',
    comm: 'bash',
    filename: '/usr/bin/xmrig',
    action: 0,
    action_name: '',
    ...over,
  } as TraceEvent;
}

function policyShell(): EnforcementPolicy {
  return {
    id: 1,
    name: 'p',
    description: '',
    enabled: true,
    event_types: [],
    min_severity: 'info',
    match_comm: '',
    match_filename: '',
    match_uid: null,
    match_dest_port: '',
    action: 'alert',
    kernel_enforce: false,
    created_at: '',
    updated_at: '',
    hit_count: 0,
  };
}

describe('a Kill policy that ends sudo', () => {
  const warns = (over: Partial<ReturnType<typeof defaultPolicyDraft>>) => sudoWarning(defaultPolicyDraft({ action: 'kill', event_types: ['openat'], ...over }));

  test.each(['/etc/shadow', '/etc/gshadow', '/etc/', 'shad', '/tmp/x, /etc/shadow', ''])('file %p: the password files', (match_filename) => {
    expect(warns({ match_filename })).toContain('sudo, su and passwd open the password files');
  });

  test.each(['/etc/sudoers', '/etc/sudoers.d', '/etc/sudoers.d/', 'sudoers'])('file %p: sudo alone', (match_filename) => {
    expect(warns({ match_filename })).toStartWith('sudo opens /etc/sudoers');
  });

  test('every event type, a user ID or the name of one of the three still covers it', () => {
    expect(warns({ event_types: [], match_filename: '/etc/shadow' })).not.toBeNull();
    expect(warns({ match_filename: '/etc/shadow', match_uid: 1000 })).not.toBeNull();
    expect(warns({ match_filename: '/etc/shadow', match_comm: 'cat, su' })).not.toBeNull();
  });

  test.each([
    ['Alert', { action: 'alert', match_filename: '/etc/shadow' }],
    ['another file', { match_filename: '/etc/passwd' }],
    ['another file under /etc', { match_filename: '/etc/shadow.bak' }],
    ['another event', { event_types: ['execve'] }],
    ['another process', { match_filename: '/etc/shadow', match_comm: 'cat' }],
    ['a name that only holds su', { match_filename: '/etc/shadow', match_comm: 'su-exec', match_comm_mode: 'exact' }],
    ['a port', { match_dest_port: '22' }],
    ['an address', { match_dest_ip: '203.0.113.7' }],
  ] as const)('%s: nothing to say', (_, over) => {
    expect(warns(over as never)).toBeNull();
  });

  test('no shipped template creates one', () => {
    expect(POLICY_TEMPLATES.filter((t) => sudoWarning({ ...defaultPolicyDraft(), match_comm_mode: 'word', ...t.policy })).map((t) => t.id)).toEqual([]);
  });
});

describe('policy editor defaults and confirmation', () => {
  test('a new policy starts in Simulate and never needs a confirmation', () => {
    const draft = defaultPolicyDraft();
    expect(draft.action).toBe('simulate');
    expect(policySaveTier(draft)).toBe('none');
    expect(draftFromEvent({ event_name: 'connect', comm: 'nc' }).action).toBe('simulate');
  });

  test('saving or enabling kill is typed; disabled or non-enforcing is none', () => {
    expect(policySaveTier({ action: 'kill', enabled: true })).toBe('typed');
    expect(policySaveTier({ action: 'block', enabled: true })).toBe('none');
    expect(policySaveTier({ action: 'kill', enabled: false })).toBe('none');
    expect(policySaveTier({ action: 'alert', enabled: true })).toBe('none');
  });

  test('a broad kill needs the acknowledgement; a narrowed kill does not', () => {
    expect(needsKillAcknowledgement(defaultPolicyDraft({ action: 'kill' }))).toBe(true);
    expect(needsKillAcknowledgement(defaultPolicyDraft({ action: 'kill', match_comm: 'xmrig' }))).toBe(false);
    expect(needsKillAcknowledgement(defaultPolicyDraft({ action: 'block' }))).toBe(false);
  });

  test('weak criteria do not narrow a kill (mirrors policyHasNarrowingMatch in Go)', () => {
    const kill = (over: Partial<ReturnType<typeof defaultPolicyDraft>>) => needsKillAcknowledgement(defaultPolicyDraft({ action: 'kill', ...over }));
    expect(kill({ match_uid: 0 })).toBe(true);
    expect(kill({ match_uid: 1000 })).toBe(false);
    expect(kill({ match_filename: '/' })).toBe(true);
    expect(kill({ match_filename: '///' })).toBe(true);
    expect(kill({ match_filename: '/tmp/' })).toBe(true);
    expect(kill({ match_filename: '/usr/' })).toBe(true);
    expect(kill({ match_filename: '/bin' })).toBe(true);
    expect(kill({ match_filename: 'lib' })).toBe(true);
    expect(kill({ match_filename: '/usr/bin/' })).toBe(true);
    expect(kill({ match_filename: '/dev/shm/' })).toBe(false);
    expect(kill({ match_filename: '/var/log/' })).toBe(false);
    expect(kill({ match_filename: 'xmrig' })).toBe(false);
    expect(kill({ match_filename: '/dev/shm/, /' })).toBe(true);
    expect(kill({ match_comm: 'nc' })).toBe(true);
    expect(kill({ match_comm: 'nc', match_comm_mode: 'exact' })).toBe(true);
    expect(kill({ match_comm: 'ncat, nc' })).toBe(true);
    expect(kill({ match_comm: ' , ' })).toBe(true);
    expect(kill({ match_comm: 'ncat' })).toBe(false);
    expect(kill({ match_comm: 'nc', match_uid: 1000 })).toBe(false);
    expect(kill({ match_comm: 'xmrig', match_uid: 0 })).toBe(false);
    expect(kill({ match_dest_port: '4444' })).toBe(false);
  });

  test('validation: name, uid and port list', () => {
    expect(validatePolicyDraft(defaultPolicyDraft()).name).toBeDefined();
    const errors = validatePolicyDraft(defaultPolicyDraft({ name: 'x', match_uid: -1, match_dest_port: '22, 70000' }));
    expect(errors.match_uid).toBeDefined();
    expect(errors.match_dest_port).toBeDefined();
    expect(validatePolicyDraft(defaultPolicyDraft({ name: 'x', match_uid: 0, match_dest_port: '22, 443' }))).toEqual({});
  });

  test('Block is not an action any more; one stored by an older control plane must be replaced before saving', () => {
    expect(['simulate', 'monitor', 'alert', 'kill'].every(isPolicyAction)).toBe(true);
    expect(isPolicyAction('block')).toBe(false);
    expect(isPolicyAction(' Block ')).toBe(false);
    expect(['KILL', 'dryrun', 'shadow', ''].every(isPolicyAction)).toBe(true);
    const named = (over: Partial<ReturnType<typeof defaultPolicyDraft>>) => validatePolicyDraft(defaultPolicyDraft({ name: 'x', ...over }));
    expect(named({ action: 'block', match_dest_ip: '192.0.2.10' }).action).toBeDefined();
    expect(named({ action: 'block', enabled: false }).action).toBeDefined();
    expect(named({ action: 'alert', match_dest_ip: '192.0.2.10' })).toEqual({});
    expect(named({ action: 'kill', match_comm: 'xmrig' })).toEqual({});
  });

  test('kernel enforcement is downgraded when process, file or uid is matched', () => {
    expect(kernelWillDowngrade(defaultPolicyDraft({ kernel_enforce: true, match_comm: 'nc' }))).toBe(true);
    expect(kernelWillDowngrade(defaultPolicyDraft({ kernel_enforce: true, match_uid: 0 }))).toBe(true);
    expect(kernelWillDowngrade(defaultPolicyDraft({ kernel_enforce: true, match_dest_ip: '203.0.113.9' }))).toBe(true);
    expect(kernelWillDowngrade(defaultPolicyDraft({ kernel_enforce: true, match_dest_port: '4444' }))).toBe(true);
    expect(kernelWillDowngrade(defaultPolicyDraft({ kernel_enforce: true }))).toBe(false);
  });
});

describe('policyMatchesEvent mirrors PolicyEngine.matchPolicy', () => {
  test('no criteria matches everything', () => {
    expect(policyMatchesEvent(defaultPolicyDraft(), event())).toBe(true);
  });

  test('event types are case-insensitive; severity is a minimum', () => {
    expect(policyMatchesEvent(defaultPolicyDraft({ event_types: ['EXECVE'] }), event())).toBe(true);
    expect(policyMatchesEvent(defaultPolicyDraft({ event_types: ['connect'] }), event())).toBe(false);
    expect(policyMatchesEvent(defaultPolicyDraft({ min_severity: 'critical' }), event())).toBe(false);
    expect(policyMatchesEvent(defaultPolicyDraft({ min_severity: 'high' }), event())).toBe(true);
  });

  test('comm terms follow the match mode; execve also matches the executed file basename', () => {
    expect(policyMatchesEvent(defaultPolicyDraft({ match_comm: 'nc, XMRIG' }), event())).toBe(true);
    expect(policyMatchesEvent(defaultPolicyDraft({ match_comm: 'xmrig' }), event({ event_name: 'openat' }))).toBe(false);
    expect(policyMatchesEvent(defaultPolicyDraft({ match_comm: 'bas', match_comm_mode: 'substring' }), event({ event_name: 'openat' }))).toBe(true);
    expect(policyMatchesEvent(defaultPolicyDraft({ match_comm: 'bas' }), event({ event_name: 'openat' }))).toBe(false);
  });

  test('word mode (default): nc is not runc, python is python3; exact is the whole name', () => {
    const on = (comm: string, match_comm: string, match_comm_mode?: 'exact' | 'word' | 'substring') =>
      policyMatchesEvent(defaultPolicyDraft({ match_comm, ...(match_comm_mode ? { match_comm_mode } : {}) }), event({ event_name: 'connect', comm }));
    expect(defaultPolicyDraft().match_comm_mode).toBe('word');
    expect(on('nc', 'nc')).toBe(true);
    expect(on('nc.openbsd', 'nc')).toBe(true);
    expect(on('runc', 'nc')).toBe(false);
    expect(on('rsync', 'nc')).toBe(false);
    expect(on('python3', 'python')).toBe(true);
    expect(on('sshd', 'sh')).toBe(false);
    expect(on('runc', 'nc', 'substring')).toBe(true);
    expect(on('nc.openbsd', 'nc', 'exact')).toBe(false);
    expect(on('systemd-journal', 'systemd-journald', 'exact')).toBe(true);
  });

  test('an existing policy without a mode keeps substring matching', () => {
    const legacy = { match_comm: 'nc' } as unknown as EnforcementPolicy;
    expect(draftFromPolicy({ ...policyShell(), ...legacy }).match_comm_mode).toBe('substring');
  });

  test('filename terms, exact uid and destination port list', () => {
    expect(policyMatchesEvent(defaultPolicyDraft({ match_filename: '/tmp/, /usr/bin' }), event())).toBe(true);
    expect(policyMatchesEvent(defaultPolicyDraft({ match_uid: 1000 }), event())).toBe(false);
    expect(policyMatchesEvent(defaultPolicyDraft({ match_uid: 0 }), event())).toBe(true);
    expect(policyMatchesEvent(defaultPolicyDraft({ match_dest_port: '4444, 22' }), event({ port: 22 }))).toBe(true);
    expect(policyMatchesEvent(defaultPolicyDraft({ match_dest_port: '4444' }), event({ port: 22 }))).toBe(false);
  });

  test('destination IP matches connect and sendto events to that address', () => {
    const toIp = (over: Partial<TraceEvent>) => policyMatchesEvent(defaultPolicyDraft({ match_dest_ip: '192.0.2.10' }), event(over));
    expect(toIp({ event_name: 'connect', addr: '192.0.2.10' })).toBe(true);
    expect(toIp({ event_name: 'sendto', addr: '::ffff:192.0.2.10' })).toBe(true);
    expect(toIp({ event_name: 'connect', addr: '192.0.2.11' })).toBe(false);
    expect(toIp({ event_name: 'bind', addr: '192.0.2.10' })).toBe(false);
  });

  test('previewMatches counts matches and top processes', () => {
    const preview = previewMatches(defaultPolicyDraft({ event_types: ['execve'] }), [event(), event({ comm: 'sh' }), event({ event_name: 'connect' }), event()]);
    expect(preview.matched).toBe(3);
    expect(preview.sampled).toBe(4);
    expect(preview.processes[0]).toEqual({ comm: 'bash', count: 2 });
  });
});

describe('policy display helpers', () => {
  const policy = {
    id: 1,
    name: 'p',
    description: '',
    enabled: true,
    event_types: ['execve', 'execveat', 'clone', 'kill'],
    min_severity: 'high',
    match_comm: 'nc',
    match_filename: '',
    match_uid: null,
    match_dest_port: '',
    action: 'kill',
    kernel_enforce: true,
    auto_downgraded: true,
    created_at: '',
    updated_at: '',
    hit_count: 0,
  } satisfies EnforcementPolicy;

  test('placement explains a leftover block action, downgrade, kernel and userspace', () => {
    expect(policyPlacement({ ...policy, action: 'block' }).label).toBe('Not enforced');
    expect(draftFromPolicy({ ...policy, action: 'block' }).action).toBe('block');
    expect(policyPlacement(policy).label).toBe('Userspace (downgraded)');
    expect(policyPlacement({ ...policy, auto_downgraded: false }).label).toBe('Kernel');
    expect(policyPlacement({ ...policy, auto_downgraded: false, kernel_enforce: false }).label).toBe('Userspace');
  });

  test('match summary and enforcing detection', () => {
    // A policy saved before match_comm_mode matches substrings, and says so.
    expect(policyMatchSummary(policy)).toEqual(['4 event types', 'process (substring): nc']);
    expect(policyMatchSummary({ ...policy, match_comm_mode: 'word' })).toEqual(['4 event types', 'process: nc']);
    expect(policyMatchSummary({ ...policy, match_comm_mode: 'exact' })).toEqual(['4 event types', 'process (exact): nc']);
    expect(policyMatchSummary({ ...policy, event_types: [], match_comm: '' })).toEqual(['every event']);
    expect(hasEnforcingPolicies([policy])).toBe(true);
    expect(hasEnforcingPolicies([{ ...policy, enabled: false }, { ...policy, action: 'alert' }])).toBe(false);
    // A policy still stored as block enforces nothing.
    expect(hasEnforcingPolicies([{ ...policy, action: 'block' }])).toBe(false);
    expect(draftFromPolicy(policy).event_types).not.toBe(policy.event_types);
  });
});

describe('trace configuration tiers', () => {
  const all = ['execve', 'connect', 'openat'];
  const cfg = (over: Partial<TraceConfig> = {}): TraceConfig => ({ enabled: true, event_types: [], min_severity: 'info', filter_self: true, filtered_pids: [], ...over });

  test('disabling tracing is simple, or typed while kill policies are enabled', () => {
    expect(traceConfigSaveTier(cfg(), cfg({ enabled: false }), all, false)).toBe('simple');
    expect(traceConfigSaveTier(cfg(), cfg({ enabled: false }), all, true)).toBe('typed');
    expect(traceConfigLosses(cfg(), cfg({ enabled: false }), all)[0]).toContain('all runtime events');
  });

  test('capturing less asks; capturing more does not', () => {
    expect(traceConfigSaveTier(cfg(), cfg({ min_severity: 'high' }), all, false)).toBe('simple');
    expect(traceConfigSaveTier(cfg(), cfg({ event_types: ['execve'] }), all, false)).toBe('simple');
    expect(traceConfigLosses(cfg(), cfg({ event_types: ['execve'] }), all)).toEqual(['event types connect, openat']);
    expect(traceConfigSaveTier(cfg({ min_severity: 'high' }), cfg(), all, false)).toBe('none');
    expect(traceConfigSaveTier(cfg({ event_types: ['execve'] }), cfg(), all, false)).toBe('none');
    expect(traceConfigSaveTier(cfg(), cfg({ filter_self: false }), all, true)).toBe('none');
  });

  test('names the policies that lose events; one the kernel enforces loses none', () => {
    const one = (name: string, event_types: string[], over = {}) => ({ name, event_types, enabled: true, kernel_enforce: false, action: 'kill', ...over });
    const policies = [one('starts', ['execve']), one('network', ['connect'], { action: 'alert' }), one('any', []), one('kernel', ['execve'], { kernel_enforce: true }), one('off', ['execve'], { enabled: false })];
    const losing = (next: TraceConfig) => policiesLosingEvents(cfg(), next, all, policies).map((policy) => policy.name);
    expect(losing(cfg({ event_types: ['execve'] }))).toEqual(['network', 'any']);
    expect(losing(cfg({ min_severity: 'medium' }))).toEqual(['starts', 'network', 'any']);
    expect(losing(cfg({ enabled: false }))).toEqual(['starts', 'network', 'any']);
    expect(losing(cfg())).toEqual([]);
    expect(traceConfigSaveTier(cfg(), cfg({ min_severity: 'medium' }), all, true, true)).toBe('typed');
  });

  test('nothing is lost without tracing, or by a policy that asks for no less than the new minimum', () => {
    const one = (name: string, over = {}) => ({ name, event_types: ['execve'], enabled: true, kernel_enforce: false, min_severity: 'info', ...over });
    const policies = [one('any'), one('high', { min_severity: 'high' }), one('medium', { min_severity: 'medium' })];
    expect(policiesLosingEvents(cfg(), cfg({ min_severity: 'medium' }), all, policies).map((p) => p.name)).toEqual(['any']);
    expect(policiesLosingEvents(cfg({ enabled: false }), cfg({ enabled: false, event_types: ['connect'] }), all, policies)).toEqual([]);
  });

  test('a kernel policy the agent runs outside the kernel loses events like any other', () => {
    const one = (name: string, enforcement_mode?: 'kernel' | 'downgraded') => ({ name, event_types: [], enabled: true, kernel_enforce: true, min_severity: 'info', enforcement_mode });
    const policies = [one('held', 'kernel'), one('moved', 'downgraded'), one('unreported')];
    expect(policiesLosingEvents(cfg(), cfg({ enabled: false }), all, policies).map((p) => p.name)).toEqual(['moved']);
  });

  test('a port on listen events alone is refused, because that event has none', () => {
    const errors = (event_types: string[]) => validatePolicyDraft(defaultPolicyDraft({ name: 'x', event_types, match_dest_port: '4444' }));
    expect(errors(['listen']).match_dest_port).toContain('no port');
    expect(errors(['bind', 'listen']).match_dest_port).toBeUndefined();
  });
});

describe('detection rule drafts', () => {
  test('operators follow the field type (RuleCondition.Validate)', () => {
    expect(opsForField('comm').map((o) => o.value)).toContain('glob');
    expect(opsForField('port').map((o) => o.value)).not.toContain('contains');
    expect(opsForField('port').map((o) => o.value)).not.toContain('bit_and');
    expect(opsForField('flags').map((o) => o.value)).toContain('bit_and');
    expect(opsForField('is_container').map((o) => o.value)).toEqual(['eq', 'neq']);
    expect(compatibleOp('port', 'contains')).toBe('eq');
    expect(compatibleOp('comm', 'glob')).toBe('glob');
    expect(DETECTION_FIELDS.find((f) => f.value === 'args')?.label).toBe('Rename destination (args)');
    expect(opsForField('args').map((o) => o.value)).toEqual(opsForField('filename').map((o) => o.value));
    expect(opsForField('args').map((o) => o.value)).toContain('starts_with');
  });

  test('an args condition needs event_name equals rename (DetectionRule.Validate)', () => {
    const rename = { field: 'event_name', op: 'eq', value: 'rename' };
    const args = { field: 'args', op: 'starts_with', value: '/etc/cron.d/' };
    const refused = 'A condition on the rename destination needs the condition Event (syscall) name equals rename.';
    const build = (conditions: { field: string; op: string; value: string }[]) => draftToBody({ ...emptyRuleDraft(), name: 'x', conditions });

    const ok = build([rename, args]);
    expect(ok.conditionErrors).toEqual({});
    expect(ok.body?.conditions).toEqual([
      { field: 'event_name', op: 'eq', value: 'rename' },
      { field: 'args', op: 'starts_with', value: '/etc/cron.d/' },
    ]);
    expect(build([args, rename]).body).toBeDefined();
    expect(build([rename]).body).toBeDefined();
    expect(build([{ field: 'comm', op: 'eq', value: 'sshd' }]).body).toBeDefined();

    const alone = build([{ field: 'comm', op: 'eq', value: 'mv' }, args]);
    expect(alone.body).toBeUndefined();
    expect(alone.conditionErrors).toEqual({ 1: refused });
    expect(alone.error).toBe('Fix the highlighted conditions.');
    expect(build([args, { ...args, value: '/etc/ld.so' }]).conditionErrors).toEqual({ 0: refused, 1: refused });
    for (const other of [
      { field: 'event_name', op: 'neq', value: 'rename' },
      { field: 'event_name', op: 'in', value: 'rename' },
      { field: 'event_name', op: 'eq', value: 'execve' },
      { field: 'comm', op: 'eq', value: 'rename' },
    ]) {
      expect(build([other, args]).conditionErrors).toEqual({ 1: refused });
    }

    // A condition that already has a problem is reported alone: the rename condition may be the one that failed.
    expect(build([{ ...rename, value: ' ' }, args]).conditionErrors).toEqual({ 0: 'Enter a value.' });
  });

  test('draftToBody validates values and builds typed lists', () => {
    const draft = emptyRuleDraft();
    draft.name = 'Quiet cron';
    draft.conditions = [
      { field: 'comm', op: 'in', value: 'cron, anacron' },
      { field: 'port', op: 'eq', value: '99999' },
      { field: 'uid', op: 'contains', value: '0' },
    ];
    const bad = draftToBody(draft);
    expect(bad.body).toBeUndefined();
    expect(Object.keys(bad.conditionErrors).sort()).toEqual(['1', '2']);
    draft.conditions = [draft.conditions[0], { field: 'severity', op: 'gte', value: '3' }];
    const ok = draftToBody(draft);
    expect(ok.body?.conditions).toEqual([
      { field: 'comm', op: 'in', value: ['cron', 'anacron'] },
      { field: 'severity', op: 'gte', value: 3 },
    ]);
    expect(ok.body?.severity_override).toBeUndefined();
  });

  test('severity override only for escalate/downgrade; round trip from a stored rule', () => {
    const draft = { ...emptyRuleDraft(), name: 'x', action: 'escalate' as const, severity_override: 4, conditions: [{ field: 'comm', op: 'eq', value: 'nc' }] };
    expect(draftToBody(draft).body?.severity_override).toBe(4);
    expect(draftToBody({ ...draft, action: 'suppress' }).body?.severity_override).toBeUndefined();
    // DetectionRule.Validate: escalate and downgrade need the new severity.
    const missing = draftToBody({ ...draft, action: 'downgrade', severity_override: null });
    expect(missing.body).toBeUndefined();
    expect(missing.error).toContain('severity');
    const rule = { id: 'r', project_id: 'p', name: 'n', description: '', enabled: true, built_in: false, action: 'tag' as const, conditions: [{ field: 'event_name', op: 'in', value: ['a', 'b'] }], priority: 5, tags: ['t1', 't2'], hit_count: 0, created_at: '', updated_at: '' };
    expect(draftFromRule(rule).conditions[0].value).toBe('a, b');
    expect(draftFromRule(rule).tags).toBe('t1, t2');
    expect(formatConditions(rule.conditions)).toBe('Event (syscall) name is one of (comma-separated) "a, b"');
    expect(formatConditions([{ field: 'exe_path', op: 'in', value: ['', '/usr/bin/perl'] }])).toBe('Program path on host is one of (comma-separated) "no program path, /usr/bin/perl"');
  });
});

test('a stored policy without a coverage choice is edited and sent back as standard', () => {
  const draft = draftFromPolicy({ id: 1, name: 'Guard files', event_types: ['openat'], action: 'kill', enabled: true } as EnforcementPolicy);
  expect(draft.enforcement_coverage).toBe('standard');
  expect(policySaveBody(draft, true).enforcement_coverage).toBe('standard');
});
