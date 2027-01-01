import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import type { DetectionRule, HostIncident } from '../src/lib/api';
import {
  CHAIN_NOTE,
  actionableIncidentIds,
  compareGroups,
  eventExceptionPrefill,
  groupIncidents,
  groupBehaviour,
  incidentAccepts,
  knownProgramBlocker,
  runBulk,
  savedExceptionText,
  summarizeSelection,
  suppressionPrefill,
  UNMAPPED_TACTIC,
} from '../src/lib/components/runtime/triage';
import { behaviourOf, eventNamesForTechniques, LOST_EVENTS_TECHNIQUE, SERVER_MITRE_BY_EVENT, tacticBreakdown } from '../src/lib/components/runtime/mitre';
import { DETECTION_FIELDS, draftFromRule, draftToBody, emptyRuleDraft, isOneProgram, opsForField, priorityForAction, builtinShadowWarning } from '../src/lib/components/runtime/detection';
import { middleCut } from '../src/lib/format';
import { readRuntimeUrl, runtimeSearch } from '../src/lib/components/runtime/url';

let seq = 0;
function incident(over: Partial<HostIncident> = {}): HostIncident {
  seq += 1;
  return {
    id: `i${seq}`,
    project_id: 'p1',
    agent_id: 'a1',
    technique_id: 'T1071',
    tactic: 'Command and Control',
    comm: 'sshd',
    severity: 4,
    severity_name: 'critical',
    status: 'open',
    event_count: 10,
    first_seen_at: '2026-09-27T08:00:00Z',
    last_seen_at: '2026-09-27T09:00:00Z',
    sample_description: 'connect to 10.0.0.1:22',
    ...over,
  };
}

const host = { id: 'h1', label: 'web-1' };

describe('groupIncidents', () => {
  test('collapses host × tactic × process across agents and techniques', () => {
    const groups = groupIncidents(
      [
        incident({ agent_id: 'a1', technique_id: 'T1071', event_count: 9201 }),
        incident({ agent_id: 'a2', technique_id: 'T1571', event_count: 5 }),
        incident({ comm: 'cron', event_count: 3 }),
        incident({ comm: 'sshd', tactic: 'Execution', technique_id: 'T1059' }),
      ],
      { fallbackHost: host },
    );
    expect(groups).toHaveLength(3);
    const sshdC2 = groups.find((g) => g.comm === 'sshd' && g.tactic === 'Command and Control');
    expect(sshdC2?.incidents).toHaveLength(2);
    expect(sshdC2?.eventCount).toBe(9206);
    expect(sshdC2?.techniques).toEqual(['T1071', 'T1571']);
    expect(sshdC2?.agentIds).toEqual(['a1', 'a2']);
    expect(sshdC2?.host).toEqual(host);
  });

  test('maps agents to hosts in the all-hosts scope; unknown agents stay separate', () => {
    const hostOf = (agentId: string) => (agentId === 'a1' || agentId === 'a2' ? host : undefined);
    const groups = groupIncidents([incident({ agent_id: 'a1' }), incident({ agent_id: 'a2' }), incident({ agent_id: 'zzz-unknown' })], { hostOf });
    expect(groups).toHaveLength(2);
    expect(groups.some((g) => g.host.id.startsWith('agent:'))).toBe(true);
  });

  test('keeps the most severe severity, counts statuses and the time span', () => {
    const [group] = groupIncidents(
      [
        incident({ severity_name: 'high', status: 'acknowledged', first_seen_at: '2026-09-26T00:00:00Z', last_seen_at: '2026-09-27T10:00:00Z' }),
        incident({ severity_name: 'critical', status: 'open', sample_description: 'critical sample' }),
        incident({ severity_name: 'high', status: 'resolved' }),
      ],
      { fallbackHost: host },
    );
    expect(group.severity).toBe('critical');
    expect(group.sample).toBe('critical sample');
    expect([group.open, group.acknowledged, group.resolved]).toEqual([1, 1, 1]);
    expect(group.firstSeen).toBe('2026-09-26T00:00:00Z');
    expect(group.lastSeen).toBe('2026-09-27T10:00:00Z');
  });

  test('empty tactic and process get explicit labels', () => {
    const [group] = groupIncidents([incident({ tactic: '', technique_id: '', comm: '' })], { fallbackHost: host });
    expect(group.tactic).toBe(UNMAPPED_TACTIC);
    expect(group.comm).toBe('unknown');
  });

  test('orders groups with open incidents first, then severity and volume', () => {
    const groups = groupIncidents(
      [
        incident({ comm: 'a', status: 'acknowledged', severity_name: 'critical' }),
        incident({ comm: 'b', status: 'open', severity_name: 'high', event_count: 1 }),
        incident({ comm: 'c', status: 'open', severity_name: 'high', event_count: 50 }),
        incident({ comm: 'd', status: 'open', severity_name: 'critical' }),
      ],
      { fallbackHost: host },
    );
    expect(groups.map((g) => g.comm)).toEqual(['d', 'c', 'b', 'a']);
    expect(compareGroups(groups[0], groups[0])).toBe(0);
  });
});

describe('bulk actions', () => {
  const groups = groupIncidents(
    [incident({ id: 'o1', status: 'open' }), incident({ id: 'k1', status: 'acknowledged' }), incident({ id: 'r1', status: 'resolved' })],
    { fallbackHost: host },
  );

  test('acknowledge changes open incidents; resolve changes every unresolved one', () => {
    expect(actionableIncidentIds(groups, 'ack')).toEqual(['o1']);
    expect(actionableIncidentIds(groups, 'resolve').sort()).toEqual(['k1', 'o1']);
    expect(incidentAccepts(incident({ status: 'resolved' }), 'resolve')).toBe(false);
  });

  test('summarizeSelection counts groups, incidents and actionable ones', () => {
    expect(summarizeSelection(groups)).toEqual({ groups: 1, incidents: 3, acknowledgeable: 1, resolvable: 2, events: 30 });
  });

  test('runBulk collects failures, reports progress and respects the concurrency limit', async () => {
    let inFlight = 0;
    let peak = 0;
    const progress: number[] = [];
    const result = await runBulk(
      ['a', 'b', 'c', 'd', 'e'],
      async (id) => {
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        await new Promise((resolve) => setTimeout(resolve, 1));
        inFlight -= 1;
        if (id === 'c') return { ok: false, error: 'conflict' };
        if (id === 'd') throw new Error('network');
        return { ok: true };
      },
      { concurrency: 2, onProgress: (done) => progress.push(done) },
    );
    expect(result.succeeded.sort()).toEqual(['a', 'b', 'e']);
    expect(result.failed).toEqual(expect.arrayContaining([{ id: 'c', error: 'conflict' }, { id: 'd', error: 'network' }]));
    expect(peak).toBeLessThanOrEqual(2);
    expect(progress).toEqual([1, 2, 3, 4, 5]);
  });

  test('runBulk stops starting new requests once aborted', async () => {
    const controller = new AbortController();
    const seen: string[] = [];
    const result = await runBulk(
      ['a', 'b', 'c'],
      async (id) => {
        seen.push(id);
        controller.abort();
        return { ok: true };
      },
      { concurrency: 1, signal: controller.signal },
    );
    expect(seen).toEqual(['a']);
    expect(result.succeeded).toEqual(['a']);
  });
});

describe('mark as known program (prefilled rule)', () => {
  test('narrows to the process and the events behind the techniques', () => {
    const [group] = groupIncidents([incident({ technique_id: 'T1071' }), incident({ technique_id: 'T1571' })], { fallbackHost: host });
    const prefill = suppressionPrefill(group);
    expect(prefill.hostId).toBe('h1');
    expect(prefill.warning).toBeUndefined();
    // It lowers the events and keeps them; low severity opens no incident.
    expect(prefill.draft.action).toBe('downgrade');
    expect(prefill.draft.severity_override).toBe(1);
    // By name it runs after the built-in rules that tag or raise an event.
    expect(prefill.draft.priority).toBe(100);
    expect(prefill.draft.tags).toBe('triage-exception');
    expect(prefill.draft.name).toBe('Known program: sshd · Command and Control');
    expect(prefill.title).toBe('Mark as known program');
    expect(prefill.context).toContain('recognised by its name only. Access to password files is still reported.');
    expect(prefill.context).toContain('every such event of this program on this host');
    expect(prefill.context).not.toContain('writes are still reported');
    // Said with or without a chain among the incidents: a custom chain may ask for a minimum severity.
    expect(prefill.context).toContain(CHAIN_NOTE);
    expect(prefill.draft.conditions[0]).toEqual({ field: 'comm', op: 'eq', value: 'sshd' });
    expect(prefill.draft.conditions[1]).toEqual({ field: 'event_name', op: 'in', value: 'accept, bind, connect, listen, socket' });
    const built = draftToBody(prefill.draft);
    expect(built.error).toBeUndefined();
    expect(built.body?.conditions[1].value).toEqual(['accept', 'bind', 'connect', 'listen', 'socket']);
    expect(built.body?.severity_override).toBe(1);
  });

  // The Go test of the control plane runs these bodies through the evaluator and its built-in rules.
  const fixture = JSON.parse(readFileSync(new URL('./fixtures/backend/known-program.json', import.meta.url), 'utf8'));
  const effect = (prefill: ReturnType<typeof suppressionPrefill>) => {
    const { action, conditions, severity_override, priority } = draftToBody(prefill.draft).body!;
    return JSON.parse(JSON.stringify({ action, conditions, severity_override, priority }));
  };

  test.each([
    ['by_name', 'useradd', 'T1083', 'Discovery'],
    ['by_name_setuid', 'sh', 'T1548.001', 'Privilege Escalation'],
  ] as const)('the rule %s is the one the control plane tests', (name, comm, technique_id, tactic) => {
    const [group] = groupIncidents([incident({ comm, technique_id, tactic })], { fallbackHost: host });
    expect(effect(suppressionPrefill(group))).toEqual(fixture[name]);
  });

  const grouped = (...incidents: HostIncident[]) => groupIncidents(incidents, { fallbackHost: host })[0]!;
  const atPath = (comm: string, exe_path: string, over: Partial<HostIncident> = {}) =>
    incident({ comm, technique_id: 'T1083', tactic: 'Discovery', exe_path, exe_on_host: true, ...over });

  test.each(fixture.by_path as Array<{ comm: string; path: string; technique_id: string; tactic: string; rule: unknown }>)(
    'the rule for $path is the one the control plane tests',
    ({ comm, path, technique_id, tactic, rule }) => {
      expect(effect(suppressionPrefill(grouped(atPath(comm, path, { technique_id, tactic }))))).toEqual(rule);
    },
  );

  test('a tool in a shared folder, an interpreter, a shell and a server are not one program', () => {
    expect(fixture.program_names.length).toBeGreaterThan(0);
    for (const name of fixture.program_names) expect([name, isOneProgram(`/opt/app/bin/${name}`)]).toEqual([name, false]);
    for (const dir of ['/bin', '/sbin', '/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin', '/snap/bin', '/usr/lib/cargo/bin', '/usr/lib/cargo/bin/coreutils']) {
      expect([dir, isOneProgram(`${dir}/agent`)]).toEqual([dir, false]);
    }
  });

  test.each([
    ['versioned interpreters', 'python3.12 python3.13t python-3.9 pypy3 pypy3.10 perl5.36-x86_64-linux-gnu ruby3.1 lua5.3 luajit-2.1.0-beta3 node18 nodejs java tclsh8.6 wish8.6 ksh93 gawk awk R Rscript mono-sgen beam.smp dotnet'],
    ['shells', 'fish tcsh csh ash mksh rbash'],
    ['PHP, web and application servers', 'php8.3 php8.3-fpm php-fpm8.4 php-fpm8.3-zts php-cgi8.3 lsphp lsphp81 phpdbg frankenphp openlitespeed lshttpd litespeed openresty nginx-debug unitd uwsgi haproxy envoy'],
    ['database servers', 'postgres mysqld mariadbd redis-server'],
    ['many programs in one file, and emulators', 'busybox busybox.static busybox-x86_64 toybox coreutils qemu-x86_64-static wine64'],
    ['tools that start other programs', 'sudo su doas pkexec runuser setpriv capsh chroot nsenter unshare env systemd systemd-run runc apt apt-get dpkg rpm dnf apk git make go'],
    ['loaders', 'ld-linux-x86-64.so.2 ld-linux-aarch64.so.1 ld-linux-armhf.so.3 ld-linux.so.2 ld-musl-x86_64.so.1 ld-2.31.so ld-2.28.so ld64.so.1 ld64.so.2 ld.so.1 libc.so libc.musl-x86_64.so.1'],
  ])('%s are not one program', (_, names) => {
    for (const name of names.split(' ')) expect([name, isOneProgram(`/opt/app/bin/${name}`)]).toEqual([name, false]);
  });

  test('a program at its own path is one program, a part of a name is not enough', () => {
    for (const path of [
      '/usr/libexec/platform-python3.6/agent', '/usr/lib/agent/agent', '/opt/shield/shd', '/usr/local/qcloud/YunJing/YDEyes/YDService', '/opt/x/node_exporter',
      '/usr/lib/systemd/systemd-journald', '/usr/libexec/sshd-session', '/opt/x/shd2', '/opt/x/gitlab-runner', '/opt/x/python-agent', '/opt/x/ldap-agent', '/opt/x/docker-proxy',
    ]) {
      expect([path, isOneProgram(path)]).toEqual([path, true]);
    }
    expect(isOneProgram('/usr/libexec/platform-python3.6')).toBe(false);
  });

  test('a rule by path says what it matches and what stays reported', () => {
    const one = suppressionPrefill(grouped(atPath('agent', '/opt/vendor/agent')));
    expect(one.context).toContain('Matched by name and program path, so a program elsewhere with the same name is still reported.');
    expect(one.context).toContain('The rule runs before the built-in rules and holds while the program runs as root.');
    expect(one.context).toContain('Access to password files is still reported.');
    expect(one.context).toContain('every other file this program reads on this host');
    expect(one.context).not.toContain('keep their severity');
    expect(one.context).toContain(CHAIN_NOTE);
    expect(one.draft.description).toContain('of this program at /opt/vendor/agent to low severity as they arrive; writes and password files are still reported.');

    const shared = suppressionPrefill(grouped(atPath('cat', '/usr/bin/cat')));
    expect(shared.context).toContain('Other programs or scripts run through this program too. Access to password files is still reported.');
    expect(shared.context).toContain('keep their severity');
    expect(shared.context).not.toContain('runs before the built-in rules');
    expect(shared.draft.description).toContain('writes and password files are still reported');
  });

  test('keeps the rule by name unless every incident it is made from has a path confirmed on the host', () => {
    const cases = [
      [atPath('agent', '/opt/a/agent'), incident({ comm: 'agent', technique_id: 'T1083', tactic: 'Discovery' })],
      [atPath('agent', '/opt/a/agent', { exe_on_host: false })],
      // A list is typed with commas.
      [atPath('agent', '/opt/a,b/agent'), atPath('agent', '/opt/c/agent')],
    ];
    for (const incidents of cases) {
      const prefill = suppressionPrefill(grouped(...incidents));
      expect(prefill.draft.conditions.map((c) => c.field)).toEqual(['comm', 'event_name', 'flags', 'filename']);
      expect(prefill.draft.priority).toBe(100);
      expect(prefill.context).toContain('recognised by its name only');
    }
    // One path with a comma is a value of its own.
    expect(suppressionPrefill(grouped(atPath('agent', '/opt/a,b/agent'))).draft.conditions[1]).toEqual({ field: 'exe_path', op: 'eq', value: '/opt/a,b/agent' });
  });

  test('takes every confirmed path of the group, and runs first only when each is one program', () => {
    const two = suppressionPrefill(grouped(atPath('agent', '/opt/b/agent'), atPath('agent', '/opt/a/agent')));
    expect(two.draft.conditions[1]).toEqual({ field: 'exe_path', op: 'in', value: '/opt/a/agent, /opt/b/agent' });
    expect(two.draft.priority).toBe(1);
    expect(draftToBody(two.draft).error).toBeUndefined();
    const three = suppressionPrefill(grouped(atPath('agent', '/opt/a/agent'), atPath('agent', '/opt/b/agent'), atPath('agent', '/opt/c/agent')));
    expect(three.draft.priority).toBe(100);
    expect(draftToBody(three.draft).error).toBeUndefined();
    const mixed = suppressionPrefill(grouped(atPath('agent', '/opt/a/agent'), atPath('agent', '/usr/bin/agent')));
    expect(mixed.draft.priority).toBe(100);
    expect(mixed.draft.conditions.map((c) => c.field)).toContain('filename');
  });

  test('a chain incident without a path does not take the path out of the rule', () => {
    const chain = incident({ comm: 'agent', technique_id: 'T1611', tactic: 'Discovery', sample_description: 'mount [correlation:Container_Escape]' });
    expect(suppressionPrefill(grouped(atPath('agent', '/opt/a/agent'), chain)).draft.conditions[1]).toEqual({ field: 'exe_path', op: 'eq', value: '/opt/a/agent' });
  });

  test('without an event name a rule by path runs after the built-in rules', () => {
    const prefill = suppressionPrefill(grouped(atPath('agent', '/opt/a/agent', { technique_id: '', tactic: '' })));
    expect(prefill.draft.priority).toBe(100);
    expect(prefill.draft.conditions.map((c) => c.field)).toEqual(['comm', 'exe_path', 'event_name', 'filename']);
    expect(prefill.context).toContain('Access to password files is still reported.');
    expect(prefill.context).not.toContain('Other programs or scripts');
  });

  test('a rule that drops events does not stay ahead of the built-in rules', () => {
    expect(priorityForAction({ tags: 'triage-exception', priority: 1 }, 'suppress')).toBe(100);
    expect(priorityForAction({ tags: 'triage-exception', priority: 99 }, 'suppress')).toBe(100);
    expect(priorityForAction({ tags: 'triage-exception', priority: 300 }, 'suppress')).toBe(300);
    expect(priorityForAction({ tags: 'triage-exception', priority: 1 }, 'downgrade')).toBe(1);
    expect(priorityForAction({ tags: '', priority: 1 }, 'suppress')).toBe(1);
    // A Tag rule starts behind the built-in rules; one that runs before them, or a Downgrade, says what it costs.
    expect(priorityForAction({ tags: '', priority: 1 }, 'tag')).toBe(100);
    expect(priorityForAction({ tags: '', priority: 300 }, 'tag')).toBe(300);
    for (const action of ['tag', 'downgrade'] as const) {
      expect(builtinShadowWarning({ action, priority: 99 })).toContain('not read any more');
      expect(builtinShadowWarning({ action, priority: 100 })).toBe('');
    }
    expect(builtinShadowWarning({ action: 'escalate', priority: 10 })).toBe('');
  });

  describe('an exception below priority 100', () => {
    const comm = { field: 'comm', op: 'eq', value: 'agent' };
    const path = { field: 'exe_path', op: 'eq', value: '/opt/vendor/agent' };
    const root = { field: 'uid', op: 'eq', value: '0' };
    const files = { field: 'filename', op: 'not_in', value: '/etc/shadow, /etc/gshadow, /etc/master.passwd' };
    const save = (over: object) =>
      draftToBody({ ...emptyRuleDraft(), name: 'known', action: 'downgrade', severity_override: 1, tags: 'triage-exception', priority: 1, conditions: [comm, path, root, files], ...over });
    // With the tag and without it: a rule that drops or lowers events is an exception either way.
    const tags = ['triage-exception', ''];

    test.each([1, 5, 6, 10, 32, 33, 80, 82, 99])('at priority %i is saved only with all of it', (priority) => {
      for (const tag of tags) {
        expect(save({ priority, tags: tag }).error).toBeUndefined();
        expect(save({ priority, tags: tag, conditions: [comm] }).error).toContain('can run before the built-in rules');
      }
    });

    test.each([
      ['no path', [comm, root, files], 'Name the path'],
      ['a path that only contains', [comm, { ...path, op: 'contains' }, root, files], 'Name the path'],
      ['a path that is left out', [comm, { ...path, op: 'neq' }, root, files], 'Name the path'],
      ['an interpreter', [comm, { ...path, value: '/usr/libexec/platform-python3.6' }, root, files], 'Name the path'],
      ['an interpreter beside a program', [comm, { ...path, op: 'in', value: '/opt/a/agent, /usr/bin/python3' }, root, files], 'Name the path'],
      ['three paths', [comm, { ...path, op: 'in', value: '/opt/a/agent, /opt/b/agent, /opt/c/agent' }, root, files], 'Name the path'],
      ['no user ID', [comm, path, files], 'User ID equals 0'],
      ['another user', [comm, path, { ...root, value: '1000' }, files], 'User ID equals 0'],
      ['any user but root', [comm, path, { ...root, op: 'neq' }, files], 'User ID equals 0'],
      ['password files', [comm, path, root], 'File path is none of /etc/shadow, /etc/gshadow, /etc/master.passwd'],
      ['one password file short', [comm, path, root, { ...files, value: '/etc/shadow, /etc/gshadow' }], 'File path is none of'],
    ])('with %s is refused', (_, conditions, said) => {
      for (const tag of tags) expect(save({ conditions, tags: tag }).error).toContain(said);
    });

    test('cannot drop events, whatever its tag says', () => {
      for (const tag of tags) expect(save({ action: 'suppress', severity_override: null, tags: tag }).error).toContain('cannot use Suppress');
    });

    test('two programs are saved, and a path written twice counts once', () => {
      expect(save({ conditions: [comm, { ...path, op: 'in', value: '/opt/a/agent, /opt/b/agent' }, root, files] }).error).toBeUndefined();
      const twice = save({ conditions: [comm, { ...path, op: 'in', value: '/opt/a/agent, /opt/a/agent, /opt/b/agent' }, root, files] });
      expect(twice.body?.conditions[1].value).toEqual(['/opt/a/agent', '/opt/b/agent']);
    });

    test('a rule that raises or tags events is not an exception without the tag', () => {
      expect(save({ action: 'escalate', severity_override: 4, tags: '', conditions: [comm] }).error).toBeUndefined();
      expect(save({ action: 'tag', severity_override: null, tags: '', conditions: [comm] }).error).toBeUndefined();
      expect(save({ action: 'tag', severity_override: null, conditions: [comm] }).error).toContain('can run before the built-in rules');
    });

    test('a stored rule is saved again while its effect stays as it was', () => {
      const stored = {
        id: 'r1', host_id: 'h1', name: 'backup', description: '', enabled: true, action: 'suppress', priority: 20, severity_override: null, tags: [],
        conditions: [{ field: 'comm', op: 'eq', value: 'backup' }],
      } as unknown as DetectionRule;
      const again = (over: object) => draftToBody({ ...draftFromRule(stored), ...over }, stored);
      expect(again({}).body).toMatchObject({ action: 'suppress', priority: 20 });
      expect(again({ name: 'nightly backup', description: 'why', enabled: false, tags: 'ops' }).error).toBeUndefined();
      expect(draftToBody(draftFromRule(stored)).error).toContain('cannot use Suppress');
      for (const change of [{ priority: 5 }, { action: 'downgrade', severity_override: 1 }, { conditions: [{ field: 'comm', op: 'eq', value: 'other' }] }, { tags: 'triage-exception' }]) {
        expect(again(change).error).toContain('can run before the built-in rules');
      }
    });

    test('from priority 100 a known program still keeps password files reported', () => {
      expect(save({ priority: 100, conditions: [comm, files] }).error).toBeUndefined();
      expect(save({ priority: 100, conditions: [comm, path] }).error).toContain('keeps access to password files reported');
      expect(save({ priority: 100, action: 'suppress', severity_override: null, conditions: [comm] }).error).toContain('keeps access to password files reported');
      expect(save({ priority: 100, action: 'suppress', severity_override: null, conditions: [comm, files] }).error).toBeUndefined();
      expect(save({ priority: 101, tags: '', conditions: [comm] }).error).toBeUndefined();
    });
  });

  test('a path that is not confirmed is named before a rule by name is saved', () => {
    const warned = suppressionPrefill(grouped(atPath('agent', '/opt/a/agent'), atPath('agent', '/tmp/agent', { exe_on_host: false })));
    expect(warned.draft.conditions.map((c) => c.field)).not.toContain('exe_path');
    expect(warned.warning).toBe('Not confirmed on the host: “/tmp/agent”. The rule matches the process name only, so it also covers the program at that path.');
    const many = suppressionPrefill(grouped(...[1, 2, 3, 4].map((n) => atPath('agent', `/tmp/${n}/agent`, { exe_on_host: false }))));
    expect(many.warning).toContain('“/tmp/1/agent”, “/tmp/2/agent”, “/tmp/3/agent” and 1 more.');
    expect(many.warning).toContain('at those paths.');
    expect(suppressionPrefill(grouped(atPath('agent', '/opt/a/agent'))).warning).toBeUndefined();
  });

  test('the editor knows the true/false and result fields of a stored rule', () => {
    const stored = { id: 'r', name: 'v', enabled: true, action: 'tag', priority: 50, tags: [], conditions: [
      { field: 'exe_verified', op: 'eq', value: true },
      { field: 'ret_val', op: 'gte', value: 0 },
    ] };
    const built = draftToBody(draftFromRule(stored as never));
    expect(built.conditionErrors).toEqual({});
    expect(built.body?.conditions).toEqual(stored.conditions as never);
    expect(opsForField('exe_verified').map((o) => o.value)).toEqual(['eq', 'neq']);
    expect(opsForField('ret_val').map((o) => o.value)).toContain('gte');
    for (const field of ['exe_verified', 'ret_val']) expect(DETECTION_FIELDS.map((f) => f.value)).toContain(field);
  });

  test('a long path is cut in the middle and keeps its end', () => {
    expect(middleCut('/usr/bin/agent')).toBe('/usr/bin/agent');
    const cut = middleCut('/usr/local/qcloud/YunJing/YDEyes/YDService');
    expect(Array.from(cut)).toHaveLength(32);
    expect(cut.startsWith('/usr/local')).toBe(true);
    expect(cut.endsWith('…ng/YDEyes/YDService')).toBe(true);
    // No character is split in two.
    expect(middleCut('/\u{1F642}'.repeat(40))).not.toMatch(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/);
  });

  test('a rule for file opens says what it lowers and that writes are not', () => {
    const [group] = groupIncidents([incident({ technique_id: 'T1083', tactic: 'Discovery' })], { fallbackHost: host });
    const prefill = suppressionPrefill(group);
    expect(prefill.context).toContain('every other file this program reads on this host, not only the ones in these incidents; writes are still reported');
    expect(prefill.draft.description).toContain('writes and password files are still reported');
  });

  test('the write condition is only ever on a rule for opens alone', () => {
    // flags is a mode, a group or a process ID for other events: beside them the rule covers the opens only.
    const [group] = groupIncidents([incident({ technique_id: 'T1083', tactic: 'Discovery' })], { fallbackHost: host });
    const prefill = suppressionPrefill({ ...group, incidents: [...group.incidents, incident({ technique_id: 'T1071' })] });
    expect(prefill.eventNames).toEqual(['openat']);
    expect(prefill.draft.conditions[1]).toEqual({ field: 'event_name', op: 'in', value: 'openat' });
    expect(prefill.warning).toContain('covers the file opens only, not accept, connect, socket');
    for (const technique_id of ['T1222.002', 'T1489', 'T1059']) {
      const [other] = groupIncidents([incident({ technique_id, tactic: 'x' })], { fallbackHost: host });
      expect(suppressionPrefill(other).draft.conditions.some((c) => c.field === 'flags')).toBe(false);
    }
  });

  test('takes no events from the incidents a chain opened', () => {
    const chain = incident({ technique_id: 'T1611', tactic: 'Privilege Escalation', sample_description: 'mount /dev/sda1 [correlation:Container_Escape]' });
    const [group] = groupIncidents([incident({ technique_id: 'T1548.001', tactic: 'Privilege Escalation' }), chain], { fallbackHost: host });
    const prefill = suppressionPrefill(group);
    expect(prefill.eventNames).toEqual(['setgid', 'setuid']);
    expect(prefill.draft.conditions[1]).toEqual({ field: 'event_name', op: 'in', value: 'setgid, setuid' });
    expect(prefill.warning).toBe('A correlation chain opened some of these incidents. The rule takes no events from them.');
    expect(prefill.context).toContain(CHAIN_NOTE);
  });

  test('opens never share a tactic with another event, so a prefill for opens covers every event of its group', () => {
    const tactic = SERVER_MITRE_BY_EVENT.openat.tactic;
    expect(Object.entries(SERVER_MITRE_BY_EVENT).filter(([, m]) => m.tactic === tactic).map(([name]) => name)).toEqual(['openat']);
  });

  test('the exception from one event runs after the built-in rules', () => {
    const prefill = eventExceptionPrefill({ comm: 'nginx', event_name: 'openat', timestamp: '2026-09-27T09:00:00Z' }, 'h1');
    expect(prefill.hostId).toBe('h1');
    expect(effect(prefill)).toEqual(fixture.explore);
  });

  test('says when a chain is among the incidents, and offers no rule when there is nothing to mark', () => {
    const chain = { technique_id: 'T1059', tactic: 'Execution', sample_description: 'execve /bin/sh [correlation:Web_Shell_Execution_Chain]' };
    const [mixed] = groupIncidents([incident(chain), incident({ technique_id: 'T1059', tactic: 'Execution' })], { fallbackHost: host });
    expect(knownProgramBlocker(mixed)).toBe('');
    expect(suppressionPrefill(mixed).warning).toContain('A correlation chain opened some of these incidents.');
    const [chained] = groupIncidents([incident(chain)], { fallbackHost: host });
    expect(knownProgramBlocker(chained)).toContain('correlation chain');
    const [nameless] = groupIncidents([incident({ comm: '' })], { fallbackHost: host });
    expect(knownProgramBlocker(nameless)).toContain('no process name');
  });

  test('the saved message follows the rule as it was saved', () => {
    const lowered = { action: 'downgrade' as const, enabled: true, severity_override: 1, priority: 1, conditions: [{ field: 'comm', op: 'eq', value: 'sshd' }] };
    expect(savedExceptionText(lowered, 'sshd')).toContain('stay in the activity view at low severity and open no incidents, unless a correlation chain completes or an enforcement policy matches them');
    expect(savedExceptionText(lowered, 'sshd')).not.toContain('still reported');
    const byName = { ...lowered, priority: 100, conditions: fixture.by_name.conditions };
    expect(savedExceptionText(byName, 'useradd')).toContain('unless a built-in rule tags or raises them, a correlation chain completes');
    expect(savedExceptionText(byName, 'useradd')).toContain('Writes to files are still reported. Access to password files is still reported.');
    expect(savedExceptionText({ ...lowered, action: 'suppress' }, 'sshd')).toContain('are dropped');
    expect(savedExceptionText({ ...lowered, severity_override: 3 }, 'sshd')).toContain('does not stop new incidents');
    expect(savedExceptionText({ ...lowered, action: 'tag' }, 'sshd')).toContain('does not stop new incidents');
    expect(savedExceptionText({ ...lowered, enabled: false }, 'sshd')).toContain('disabled');
  });

  test('the link from the saved message narrows the detection rules to known programs', () => {
    const search = runtimeSearch('host=h1', { tab: 'policies', section: 'detection', ruleFilter: 'known' });
    expect(search).toBe('?host=h1&tab=policies&section=detection&rules=known');
    expect(readRuntimeUrl(search).ruleFilter).toBe('known');
    expect(runtimeSearch(search, { ruleFilter: '' })).toBe('?host=h1&tab=policies&section=detection');
  });

  test('an unmapped technique leaves the event name to the operator, and the rule cannot be saved without one', () => {
    const [group] = groupIncidents([incident({ technique_id: '', tactic: '' })], { fallbackHost: host });
    const prefill = suppressionPrefill(group);
    expect(prefill.eventNames).toEqual([]);
    expect(prefill.draft.conditions[1]).toEqual({ field: 'event_name', op: 'in', value: '' });
    expect(prefill.draft.priority).toBe(100);
    expect(prefill.warning).toContain('enter the events to lower before saving');
    const built = draftToBody(prefill.draft);
    expect(built.body).toBeUndefined();
    expect(built.conditionErrors).toEqual({ 1: 'Enter a value.' });
  });

  test('the reverse map follows the server incident mapping exactly', () => {
    for (const [name, mapping] of Object.entries(SERVER_MITRE_BY_EVENT)) {
      expect(eventNamesForTechniques([mapping.technique_id])).toContain(name);
    }
    expect(eventNamesForTechniques(['T9999'])).toEqual([]);
  });
});

describe('behaviour in plain words', () => {
  test('every technique the control plane assigns has a sentence of its own', () => {
    const fallback = behaviourOf('');
    for (const { technique_id } of Object.values(SERVER_MITRE_BY_EVENT)) {
      if (technique_id !== LOST_EVENTS_TECHNIQUE) expect(behaviourOf(technique_id)).not.toBe(fallback);
    }
    expect(behaviourOf('T1041')).toBe(fallback);
  });

  test('a queue row says each behaviour of its incidents once', () => {
    const [group] = groupIncidents(
      [incident({ technique_id: 'T1071' }), incident({ technique_id: 'T1571' }), incident({ agent_id: 'a2', technique_id: 'T1071' })],
      { fallbackHost: host },
    );
    expect(groupBehaviour(group)).toBe('Tried to open network connections or raw sockets; Tried to open a network port');
  });
});

describe('tacticBreakdown', () => {
  test('sums event counts per heuristic tactic, largest first, skipping unmapped', () => {
    expect(tacticBreakdown({ connect: 10, accept: 5, execve: 7, exit: 100, mprotect: 1 })).toEqual([
      ['Command and Control', 15],
      ['Execution', 7],
      ['Defense Evasion', 1],
    ]);
    expect(tacticBreakdown(undefined)).toEqual([]);
  });
});
