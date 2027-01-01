import { afterEach, describe, expect, test } from 'bun:test';
import { updateKillBlocking, type TraceStatus } from '../src/lib/api';
import { tierFor } from '../src/lib/confirm-tiers';
import { correlationSummary, enforcementSummary, killBlockingOff, killBlockingView, lsmUnsureHelp, nextTraceStatus } from '../src/lib/trace-status';
import { killBlocking, killBlockingPolicies } from '../src/lib/components/runtime/policy';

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

// A host that can be switched on, with an agent that reports it is off and nobody having chosen.
const host: TraceStatus = { ...base, lsm_state: 'off', kill_blocking: null, kill_blocking_unavailable: '', lsm_policies: 0, correlation_rules: 0 };
const on: TraceStatus = { ...host, lsm_state: 'active', kill_blocking: true, lsm_policies: 3, lsm_denied: 12 };
const fiveMinutesAgo = () => new Date(Date.now() - 5 * 60_000 - 1000).toISOString();
const WAIT = 'This takes a few seconds. If it does not end, look at Configuration delivery under Capture health.';
const OWNER_ONLY = 'Only a project owner can turn this on. A member can turn it off.';
const owner = (status: TraceStatus) => killBlockingView(status, true, true)!;
const member = (status: TraceStatus) => killBlockingView(status, true, false)!;
const viewer = (status: TraceStatus) => killBlockingView(status, false, false)!;

describe('killBlockingView', () => {
  test('nothing to show until the control plane says whether it can be switched', () => {
    expect(killBlockingView(null, true, true)).toBeNull();
    expect(killBlockingView(base, true, true)).toBeNull();
  });

  test('supported and off', () => {
    const view = {
      checked: false,
      locked: false,
      line: 'Off: Kill policies only kill, after the operation has run.',
      help: 'Turning it on needs no restart. You see first which policies start to block.',
    };
    expect(owner(host)).toEqual(view);
    expect(owner({ ...host, kill_blocking: false })).toEqual(view);
  });

  test('on: the line names who blocks, the help points to the Policies tab', () => {
    expect(owner(on)).toEqual({
      checked: true,
      locked: false,
      line: 'On: 3 Kill policies block before the kill, 12 operations blocked.',
      help: 'The Policies tab shows what each Kill policy does on this host.',
    });
    expect(owner({ ...on, lsm_policies: 1, lsm_denied: 1 }).line).toBe('On: 1 Kill policy blocks before the kill, 1 operation blocked.');
    expect(owner({ ...on, lsm_policies: 0, correlation_rules: 2 }).line).toBe('On: only kill chains use it.');
    expect(owner({ ...on, lsm_policies: 0 }).line).toBe('On: no Kill policy or kill chain uses it yet.');
  });

  test('on, but the kernel list of security modules could not be read', () => {
    for (const kill_blocking of [true, null]) {
      expect(owner({ ...on, lsm_state: 'unverified', kill_blocking })).toMatchObject({
        checked: true,
        locked: false,
        line: 'On: 3 Kill policies block before the kill, 12 operations blocked.',
        help: "WAFio could not read the kernel's list of security modules, so it cannot confirm that the kernel applies the blocking.",
      });
    }
  });

  test('on by the setting on the server, nobody chose', () => {
    expect(owner({ ...on, kill_blocking: null })).toMatchObject({
      checked: true,
      locked: false,
      help: 'Set on the server with `WAFIO_LSM_DENY=1`. Turning it off here wins over that setting.',
    });
  });

  test('being turned on, and off', () => {
    expect(owner({ ...host, kill_blocking: true })).toEqual({ checked: true, locked: false, line: 'Turning on: waiting for the agent.', help: WAIT });
    for (const lsm_state of ['active', 'unverified', 'failed', 'missing_object']) {
      expect(owner({ ...on, lsm_state, kill_blocking: false })).toEqual({
        checked: false,
        locked: false,
        line: 'Turning off: waiting for the agent. Policies may still block.',
        help: WAIT,
      });
    }
  });

  test('on, but the kernel part did not load or its file is missing', () => {
    for (const kill_blocking of [true, null]) {
      expect(owner({ ...host, lsm_state: 'failed', kill_blocking })).toEqual({
        checked: true,
        locked: false,
        line: 'On, but not working: the kernel did not take the blocking, or not its newest policies. Kill policies may only kill.',
        help: 'The agent log has the reason: `journalctl -u wafio-host-agent`. If this stays, turn this off and on.',
      });
      expect(owner({ ...host, lsm_state: 'missing_object', kill_blocking })).toEqual({
        checked: true,
        locked: false,
        line: 'On, but not working: wafio_lsm.o is missing on the server. Kill policies only kill.',
        help: 'Install the host agent again from its bundle, which holds this file.',
      });
    }
    expect(member({ ...host, lsm_state: 'failed' }).help).toEndWith('If this stays, a project owner turns this off and on.');
  });

  test.each([
    ['kernel_lacks_bpf', 'kernel_lacks_bpf', 'Not available yet: this server did not start with BPF-LSM.', 'Blocking is on after the reboot, and you can turn it off here.'],
    ['kernel_unsupported', 'kernel_unsupported', "Not available: this server's kernel has no BPF-LSM.", 'Blocking needs another kernel.'],
    ['host_off', 'off', 'Turned off on the server: it cannot be turned on from here.', 'this page then shows the command.'],
    ['tracing_stopped', '', 'Not available while runtime tracing is stopped.', 'Agent status above says how to start it.'],
  ] as const)('%s: locked off, and locked on with a way off when it was chosen on', (kill_blocking_unavailable, lsm_state, line, help) => {
    const status = { ...host, lsm_state, kill_blocking_unavailable };
    for (const kill_blocking of [null, false]) {
      expect(owner({ ...status, kill_blocking })).toMatchObject({ checked: false, locked: true, line });
    }
    expect(owner(status).help).toEndWith(help);
    expect(member(status).help).toEndWith(help);
    expect(owner({ ...status, kill_blocking: true })).toEqual({ checked: true, locked: false, line: `On here, but not working. ${line}`, help: owner(status).help });
    expect(member({ ...status, kill_blocking: true }).locked).toBe(false);
  });

  test('kernel_lacks_bpf with off stored: after the reboot it is turned on here', () => {
    const status: TraceStatus = { ...host, lsm_state: 'kernel_lacks_bpf', kill_blocking_unavailable: 'kernel_lacks_bpf', kill_blocking: false };
    expect(owner(status).help).toBe(
      'The kernel has it, but it is not in the list used at boot. Run `wafio-host-agent lsm enable` as root on the server, then reboot once. After the reboot, turn it on here.',
    );
    expect(member(status).help).toEndWith('After the reboot, a project owner can turn it on here.');
  });

  test('an agent that is too old: the switch shows the host and is locked', () => {
    const status: TraceStatus = { ...host, kill_blocking_unavailable: 'agent_too_old' };
    const texts = {
      line: "This host's agent is too old to be switched from here.",
      help: 'Update the host agent. Until then use `wafio-host-agent lsm enable` or `lsm disable` on the server.',
    };
    expect(owner(status)).toEqual({ checked: false, locked: true, ...texts });
    expect(owner({ ...status, lsm_state: 'active' })).toEqual({ checked: true, locked: true, ...texts });
    // The choice never reaches such an agent: a host that blocks keeps blocking, whatever is stored.
    expect(owner({ ...status, lsm_state: 'active', kill_blocking: false })).toEqual({ checked: true, locked: true, ...texts });
    expect(owner({ ...status, lsm_state: 'active', kill_blocking: true })).toEqual({ checked: true, locked: true, ...texts });
    expect(owner({ ...status, kill_blocking: true })).toMatchObject({ checked: true, locked: false, line: `On here, but not working. ${texts.line}` });
  });

  test('not connected, chosen or last seen on: it can be turned off', () => {
    const away: TraceStatus = { ...host, kill_blocking_unavailable: 'not_connected', agent_last_seen: fiveMinutesAgo() };
    const view = {
      checked: true,
      locked: false,
      line: 'Not connected. Last known state: on, seen 5 min ago.',
      help: 'You can turn it off now. The agent applies it when it connects again.',
    };
    expect(owner({ ...away, lsm_state: 'active' })).toEqual(view);
    expect(member({ ...away, lsm_state: 'active' })).toEqual(view);
    expect(owner({ ...away, kill_blocking: true })).toEqual(view);
  });

  test('not connected otherwise: locked off', () => {
    const away: TraceStatus = { ...host, kill_blocking_unavailable: 'not_connected', agent_last_seen: fiveMinutesAgo() };
    expect(owner(away)).toEqual({
      checked: false,
      locked: true,
      line: 'Not connected. Last known state: off, seen 5 min ago.',
      help: 'You can turn it on when the host is connected again.',
    });
    expect(member(away)).toMatchObject({ locked: true, help: OWNER_ONLY });
    expect(owner({ ...away, never_reported: true, lsm_state: undefined, agent_last_seen: undefined }).line).toBe('Not connected. The agent has not reported yet.');
    // Turned off while the host was away: it last reported on.
    expect(owner({ ...away, lsm_state: 'active', kill_blocking: false })).toEqual({
      checked: false,
      locked: true,
      line: 'Not connected. Last known state: on, seen 5 min ago.',
      help: 'The agent turns blocking off when it connects again. You can turn it on when the host is connected again.',
    });
  });

  test('a viewer sees the state and cannot change it', () => {
    for (const status of [host, on, { ...host, kill_blocking_unavailable: 'kernel_unsupported' as const }]) {
      expect(viewer(status)).toEqual({ ...owner(status), locked: true, help: 'Requires the member or owner role.' });
    }
  });

  test('a member can turn it off, not on', () => {
    expect(member(host)).toEqual({ ...owner(host), locked: true, help: OWNER_ONLY });
    expect(member({ ...on, kill_blocking: false })).toMatchObject({ checked: false, locked: true, help: OWNER_ONLY });
    expect(member(on)).toEqual(owner(on));
    expect(member({ ...host, kill_blocking: true })).toMatchObject({ checked: true, locked: false });
  });
});

describe('operations the kernel could not check', () => {
  test('counted only while the host blocks and there are some', () => {
    expect(lsmUnsureHelp({ ...blocking, lsm_unsure: 12 })).toStartWith('12 operations could not be checked and were not blocked:');
    expect(lsmUnsureHelp({ ...blocking, lsm_unsure: 1 })).toStartWith('1 operation could not be checked and was not blocked:');
    for (const status of [blocking, { ...blocking, lsm_unsure: 0 }, { ...blocking, lsm_state: 'off', lsm_unsure: 12 }, base, null]) {
      expect(lsmUnsureHelp(status)).toBeNull();
    }
  });
});

describe('the dialog before turning on', () => {
  const policies = [
    { id: 1, name: 'Certificates', action: 'kill', enabled: true },
    { id: 2, name: 'Relative path', action: 'kill', enabled: true },
    { id: 3, name: 'Shells', action: 'alert', enabled: true },
    { id: 4, name: 'Old', action: 'kill', enabled: false },
  ];
  test('lists the enabled Kill policies that block and the ones that only kill', () => {
    expect(killBlockingPolicies(policies, [1, 3, 4])).toEqual({ blocks: ['Certificates'], kills: ['Relative path'], partial: false });
    // Omitted by the agent when it holds no candidate.
    expect(killBlockingPolicies(policies, undefined)).toEqual({ blocks: [], kills: ['Certificates', 'Relative path'], partial: false });
  });
  test('both lists are empty without an enabled Kill policy', () => {
    expect(killBlockingPolicies([], [1])).toEqual({ blocks: [], kills: [], partial: false });
    expect(killBlockingPolicies(policies.slice(2), [3, 4])).toEqual({ blocks: [], kills: [], partial: false });
  });
  test('says when one that blocks matches part of a process name', () => {
    const netcat = { id: 1, name: 'Netcat', action: 'kill', enabled: true, match_comm: 'nc', match_comm_mode: 'word' as const };
    expect(killBlockingPolicies([netcat], [1]).partial).toBe(true);
    expect(killBlockingPolicies([{ ...netcat, match_comm_mode: 'exact' }], [1]).partial).toBe(false);
    // One that only kills does not start to block.
    expect(killBlockingPolicies([netcat], []).partial).toBe(false);
  });
  test('both directions ask once', () => {
    expect(tierFor('enable-kill-blocking')).toBe('simple');
    expect(tierFor('disable-kill-blocking')).toBe('simple');
  });
});

describe('updateKillBlocking', () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => { globalThis.fetch = originalFetch; });
  test('puts the boolean for the agent and keeps the refusal of the control plane', async () => {
    const calls: Array<[string, RequestInit]> = [];
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      calls.push([url, init]);
      return Response.json({ error: "Not available: this server's kernel has no BPF-LSM.", code: 'KILL_BLOCKING_UNAVAILABLE', reason: 'kernel_unsupported' }, { status: 409 });
    }) as unknown as typeof fetch;
    const res = await updateKillBlocking('p1', true, 'g1');
    expect(calls[0][0]).toEndWith('/api/projects/p1/host/trace/kill-blocking?agent_id=g1');
    expect(calls[0][1]).toMatchObject({ method: 'PUT', body: '{"kill_blocking":true}' });
    expect(res.data).toBeUndefined();
    expect(res.error).toMatchObject({ status: 409, code: 'KILL_BLOCKING_UNAVAILABLE', error: "Not available: this server's kernel has no BPF-LSM.", reason: 'kernel_unsupported' });
  });
});

describe('killBlocking', () => {
  const kill = { id: 7, action: 'kill', enabled: true };
  const standardText = { label: 'Blocks, then kills', help: 'The kernel fails the matching operation before it takes effect (BPF-LSM), then the process is killed.' };
  const fullHelp = 'The kernel fails the operations standard coverage matches, links onto a watched path and very long paths before they take effect (BPF-LSM), then the process is killed. The other calls full coverage adds, such as setresuid instead of setuid, are not blocked: the kill follows the call.';
  const partialName = 'Blocking applies only to a process whose name equals a term. Another name the policy matches, such as nc.openbsd for the term nc, is only killed, after the operation.';
  test('a Kill policy the host compiled blocks, then kills', () => {
    expect(killBlocking(kill, blocking)).toEqual(standardText);
    expect(killBlocking({ ...kill, enforcement_coverage: 'standard' }, blocking)).toEqual(standardText);
  });
  test('a Kill policy that opens files and names one also refuses to start it', () => {
    const note = 'It also refuses to start a program whose file the policy names.';
    for (const event_types of [['openat'], []]) {
      expect(killBlocking({ ...kill, event_types, match_filename: '/tmp/' }, blocking)?.help).toBe(`${standardText.help} ${note}`);
    }
    expect(killBlocking({ ...kill, event_types: ['connect'], match_filename: '/tmp/' }, blocking)).toEqual(standardText);
    expect(killBlocking({ ...kill, event_types: ['openat'] }, blocking)).toEqual(standardText);
    expect(killBlocking({ ...kill, id: 8, event_types: ['openat'], match_filename: '/tmp/' }, blocking)?.help).not.toContain(note);
  });
  test('with full coverage links and long paths are blocked, the other added calls are killed after they run', () => {
    const full = { ...kill, enforcement_coverage: 'full' as const };
    const text = { label: 'Blocks or kills', help: fullHelp };
    expect(killBlocking(full, { ...blocking, enforcement_coverage_supported: true })).toEqual(text);
    // Offline agent: support is unknown, the stored choice counts.
    expect(killBlocking(full, { ...blocking, enforcement_coverage_supported: null })).toEqual(text);
    expect(killBlocking(full, { ...blocking, enforcement_coverage_supported: false })).toEqual(standardText);
  });
  // The agent treats a policy with no stored mode as substring.
  test.each(['word', 'substring', undefined] as const)('a process name matched as %p blocks only a name equal to a term', (match_comm_mode) => {
    const policy = { ...kill, match_comm: 'nc', match_comm_mode };
    expect(killBlocking(policy, blocking)).toEqual({ label: 'Blocks or kills', help: `${standardText.help} ${partialName}` });
    expect(killBlocking({ ...policy, enforcement_coverage: 'full' }, blocking)).toEqual({ label: 'Blocks or kills', help: `${fullHelp} ${partialName}` });
    expect(killBlocking({ ...policy, id: 8 }, blocking)?.label).toBe('Kills only');
  });
  test('an exact process name blocks, then kills, and so does a mode without a name', () => {
    expect(killBlocking({ ...kill, match_comm: 'nc', match_comm_mode: 'exact' }, blocking)).toEqual(standardText);
    expect(killBlocking({ ...kill, match_comm: '', match_comm_mode: 'word' }, blocking)).toEqual(standardText);
  });
  test('a Kill policy the kernel cannot match only kills', () => {
    const only = killBlocking({ ...kill, id: 8 }, blocking)!;
    expect(only.label).toBe('Kills only');
    expect(only.help).not.toContain('process name');
  });
  test('where the switch can turn it on, the help points to it instead of a command', () => {
    expect(killBlockingOff(host)).toEndWith('Turn it on in Runtime security, tab Agent.');
    expect(killBlockingOff({ ...host, kill_blocking: false })).toEndWith('Turn it on in Runtime security, tab Agent.');
    for (const status of [{ ...host, kill_blocking: true }, { ...host, kill_blocking_unavailable: 'host_off' as const }]) {
      expect(killBlockingOff(status)).toEndWith('See Runtime security, tab Agent.');
    }
    expect(killBlockingOff(host)).not.toContain('lsm enable');
  });
  test('a kernel that needs a reboot keeps the command', () => {
    const status = { ...base, lsm_state: 'kernel_lacks_bpf' };
    expect(killBlockingOff(status)).toEndWith('Run wafio-host-agent lsm enable as root on the server and reboot to turn Kill blocking on.');
    expect(killBlockingOff({ ...status, kill_blocking: false })).toEndWith('and reboot, then turn Kill blocking on in Runtime security, tab Agent.');
  });
  test.each([
    ['off', 'Runtime security, tab Agent.'],
    ['kernel_lacks_bpf', 'wafio-host-agent lsm enable as root on the server and reboot'],
    ['kernel_unsupported', "This server's kernel has no BPF-LSM"],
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

describe('the status from poll answers and stream frames', () => {
  // What the control plane sends when it could not read the choice: neither field.
  const unread: TraceStatus = { ...base, lsm_state: 'off' };

  test('an answer or a frame without the Kill blocking fields keeps the last ones', () => {
    for (const frame of [false, true]) {
      const next = nextTraceStatus(on, { ...base, lsm_state: 'active', lsm_policies: 2, lsm_denied: 12 }, frame);
      expect(next).toMatchObject({ kill_blocking: true, kill_blocking_unavailable: '', lsm_policies: 2 });
      expect(owner(next).line).toBe('On: 2 Kill policies block before the kill, 12 operations blocked.');
    }
  });

  test('an answer replaces the status, a frame updates it, and a new value wins', () => {
    expect(nextTraceStatus(on, host, false)).toEqual(host);
    expect(nextTraceStatus(on, base, false).lsm_state).toBeUndefined();
    expect(nextTraceStatus(on, base, true).lsm_state).toBe('active');
    expect(nextTraceStatus(on, { ...base, kill_blocking: null, kill_blocking_unavailable: 'host_off' }, true)).toMatchObject({ kill_blocking: null, kill_blocking_unavailable: 'host_off' });
  });

  test('a control plane that never sends them shows no section', () => {
    expect(killBlockingView(nextTraceStatus(null, unread, false), true, true)).toBeNull();
    expect(killBlockingView(nextTraceStatus(unread, unread, false), true, true)).toBeNull();
    expect(killBlockingView(nextTraceStatus(unread, unread, true), true, true)).toBeNull();
  });

  test('tracing stops: the frame carries running false and both fields, and nothing still says it blocks', () => {
    const stopped = nextTraceStatus(
      { ...on, lsm_unsure: 4, policies_total: 4, bundle_status: { trace_config: { status: 'applied' } } } as unknown as TraceStatus,
      { running: false, agent_online: true, kill_blocking: true, kill_blocking_unavailable: 'tracing_stopped' } as TraceStatus,
      true,
    );
    expect(owner(stopped)).toMatchObject({ checked: true, locked: false, line: 'On here, but not working. Not available while runtime tracing is stopped.' });
    expect(lsmUnsureHelp(stopped)).toBeNull();
    expect(enforcementSummary(stopped)).toBe('Detection only');
    expect(stopped.bundle_status).toBeDefined();
    expect(killBlocking({ id: 7, action: 'kill', enabled: true }, stopped)).toBeNull();
    expect(owner({ ...stopped, kill_blocking: null })).toMatchObject({ checked: false, locked: true, line: 'Not available while runtime tracing is stopped.' });
  });

  test('the agent disconnects: "seen" follows agent_last_seen of each frame', () => {
    const gone = (minutes: number) => ({
      agent_online: false,
      kill_blocking: true,
      kill_blocking_unavailable: 'not_connected' as const,
      agent_last_seen: new Date(Date.now() - minutes * 60_000 - 1000).toISOString(),
    });
    const first = nextTraceStatus(on, gone(2) as TraceStatus, true);
    expect(owner(first).line).toBe('Not connected. Last known state: on, seen 2 min ago.');
    expect(owner(nextTraceStatus(first, gone(5) as TraceStatus, true)).line).toBe('Not connected. Last known state: on, seen 5 min ago.');
  });

  // The agent leaves these out while they are empty; lsm_state says the status is the agent's.
  const listed = {
    ...on,
    lsm_policy_ids: [7],
    lsm_candidate_ids: [7],
    kprobe_probes: ['do_filp_open'],
    protected_fork_refused: 2,
    map_sizing: {},
    forward_filter: 'too_large',
    forward_filter_digest: 'ab12',
  } as unknown as TraceStatus;
  const omitted = ['lsm_policy_ids', 'lsm_candidate_ids', 'kprobe_probes', 'protected_fork_refused', 'map_sizing', 'forward_filter', 'forward_filter_digest'] as const;

  test.each([false, true])('a status of an agent that leaves a field out has it empty (frame: %p)', (frame) => {
    const next = nextTraceStatus(listed, { ...base, lsm_state: 'active' }, frame);
    for (const field of omitted) expect(next[field]).toBeUndefined();
    expect(killBlocking({ id: 7, action: 'kill', enabled: true }, next)?.label).toBe('Kills only');
  });

  test('a frame with nothing of the agent keeps them', () => {
    const next = nextTraceStatus(listed, { agent_online: false } as TraceStatus, true);
    for (const field of omitted) expect(next[field]).toEqual(listed[field]);
  });

  test('the page takes both through nextTraceStatus', async () => {
    const page = await Bun.file(new URL('../src/routes/projects/[id]/host/trace/+page.svelte', import.meta.url)).text();
    expect(page).toContain('status = nextTraceStatus(status, res.data, false);');
    expect(page).toContain('status = nextTraceStatus(status, data.trace, true);');
    // The policy list gets that status.
    expect(page.slice(page.indexOf('<PoliciesView')).split('/>')[0]).toContain('{status}');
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
