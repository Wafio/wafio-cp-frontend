// Runtime-security trace status fields for protected processes and the
// kill-candidate priority ring, as GET /host/trace/status
// passes them through from the host agent. Older agents omit them.
import type { TraceStatus } from './api';
import { formatNumber, formatRelative } from './format';

export type PriorityRingState = 'not-reported' | 'inactive' | 'active';

export function priorityRingState(s: TraceStatus | null | undefined): PriorityRingState {
  if (!s || typeof s.priority_ring !== 'boolean') return 'not-reported';
  return s.priority_ring ? 'active' : 'inactive';
}

/** "Active · 12 routed · 0 overflowed · 0 lost", or a state label. */
export function priorityRingSummary(s: TraceStatus | null | undefined): string {
  const state = priorityRingState(s);
  if (state === 'not-reported') return 'Not reported';
  if (state === 'inactive') return 'Unavailable (eBPF object predates the priority ring)';
  return `Active · ${formatNumber(s?.priority_events_routed ?? 0)} routed · ${formatNumber(s?.priority_events_full ?? 0)} overflowed · ${formatNumber(s?.priority_events_lost ?? 0)} lost`;
}

/** Kill candidates lost with both rings full: a userspace kill policy may not have fired. */
export function killCandidatesLost(s: TraceStatus | null | undefined): number {
  const n = s?.priority_events_lost;
  return typeof n === 'number' && Number.isFinite(n) && n > 0 ? n : 0;
}

/** Protected-process summary; "Not reported" for agents without the fields. */
export function protectedSummary(s: TraceStatus | null | undefined): string {
  if (!s || typeof s.protected_kernel_set !== 'boolean') return 'Not reported';
  if (!s.protected_kernel_set) return 'Userspace only (kernel set unavailable)';
  const refused = s.protected_fork_refused ?? 0;
  const base = `Kernel set · ${formatNumber(s.protected_tgids ?? 0)} processes`;
  return refused > 0 ? `${base} · ${formatNumber(refused)} forks not inserted` : base;
}

/** What the agent leaves out of its status while it is empty. */
const OMITTED_WHEN_EMPTY = {
  lsm_policy_ids: undefined,
  lsm_candidate_ids: undefined,
  kprobe_probes: undefined,
  protected_fork_refused: undefined,
  map_sizing: undefined,
  forward_filter: undefined,
  forward_filter_digest: undefined,
};

/** The status after a poll answer, which replaces it, or a stream frame, which updates it. */
export function nextTraceStatus(last: TraceStatus | null, next: TraceStatus, frame: boolean): TraceStatus {
  // lsm_state marks a status the agent wrote: there a field left out is empty, not unchanged.
  if (next.lsm_state !== undefined) next = { ...OMITTED_WHEN_EMPTY, ...next };
  if (frame && next.running !== false) return { ...last, ...next };
  // The control plane leaves both Kill blocking fields out when it could not read the choice.
  const kept = { kill_blocking: last?.kill_blocking, kill_blocking_unavailable: last?.kill_blocking_unavailable };
  if (!frame) return { ...kept, ...next } as TraceStatus;
  // Without tracing nothing the agent said before holds. Only answers carry delivery and ingestion, so those stay.
  return { ...kept, bundle_status: last?.bundle_status, ingestion: last?.ingestion, ...next } as TraceStatus;
}

/** Whether the host blocks with BPF-LSM (Kill fails the operation, then kills). */
export function lsmBlocking(s: TraceStatus | null | undefined): boolean {
  return s?.lsm_state === 'active' || s?.lsm_state === 'unverified';
}

/** The Kill blocking switch: what it shows, whether a click may change it, and its two texts. */
export interface KillBlockingView {
  checked: boolean;
  /** A click would change nothing on the host, or the role does not allow it. The line or the help says which. */
  locked: boolean;
  line: string;
  /** Text under the line, with `code` between backticks. */
  help: string;
}

type Unavailable = Exclude<NonNullable<TraceStatus['kill_blocking_unavailable']>, '' | 'not_connected'>;

const UNAVAILABLE: Record<Unavailable, [line: string, help: string]> = {
  agent_too_old: [
    "This host's agent is too old to be switched from here.",
    'Update the host agent. Until then use `wafio-host-agent lsm enable` or `lsm disable` on the server.',
  ],
  tracing_stopped: ['Not available while runtime tracing is stopped.', 'No Kill policy acts without tracing. Agent status above says how to start it.'],
  kernel_unsupported: [
    "Not available: this server's kernel has no BPF-LSM.",
    'The kernel was built without it or is too old. Kill policies still kill. Blocking needs another kernel.',
  ],
  kernel_lacks_bpf: [
    'Not available yet: this server did not start with BPF-LSM.',
    'The kernel has it, but it is not in the list used at boot. Run `wafio-host-agent lsm enable` as root on the server, then reboot once.',
  ],
  host_off: [
    'Turned off on the server: it cannot be turned on from here.',
    '`WAFIO_LSM_DENY=0` is set in `/etc/wafio/host-agent.env`. To allow it here, delete that line and restart the agent. If `lsm disable` was used, the next reboot also takes BPF-LSM out of the kernel; this page then shows the command.',
  ],
};

const ONLY_OWNER = 'Only a project owner can turn this on. A member can turn it off.';

/** The switch of the Agent tab; null when the control plane does not say. Turning on needs the owner (canManage). */
export function killBlockingView(s: TraceStatus | null | undefined, canConfigure: boolean, canManage: boolean): KillBlockingView | null {
  if (typeof s?.kill_blocking_unavailable !== 'string') return null;
  const view = switchState(s, s.kill_blocking_unavailable, canManage);
  if (!canConfigure) return { ...view, locked: true, help: 'Requires the member or owner role.' };
  // Only where the role alone locks it: elsewhere the help of the state says why.
  if (!canManage && !view.checked && s.kill_blocking_unavailable === '') return { ...view, locked: true, help: ONLY_OWNER };
  return view;
}

function switchState(s: TraceStatus, reason: NonNullable<TraceStatus['kill_blocking_unavailable']>, canManage: boolean): KillBlockingView {
  const choice = s.kill_blocking ?? null;
  // What the host's own report asks for, also when the kernel part did not start.
  const hostOn = lsmBlocking(s) || s.lsm_state === 'failed' || s.lsm_state === 'missing_object';
  const checked = choice ?? hostOn;

  if (reason === 'not_connected') {
    const seen = s.agent_last_seen ? `, seen ${formatRelative(s.agent_last_seen)}` : '';
    const line = s.never_reported
      ? 'Not connected. The agent has not reported yet.'
      : `Not connected. Last known state: ${choice || hostOn ? 'on' : 'off'}${seen}.`;
    if (checked) return { checked, locked: false, line, help: 'You can turn it off now. The agent applies it when it connects again.' };
    const later = canManage ? 'You can turn it on when the host is connected again.' : ONLY_OWNER;
    // Off here while the host last reported on: the choice has not reached it.
    return { checked, locked: true, line, help: hostOn ? `The agent turns blocking off when it connects again. ${later}` : later };
  }

  if (reason) {
    let [line, help] = UNAVAILABLE[reason] ?? [reason, ''];
    if (reason === 'kernel_lacks_bpf') {
      if (choice !== false) help += ' Blocking is on after the reboot, and you can turn it off here.';
      else help += canManage ? ' After the reboot, turn it on here.' : ' After the reboot, a project owner can turn it on here.';
    }
    // An agent that is too old never gets the choice: while its host blocks, the switch shows the host.
    const tooOldAndOn = reason === 'agent_too_old' && hostOn;
    if (choice && !tooOldAndOn) return { checked: true, locked: false, line: `On here, but not working. ${line}`, help };
    return { checked: tooOldAndOn, locked: true, line, help };
  }

  const view = (line: string, help: string) => ({ checked, locked: false, line, help });
  const wait = 'This takes a few seconds. If it does not end, look at Configuration delivery under Capture health.';
  if (choice === true && !hostOn) return view('Turning on: waiting for the agent.', wait);
  if (choice === false && hostOn) return view('Turning off: waiting for the agent. Policies may still block.', wait);
  if (!checked) return view('Off: Kill policies only kill, after the operation has run.', 'Turning it on needs no restart. You see first which policies start to block.');
  if (s.lsm_state === 'failed') {
    const retry = canManage ? 'If this stays, turn this off and on.' : 'If this stays, a project owner turns this off and on.';
    return view('On, but not working: the kernel did not take the blocking, or not its newest policies. Kill policies may only kill.', `The agent log has the reason: \`journalctl -u wafio-host-agent\`. ${retry}`);
  }
  if (s.lsm_state === 'missing_object') {
    return view('On, but not working: wafio_lsm.o is missing on the server. Kill policies only kill.', 'Install the host agent again from its bundle, which holds this file.');
  }
  if (s.lsm_state === 'unverified') {
    return view(blockingLine(s), "WAFio could not read the kernel's list of security modules, so it cannot confirm that the kernel applies the blocking.");
  }
  return view(
    blockingLine(s),
    choice === null
      ? 'Set on the server with `WAFIO_LSM_DENY=1`. Turning it off here wins over that setting.'
      : 'The Policies tab shows what each Kill policy does on this host.',
  );
}

function blockingLine(s: TraceStatus): string {
  const n = count(s.lsm_policies);
  // Kill chains block their own last steps; Correlation kills counts those.
  if (n === 0) return count(s.correlation_rules) > 0 ? 'On: only kill chains use it.' : 'On: no Kill policy or kill chain uses it yet.';
  const denied = count(s.lsm_denied);
  return `On: ${formatNumber(n)} Kill ${n === 1 ? 'policy blocks' : 'policies block'} before the kill, ${formatNumber(denied)} ${denied === 1 ? 'operation' : 'operations'} blocked.`;
}

/** Operations the kernel could not check, so did not block; null when there are none or the host does not block. */
export function lsmUnsureHelp(s: TraceStatus | null | undefined): string | null {
  const n = count(s?.lsm_unsure);
  if (!lsmBlocking(s) || n === 0) return null;
  const what = n === 1 ? 'operation could not be checked and was' : 'operations could not be checked and were';
  return `${formatNumber(n)} ${what} not blocked: the kernel could not test a condition, such as a path more than 32 directories deep. The kill still follows where the policy matches.`;
}

/** Why a Kill policy does not block on this host; null while it blocks, the trace is stopped or the agent does not say. */
export function killBlockingOff(s: TraceStatus | null | undefined): string | null {
  if (!s?.running) return null;
  const kills = 'so the process is killed but the operation is not blocked.';
  switch (s.lsm_state) {
    case 'off':
      // The switch can turn it on only where nothing stands in the way and it is not on there already.
      return `Kill blocking is off on this host, ${kills} ${s.kill_blocking_unavailable === '' && !s.kill_blocking ? 'Turn it on in' : 'See'} Runtime security, tab Agent.`;
    case 'kernel_lacks_bpf':
      return `This server did not start with BPF-LSM, ${kills} Run wafio-host-agent lsm enable as root on the server and reboot${s.kill_blocking === false ? ', then turn Kill blocking on in Runtime security, tab Agent' : ' to turn Kill blocking on'}.`;
    case 'kernel_unsupported':
      return `This server's kernel has no BPF-LSM, ${kills}`;
    case 'missing_object':
    case 'failed':
      return `Kill blocking did not start on this host (see the agent log), ${kills}`;
    default:
      return null;
  }
}

/** The policy engine: Kill and Alert policies, and the kill chains it runs; `loaded` says "policies loaded". */
export function enforcementSummary(s: TraceStatus, loaded = false): string {
  if (!s.enforcement) return 'Detection only';
  const n = count(s.policies_total);
  const chains = count(s.correlation_rules);
  const policies = `Enforcing · ${formatNumber(n)} ${n === 1 ? 'policy' : 'policies'}${loaded ? ' loaded' : ''}`;
  return chains > 0 ? `${policies} · ${formatNumber(chains)} kill ${chains === 1 ? 'chain' : 'chains'}` : policies;
}

/** Kill chains on this host; "Not reported" for agents without the field. */
export function correlationSummary(s: TraceStatus | null | undefined): string {
  if (!s || typeof s.correlation_rules !== 'number') return 'Not reported';
  if (s.correlation_rules === 0) return 'No chain set to kill';
  const n = s.correlation_rules;
  const killed = s.correlation_kills ?? 0;
  const blocked = s.lsm_denied_armed ?? 0;
  return `${formatNumber(n)} ${n === 1 ? 'chain kills' : 'chains kill'} · ${formatNumber(killed)} ${killed === 1 ? 'process' : 'processes'} killed · ${formatNumber(blocked)} last ${blocked === 1 ? 'step' : 'steps'} blocked`;
}

function count(n: number | null | undefined): number {
  return typeof n === 'number' && Number.isFinite(n) && n > 0 ? n : 0;
}

/** "the last hour", "the last 2 hours", "the last 30 minutes". */
function windowLabel(sec: number): string {
  if (sec % 3600 === 0) return sec === 3600 ? 'the last hour' : `the last ${sec / 3600} hours`;
  const min = Math.max(1, Math.round(sec / 60));
  return min === 1 ? 'the last minute' : `the last ${min} minutes`;
}

export interface TraceLossNotice {
  tone: 'warning' | 'info';
  title: string;
  detail: string;
}

/**
 * The Runtime security loss notice. Agents that report recent loss: a warning when
 * process, security, MEDIUM+ or enforced events, or accesses of sensitive files, were lost in the
 * window, a note when only noise (other file/network events below MEDIUM) was dropped, nothing once the window is clean, a one-off
 * burst no longer marks the host incomplete until the agent restarts. Older agents: every loss
 * since the agent started, as before.
 */
export function traceLossNotice(s: TraceStatus | null | undefined): TraceLossNotice | null {
  if (!s) return null;
  if (typeof s.loss_window_sec === 'number' && s.loss_window_sec > 0) {
    const window = windowLabel(s.loss_window_sec);
    const significant = count(s.recent_lost_significant);
    const watched = count(s.recent_lost_watched);
    const noise = count(s.recent_lost_noise);
    if (significant > 0 || watched > 0) {
      const parts = [
        significant > 0 ? `${formatNumber(significant)} process, security, medium or higher, or enforced` : '',
        watched > 0 ? `${formatNumber(watched)} accesses of sensitive files below medium` : '',
      ].filter(Boolean);
      return {
        tone: 'warning',
        title: 'Incomplete runtime visibility',
        detail: `${formatNumber(significant + watched + noise)} events lost in ${window}, including ${parts.join(' and ')}. Missing activity is not shown.`,
      };
    }
    if (noise > 0) {
      return {
        tone: 'info',
        title: 'Low-severity events dropped',
        detail: `${formatNumber(noise)} file or network events below medium were dropped in ${window} while the agent caught up. Process, security, medium and higher, enforced events and accesses of sensitive files were kept.`,
      };
    }
    return null;
  }
  if (s.kernel_events_dropped == null || s.queue_dropped == null) return null;
  const total = s.kernel_events_dropped + s.queue_dropped;
  return total > 0
    ? { tone: 'warning', title: 'Incomplete runtime visibility', detail: `${formatNumber(total)} events lost since the agent started. Missing activity is not shown.` }
    : null;
}

function classes(significant: number | undefined, watched: number | undefined): string {
  return `${formatNumber(count(significant))} significant, ${formatNumber(count(watched))} sensitive-file`;
}

/**
 * Loss since the agent started, by place: "kernel 0 · send queue 4,594 (0 significant, 0 sensitive-file) ·
 * unconfirmed batches 0 (0 significant, 0 sensitive-file)"; older agents: the total; null when not reported.
 */
export function traceLossBreakdown(s: TraceStatus | null | undefined): string | null {
  if (!s || s.kernel_events_dropped == null || s.queue_dropped == null) return null;
  if (typeof s.loss_window_sec !== 'number') return formatNumber(s.kernel_events_dropped + s.queue_dropped);
  const delivery = count(s.delivery_lost_noise) + count(s.delivery_lost_watched) + count(s.delivery_lost_significant);
  return [
    `kernel ${formatNumber(s.kernel_events_dropped)}`,
    `send queue ${formatNumber(s.queue_dropped)} (${classes(s.queue_dropped_significant, s.queue_dropped_watched)})`,
    `unconfirmed batches ${formatNumber(delivery)} (${classes(s.delivery_lost_significant, s.delivery_lost_watched)})`,
  ].join(' · ');
}
