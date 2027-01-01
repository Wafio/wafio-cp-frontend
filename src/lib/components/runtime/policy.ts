/**
 * Runtime enforcement policies (trace policies) and trace configuration:
 * editor defaults, the match preview, confirmation tiers.
 */
import type { CommMatchMode, EnforcementPolicy, TraceConfig, TraceEvent, TraceStatus } from '#lib/api.js';
import { killBlockingOff, lsmBlocking } from '#lib/trace-status.js';
import { strictestTier, tierFor, tierForPolicySave, type ConfirmTier } from '../../confirm-tiers';
import { matchTerms, policyHasNarrowingMatch } from '../../policyTemplates';
import { severityRank } from '../../tone';
import { PASSWORD_FILES } from './detection';
import { mitreForEvent } from './mitre';

export type PolicyAction = 'simulate' | 'monitor' | 'alert' | 'kill';

export const POLICY_ACTIONS: ReadonlyArray<{ value: PolicyAction; label: string; help: string }> = [
  { value: 'simulate', label: 'Simulate', help: 'Dry run: records what would have been killed; no process is touched. Start here.' },
  { value: 'monitor', label: 'Monitor', help: 'Observe only; no alert and no action.' },
  { value: 'alert', label: 'Alert', help: 'Flag matching events for review; no process is touched.' },
  { value: 'kill', label: 'Kill', help: 'Send SIGKILL to the matching process. PID 1, the agent and verified host daemons (sshd, systemd, containerd, dockerd, kubelet) are exempt.' },
];

export const ENFORCING_ACTIONS: readonly string[] = ['kill'];

/**
 * False only for Block, which is removed (a policy stored by an older control plane). Other
 * spellings the control plane keeps (KILL, dryrun, shadow, empty) stay valid: the agent parses them.
 */
export function isPolicyAction(action: string | null | undefined): boolean {
  return (action ?? '').trim().toLowerCase() !== 'block';
}

export function isEnforcingAction(action: string | null | undefined): boolean {
  return ENFORCING_ACTIONS.includes(action ?? '');
}

export const MIN_SEVERITY_CHOICES = [
  { value: 'info', label: 'Info (all events)' },
  { value: 'low', label: 'Low' },
  { value: 'medium', label: 'Medium' },
  { value: 'high', label: 'High' },
  { value: 'critical', label: 'Critical only' },
] as const;

export const COVERAGE_CHOICES: Array<{ value: 'standard' | 'full'; label: string; description: string }> = [
  { value: 'standard', label: 'Standard', description: 'Matches only the calls the event type names, such as setuid.' },
  { value: 'full', label: 'Full', description: 'Also matches the same action done another way, such as setresuid instead of setuid, a link instead of a rename, or a file moved onto a watched path. It also matches a file reached through a link, and the log entry names both paths. With Kill blocking on, it also refuses links and very long paths.' },
];

/** Full coverage records calls PHP, Java and .NET make in normal work under these event types. */
export function expectsNormalWorkAlerts(draft: Pick<PolicyDraft, 'enforcement_coverage' | 'event_types'>): boolean {
  // No event type selected means every type.
  return draft.enforcement_coverage === 'full' && (!draft.event_types.length || draft.event_types.some((type) => type === 'mprotect' || type === 'dup3'));
}

/** Process-name match modes for the editor. */
export const COMM_MATCH_MODES: ReadonlyArray<{ value: CommMatchMode; label: string; help: string }> = [
  { value: 'word', label: 'Whole word', help: 'Case-insensitive; the term must be delimited by a non-letter, so nc matches nc.openbsd but not runc, and python matches python3.' },
  { value: 'exact', label: 'Exact name', help: 'Case-insensitive; the whole process name must equal the term.' },
  { value: 'substring', label: 'Contains', help: 'Case-insensitive substring, as policies saved before the mode existed: nc also matches runc and rsync.' },
];

export type PolicyDraft = Partial<EnforcementPolicy> & {
  name: string;
  description: string;
  enabled: boolean;
  event_types: string[];
  min_severity: string;
  match_comm: string;
  match_comm_mode: CommMatchMode;
  match_filename: string;
  match_uid: number | null;
  match_dest_port: string;
  action: string;
  kernel_enforce: boolean;
};

/** A new policy: Simulate, so the first save never touches a process. */
export function defaultPolicyDraft(prefill: Partial<PolicyDraft> = {}): PolicyDraft {
  return {
    name: '',
    description: '',
    enabled: true,
    event_types: [],
    min_severity: 'info',
    match_comm: '',
    match_comm_mode: 'word',
    match_filename: '',
    match_uid: null,
    match_dest_port: '',
    match_dest_ip: '',
    action: 'simulate',
    kernel_enforce: false,
    enforcement_coverage: 'full',
    mitre_technique_id: '',
    mitre_tactic: '',
    ...prefill,
  };
}

export function draftFromPolicy(policy: EnforcementPolicy): PolicyDraft {
  return {
    ...policy,
    description: policy.description ?? '',
    event_types: [...(policy.event_types ?? [])],
    min_severity: policy.min_severity || 'info',
    match_comm: policy.match_comm ?? '',
    // Saved before the field existed: substring, as the agent applies it.
    match_comm_mode: policy.match_comm_mode ?? 'substring',
    match_filename: policy.match_filename ?? '',
    match_uid: policy.match_uid ?? null,
    match_dest_port: policy.match_dest_port ?? '',
    match_dest_ip: policy.match_dest_ip ?? '',
    kernel_enforce: Boolean(policy.kernel_enforce),
    // Never a new value on an existing policy: saving another field keeps what is stored.
    enforcement_coverage: policy.enforcement_coverage ?? 'standard',
    mitre_technique_id: policy.mitre_technique_id ?? '',
    mitre_tactic: policy.mitre_tactic ?? '',
  };
}

/** The key is in every answer of a control plane that stores coverage, null with the agent offline. */
export function showsCoverage(status: TraceStatus | null | undefined, policy: EnforcementPolicy | null | undefined): boolean {
  return status?.enforcement_coverage_supported !== undefined || policy?.enforcement_coverage !== undefined;
}

/** What the editor sends. A choice that was not shown is left out, so the server keeps what it has. */
export function policySaveBody(draft: PolicyDraft, coverageShown: boolean): Partial<EnforcementPolicy> {
  const body: Partial<EnforcementPolicy> = { ...draft, name: draft.name.trim() };
  if (!coverageShown) delete body.enforcement_coverage;
  // The typed confirmation is the operator's acknowledgement of a kill
  // policy that matches every process of its event types (server guard).
  if (needsKillAcknowledgement(draft)) body.kill_acknowledged = true;
  return body;
}

/** What the status switch sends: the stored policy, nothing changed but the status. */
export function policyToggleBody(policy: EnforcementPolicy, enabled: boolean): Partial<EnforcementPolicy> {
  const body: Partial<EnforcementPolicy> = { ...policy, enabled };
  if (enabled && needsKillAcknowledgement(draftFromPolicy(policy))) body.kill_acknowledged = true;
  return body;
}

/** For the Kill confirmations. */
export const FULL_COVERAGE_KILL_NOTE = 'Full coverage also kills for the same action done another way, such as setresuid instead of setuid or a link instead of a rename.';

/** A policy prefilled from an observed event, in Simulate (MITRE suggested from the event name). */
export function draftFromEvent(event: Pick<TraceEvent, 'event_name' | 'comm'>): PolicyDraft {
  const mitre = mitreForEvent(event.event_name);
  return defaultPolicyDraft({
    name: `${event.comm || 'process'} ${event.event_name}`.trim(),
    event_types: event.event_name ? [event.event_name] : [],
    match_comm: event.comm ?? '',
    mitre_technique_id: mitre?.technique_id ?? '',
    mitre_tactic: mitre?.tactic ?? '',
  });
}

function basename(path: string): string {
  const parts = path.split('/');
  return parts[parts.length - 1] || path;
}

/** TASK_COMM_LEN - 1: the kernel keeps 15 bytes of a process name. */
const COMM_MAX = 15;

const isLetter = (c: string | undefined) => c !== undefined && /^[A-Za-z]$/.test(c);

/** term occurs in name with a non-letter (or the edge) on both sides. */
function containsWord(name: string, term: string): boolean {
  for (let from = name.indexOf(term); from >= 0; from = name.indexOf(term, from + 1)) {
    if (!isLetter(name[from - 1]) && !isLetter(name[from + term.length])) return true;
  }
  return false;
}

/** Mirrors commTermMatches in internal/ebpf/trace_policy_comm.go (term and name lower-cased). */
export function commTermMatches(mode: CommMatchMode, term: string, name: string): boolean {
  if (mode === 'exact') return name === term || (term.length > COMM_MAX && name === term.slice(0, COMM_MAX));
  if (mode === 'word') return containsWord(name, term);
  return name.includes(term);
}

/**
 * Mirrors PolicyEngine.matchPolicy (internal/ebpf/trace_policy.go) for the
 * editor preview: event type (any listed, case-insensitive), minimum
 * severity, comm terms under match_comm_mode (execve also matches the
 * executed file's basename), filename substring terms, exact uid,
 * destination port list, destination IP (connect and sendto events). The
 * enabled flag is ignored (the preview answers "would it match").
 */
export function policyMatchesEvent(policy: Pick<PolicyDraft, 'event_types' | 'min_severity' | 'match_comm' | 'match_filename' | 'match_uid' | 'match_dest_port' | 'match_dest_ip'> & { match_comm_mode?: CommMatchMode }, event: TraceEvent): boolean {
  if (policy.event_types.length > 0 && !policy.event_types.some((t) => t.toLowerCase() === (event.event_name ?? '').toLowerCase())) return false;
  if (policy.min_severity && policy.min_severity !== 'info') {
    if (severityRank(event.severity_name || event.severity) < severityRank(policy.min_severity)) return false;
  }
  const commTerms = matchTerms(policy.match_comm);
  if (commTerms.length > 0) {
    const mode = policy.match_comm_mode ?? 'substring';
    const comm = (event.comm ?? '').toLowerCase();
    const exec = ['execve', 'execveat'].includes((event.event_name ?? '').toLowerCase());
    const file = exec && event.filename ? basename(event.filename).toLowerCase() : '';
    if (!commTerms.some((t) => commTermMatches(mode, t, comm) || (file !== '' && commTermMatches(mode, t, file)))) return false;
  }
  const fileTerms = matchTerms(policy.match_filename);
  if (fileTerms.length > 0) {
    const filename = (event.filename ?? '').toLowerCase();
    if (!fileTerms.some((t) => filename.includes(t))) return false;
  }
  if (policy.match_uid !== null && policy.match_uid !== undefined && event.uid !== policy.match_uid) return false;
  const ports = (policy.match_dest_port ?? '')
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);
  if (ports.length > 0 && !ports.some((p) => /^\d+$/.test(p) && Number(p) <= 65535 && Number(p) === event.port)) return false;
  const destIp = policy.match_dest_ip?.trim();
  if (destIp && !(['connect', 'sendto'].includes((event.event_name ?? '').toLowerCase()) && (event.addr ?? '').replace(/^::ffff:/i, '') === destIp)) return false;
  return true;
}

export interface MatchPreview {
  matched: number;
  sampled: number;
  processes: Array<{ comm: string; count: number }>;
}

/** How many of `events` the draft matches, and by which processes. */
export function previewMatches(policy: PolicyDraft, events: readonly TraceEvent[], top = 5): MatchPreview {
  const byProcess = new Map<string, number>();
  let matched = 0;
  for (const event of events) {
    if (!policyMatchesEvent(policy, event)) continue;
    matched += 1;
    const comm = event.comm || 'unknown';
    byProcess.set(comm, (byProcess.get(comm) ?? 0) + 1);
  }
  const processes = [...byProcess.entries()]
    .map(([comm, count]) => ({ comm, count }))
    .sort((a, b) => b.count - a.count || a.comm.localeCompare(b.comm))
    .slice(0, top);
  return { matched, sampled: events.length, processes };
}

export interface DraftValidation {
  name?: string;
  action?: string;
  match_uid?: string;
  match_dest_port?: string;
}

export function validatePolicyDraft(draft: PolicyDraft): DraftValidation {
  const errors: DraftValidation = {};
  if (!draft.name.trim()) errors.name = 'Enter a policy name.';
  if (draft.match_uid !== null && draft.match_uid !== undefined && (!Number.isSafeInteger(draft.match_uid) || draft.match_uid < 0)) {
    errors.match_uid = 'UID must be a whole number of 0 or more.';
  }
  const ports = (draft.match_dest_port ?? '')
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);
  if (ports.some((p) => !/^\d+$/.test(p) || Number(p) < 1 || Number(p) > 65535)) {
    errors.match_dest_port = 'Enter ports from 1 to 65535, separated by commas.';
  } else if (ports.length && draft.event_types?.length && draft.event_types.every((type) => type === 'listen')) {
    errors.match_dest_port = 'A listen event has no port, so this policy would never match. Choose bind.';
  }
  if (!isPolicyAction(draft.action)) errors.action = 'Choose one of the actions before saving.';
  return errors;
}

/** Kernel enforcement cannot evaluate these matches; the agent runs the rule in userspace. */
export function kernelWillDowngrade(draft: Pick<PolicyDraft, 'kernel_enforce' | 'match_comm' | 'match_filename' | 'match_uid' | 'match_dest_port' | 'match_dest_ip'>): boolean {
  return (
    draft.kernel_enforce &&
    (Boolean(draft.match_comm?.trim()) ||
      Boolean(draft.match_filename?.trim()) ||
      Boolean(draft.match_dest_port?.trim()) ||
      Boolean(draft.match_dest_ip?.trim()) ||
      (draft.match_uid !== null && draft.match_uid !== undefined))
  );
}

/** Kill without a narrowing match needs kill_acknowledged (server guard). */
export function needsKillAcknowledgement(draft: Pick<PolicyDraft, 'action' | 'match_comm' | 'match_filename' | 'match_uid' | 'match_dest_port' | 'match_dest_ip'>): boolean {
  return draft.action === 'kill' && !policyHasNarrowingMatch(draft);
}

/**
 * What a Kill policy on opening files takes away with sudo, null when it leaves sudo alone. sudo, su and passwd open
 * the password files, and sudo its sudoers files, on every use. A directory, a part of a path or no file at all covers them.
 */
export function sudoWarning(
  draft: Pick<PolicyDraft, 'action' | 'event_types' | 'match_comm' | 'match_filename' | 'match_dest_port' | 'match_dest_ip'> & { match_comm_mode?: CommMatchMode },
): string | null {
  if (draft.action !== 'kill' || draft.match_dest_port?.trim() || draft.match_dest_ip?.trim()) return null;
  if (draft.event_types.length && !draft.event_types.includes('openat')) return null;
  const comms = matchTerms(draft.match_comm);
  const mode = draft.match_comm_mode ?? 'substring';
  if (comms.length && !['sudo', 'su', 'passwd'].some((name) => comms.some((term) => commTermMatches(mode, term, name)))) return null;
  const files = matchTerms(draft.match_filename);
  const covers = (paths: readonly string[]) => !files.length || files.some((term) => paths.some((path) => path.includes(term)));
  if (covers(PASSWORD_FILES)) return 'sudo, su and passwd open the password files on every use, so this policy can end them too. Root can then log in only over SSH. Use Alert, or narrow the policy.';
  if (covers(['/etc/sudoers', '/etc/sudoers.d/'])) return 'sudo opens /etc/sudoers on every use, so this policy can end it too. Use Alert, or narrow the policy.';
  return null;
}

/** Confirmation tier for saving `draft` (typed for an enabled kill policy). */
export function policySaveTier(draft: Pick<PolicyDraft, 'action' | 'enabled'>): ConfirmTier {
  return tierForPolicySave({ action: draft.action, enabled: draft.enabled });
}

/** Where a saved policy is enforced, as reported by the agent. */
export function policyPlacement(policy: Pick<EnforcementPolicy, 'action' | 'auto_downgraded' | 'kernel_enforce'>): { label: string; help: string } {
  if (!isPolicyAction(policy.action)) return { label: 'Not enforced', help: 'This action is no longer available. Edit the policy and choose another action.' };
  if (policy.auto_downgraded) return { label: 'Userspace (downgraded)', help: 'Kernel enforcement was requested, but a process, file, UID or destination match cannot be evaluated in the kernel. The agent enforces it in userspace, one ring-buffer round trip later.' };
  if (policy.kernel_enforce) return { label: 'Kernel', help: 'Loaded into the kernel enforcement map; the action is applied before the event reaches userspace.' };
  return { label: 'Userspace', help: 'The agent evaluates the rule after reading the event; supports every match but adds a short delay.' };
}

/** The kernel compares a process name whole, so a policy that matches part of one blocks only a name equal to a term. */
function matchesPartOfName(policy: Pick<EnforcementPolicy, 'match_comm' | 'match_comm_mode'>): boolean {
  // No stored mode means substring.
  return Boolean(policy.match_comm) && policy.match_comm_mode !== 'exact';
}

export const NAMED_PROGRAM_NOTE = 'It also refuses to start a program whose file the policy names.';

/** Whether a Kill policy that blocks also refuses to start the named file: it opens files and names one. */
export function refusesNamedProgram(policy: Pick<EnforcementPolicy, 'event_types' | 'match_filename'>): boolean {
  return Boolean(policy.match_filename) && (!policy.event_types?.length || policy.event_types.includes('openat'));
}

/**
 * How an enabled Kill policy acts on its host: BPF-LSM fails the operation first, or it only kills, because the kernel
 * cannot match the policy exactly or the host does not block. null for other policies and when the host does not say.
 */
export function killBlocking(
  policy: Pick<EnforcementPolicy, 'id' | 'action' | 'enabled' | 'enforcement_coverage' | 'event_types' | 'match_filename' | 'match_comm' | 'match_comm_mode'>,
  status: TraceStatus | null | undefined,
): { label: string; help: string } | null {
  if (!policy.enabled || !isEnforcingAction(policy.action)) return null;
  const off = killBlockingOff(status);
  if (off) return { label: 'Kills only', help: off };
  if (!lsmBlocking(status)) return null;
  if (status?.lsm_policy_ids?.includes(policy.id)) {
    // With full coverage the kernel also refuses links and very long paths. An agent without full coverage applies standard.
    const full = policy.enforcement_coverage === 'full' && status.enforcement_coverage_supported !== false;
    const partial = matchesPartOfName(policy);
    let help = full
      ? 'The kernel fails the operations standard coverage matches, links onto a watched path and very long paths before they take effect (BPF-LSM), then the process is killed. The other calls full coverage adds, such as setresuid instead of setuid, are not blocked: the kill follows the call.'
      : 'The kernel fails the matching operation before it takes effect (BPF-LSM), then the process is killed.';
    if (partial) help += ' Blocking applies only to a process whose name equals a term. Another name the policy matches, such as nc.openbsd for the term nc, is only killed, after the operation.';
    if (refusesNamedProgram(policy)) help += ` ${NAMED_PROGRAM_NOTE}`;
    return { label: full || partial ? 'Blocks or kills' : 'Blocks, then kills', help };
  }
  return {
    label: 'Kills only',
    help: 'The kernel cannot match this policy exactly (a relative path, a minimum severity above the event\'s lowest, or an event this kernel cannot block), so the operation runs and the process is killed after it.',
  };
}

/** Enabled Kill policies by name, when Kill blocking is turned on: those the kernel tables can hold, and the rest. */
export function killBlockingPolicies(
  policies: ReadonlyArray<Pick<EnforcementPolicy, 'id' | 'name' | 'action' | 'enabled' | 'match_comm' | 'match_comm_mode'>>,
  candidateIds: readonly number[] = [],
): { blocks: string[]; kills: string[]; partial: boolean } {
  const kill = policies.filter((p) => p.enabled && isEnforcingAction(p.action));
  const blocks = kill.filter((p) => candidateIds.includes(p.id));
  return {
    blocks: blocks.map((p) => p.name),
    kills: kill.filter((p) => !candidateIds.includes(p.id)).map((p) => p.name),
    partial: blocks.some(matchesPartOfName),
  };
}

/** Human summary of a policy's match criteria. */
export function policyMatchSummary(policy: Pick<EnforcementPolicy, 'event_types' | 'match_comm' | 'match_comm_mode' | 'match_filename' | 'match_uid' | 'match_dest_port' | 'match_dest_ip'>): string[] {
  const out: string[] = [];
  if (policy.event_types?.length) out.push(policy.event_types.length <= 3 ? `events: ${policy.event_types.join(', ')}` : `${policy.event_types.length} event types`);
  if (policy.match_comm) {
    const mode = policy.match_comm_mode ?? 'substring';
    out.push(mode === 'word' ? `process: ${policy.match_comm}` : `process (${mode}): ${policy.match_comm}`);
  }
  if (policy.match_filename) out.push(`file: ${policy.match_filename}`);
  if (policy.match_uid !== null && policy.match_uid !== undefined) out.push(`uid: ${policy.match_uid}`);
  if (policy.match_dest_port) out.push(`port: ${policy.match_dest_port}`);
  if (policy.match_dest_ip) out.push(`IP: ${policy.match_dest_ip}`);
  return out.length ? out : ['every event'];
}

/** Enabled kill policies (disabling tracing removes their enforcement). */
export function hasEnforcingPolicies(policies: ReadonlyArray<Pick<EnforcementPolicy, 'action' | 'enabled'>>): boolean {
  return policies.some((p) => p.enabled && isEnforcingAction(p.action));
}

/** Event types the configuration captures (an empty list means all of `all`). */
export function capturedEventTypes(config: Pick<TraceConfig, 'event_types'>, all: readonly string[]): Set<string> {
  return new Set(config.event_types?.length ? config.event_types : all);
}

/**
 * Confirmation tier for saving the trace configuration:
 * - disabling tracing while kill policies are enabled leaves enforce
 *   (typed); otherwise disabling tracing needs a simple confirmation;
 * - capturing less of what an enabled kill policy needs is typed as well;
 * - capturing less (higher minimum severity, fewer event types, filtering the
 *   agent's own events) lowers protection (simple);
 * - anything else needs none.
 */
export function traceConfigSaveTier(previous: TraceConfig, next: TraceConfig, allEventTypes: readonly string[], enforcing: boolean, killLoses = false): ConfirmTier {
  const tiers: ConfirmTier[] = killLoses ? [tierFor('leave-enforce')] : [];
  if (previous.enabled && !next.enabled) tiers.push(enforcing ? tierFor('leave-enforce') : tierFor('disable-tracing'));
  if (next.enabled) {
    if (severityRank(next.min_severity || 'info') < severityRank(previous.min_severity || 'info')) {
      // captures more: no confirmation
    } else if (severityRank(next.min_severity || 'info') > severityRank(previous.min_severity || 'info')) {
      tiers.push(tierFor('lower-protection'));
    }
    const before = capturedEventTypes(previous, allEventTypes);
    const after = capturedEventTypes(next, allEventTypes);
    if ([...before].some((t) => !after.has(t))) tiers.push(tierFor('lower-protection'));
  }
  return strictestTier(...tiers);
}

/** Enforced by the kernel: the agent's report where the policy carries one, else the choice. */
export function runsInKernel(policy: Pick<EnforcementPolicy, 'kernel_enforce' | 'enforcement_mode'>): boolean {
  return policy.kernel_enforce && (policy.enforcement_mode ?? 'kernel') === 'kernel';
}

/**
 * Enabled policies that get fewer events, or none, after the change. A policy the kernel enforces keeps
 * its event types whatever the configuration says.
 */
export function policiesLosingEvents<P extends Pick<EnforcementPolicy, 'enabled' | 'kernel_enforce' | 'enforcement_mode' | 'event_types' | 'min_severity'>>(previous: TraceConfig, next: TraceConfig, allEventTypes: readonly string[], policies: readonly P[]): P[] {
  // Nothing was captured, so there is nothing to lose.
  if (!previous.enabled) return [];
  const after = capturedEventTypes(next, allEventTypes);
  const dropped = [...capturedEventTypes(previous, allEventTypes)].filter((type) => !after.has(type));
  const floor = severityRank(next.min_severity || 'info');
  const raised = floor > severityRank(previous.min_severity || 'info');
  return policies.filter((policy) => policy.enabled && !runsInKernel(policy) &&
    (!next.enabled || (raised && severityRank(policy.min_severity || 'info') < floor) ||
      dropped.some((type) => !policy.event_types?.length || policy.event_types.includes(type))));
}

/** What a trace configuration change stops capturing, for the confirmation text. */
export function traceConfigLosses(previous: TraceConfig, next: TraceConfig, allEventTypes: readonly string[]): string[] {
  const out: string[] = [];
  if (previous.enabled && !next.enabled) return ['all runtime events and incidents on this host, except what a policy with Enforce in the kernel needs'];
  if (severityRank(next.min_severity || 'info') > severityRank(previous.min_severity || 'info')) out.push(`events below ${next.min_severity} severity`);
  const after = capturedEventTypes(next, allEventTypes);
  const dropped = [...capturedEventTypes(previous, allEventTypes)].filter((t) => !after.has(t));
  if (dropped.length) out.push(dropped.length <= 6 ? `event types ${dropped.join(', ')}` : `${dropped.length} event types`);
  return out;
}
