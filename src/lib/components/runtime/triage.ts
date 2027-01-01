/**
 * Incident triage: incidents grouped by
 * host × tactic × process so repeated observations (sshd, cron, health
 * checks) collapse into one row with counts, bulk Acknowledge/Resolve, and a
 * "mark as known program" prefill for a detection-rule exception.
 *
 * The control plane keys an unresolved incident by agent × technique ×
 * process; grouping by host (all of a host's agents) and tactic (all of its
 * techniques) is what makes the queue short.
 */
import type { DetectionRule, HostIncident, RuleCondition, TraceEvent } from '#lib/api.js';
import { formatDateTime } from '../../format';
import { severityRank } from '../../tone';
import { eventNamesForTechniques, fromCorrelationChain, incidentBehaviour } from './mitre';
import {
  DEFAULT_PRIORITY,
  FIRST_BUILTIN_RAISE_PRIORITY,
  KNOWN_PROGRAM_TAG,
  OPEN_WRITE_FLAGS,
  PASSWORD_FILES,
  severityLevelName,
  type DetectionRuleDraft,
  ONE_PROGRAM_PRIORITY,
  isOneProgram,
  leavesPasswordFilesOut,
} from './detection';

export interface HostRef {
  id: string;
  label: string;
}

export interface IncidentGroup {
  key: string;
  host: HostRef;
  agentIds: string[];
  /** Tactic, or "Unmapped" when the event has no ATT&CK mapping. */
  tactic: string;
  techniques: string[];
  comm: string;
  incidents: HostIncident[];
  /** Sum of the incidents' recorded events. */
  eventCount: number;
  /** Most severe incident severity name. */
  severity: string;
  severityRank: number;
  open: number;
  acknowledged: number;
  resolved: number;
  firstSeen: string;
  lastSeen: string;
  /** Sample description of the most severe, most recent incident. */
  sample: string;
}

export const UNMAPPED_TACTIC = 'Unmapped';
export const UNKNOWN_PROCESS = 'unknown';

export function incidentGroupKey(hostId: string, tactic: string, comm: string): string {
  return `${hostId}\u0000${tactic}\u0000${comm}`;
}

function time(value: string | null | undefined): number {
  const t = value ? Date.parse(value) : NaN;
  return Number.isFinite(t) ? t : 0;
}

export interface GroupOptions {
  /** Host of an incident's agent (all-hosts scope); undefined when unknown. */
  hostOf?: (agentId: string) => HostRef | undefined;
  /** Host used when hostOf gives none (the selected host). */
  fallbackHost?: HostRef;
}

/** Groups incidents by host × tactic × process. Sorted by {@link compareGroups}. */
export function groupIncidents(incidents: readonly HostIncident[], opts: GroupOptions = {}): IncidentGroup[] {
  const groups = new Map<string, IncidentGroup>();
  for (const incident of incidents) {
    const host = opts.hostOf?.(incident.agent_id) ?? opts.fallbackHost ?? { id: `agent:${incident.agent_id}`, label: `Agent ${incident.agent_id.slice(0, 8)}` };
    const tactic = incident.tactic?.trim() || UNMAPPED_TACTIC;
    const comm = incident.comm?.trim() || UNKNOWN_PROCESS;
    const key = incidentGroupKey(host.id, tactic, comm);
    let group = groups.get(key);
    if (!group) {
      group = {
        key,
        host,
        agentIds: [],
        tactic,
        techniques: [],
        comm,
        incidents: [],
        eventCount: 0,
        severity: incident.severity_name,
        severityRank: -1,
        open: 0,
        acknowledged: 0,
        resolved: 0,
        firstSeen: incident.first_seen_at,
        lastSeen: incident.last_seen_at,
        sample: '',
      };
      groups.set(key, group);
    }
    group.incidents.push(incident);
    if (!group.agentIds.includes(incident.agent_id)) group.agentIds.push(incident.agent_id);
    const technique = incident.technique_id?.trim();
    if (technique && !group.techniques.includes(technique)) group.techniques.push(technique);
    group.eventCount += Number(incident.event_count) || 0;
    if (incident.status === 'open') group.open += 1;
    else if (incident.status === 'acknowledged') group.acknowledged += 1;
    else if (incident.status === 'resolved') group.resolved += 1;
    const rank = severityRank(incident.severity_name || incident.severity);
    const newest = group.incidents.length === 1 || time(incident.last_seen_at) >= time(group.lastSeen);
    if (rank > group.severityRank || (rank === group.severityRank && newest)) {
      group.severityRank = rank;
      group.severity = incident.severity_name;
      if (incident.sample_description) group.sample = incident.sample_description;
    } else if (!group.sample && incident.sample_description) {
      group.sample = incident.sample_description;
    }
    if (time(incident.first_seen_at) && (!time(group.firstSeen) || time(incident.first_seen_at) < time(group.firstSeen))) group.firstSeen = incident.first_seen_at;
    if (time(incident.last_seen_at) > time(group.lastSeen)) group.lastSeen = incident.last_seen_at;
  }
  const out = [...groups.values()];
  for (const group of out) group.techniques.sort();
  return out.sort(compareGroups);
}

/** Groups with open incidents first, then severity, event volume and recency. */
export function compareGroups(a: IncidentGroup, b: IncidentGroup): number {
  return (
    Number(b.open > 0) - Number(a.open > 0) ||
    b.severityRank - a.severityRank ||
    b.eventCount - a.eventCount ||
    time(b.lastSeen) - time(a.lastSeen) ||
    a.key.localeCompare(b.key)
  );
}

export interface ProgramPathSeen {
  path: string;
  /** Confirmed on the host (HostIncident.exe_on_host). */
  onHost: boolean;
}

/** The program paths of the incidents, each once. */
export function programPaths(incidents: ReadonlyArray<Pick<HostIncident, 'exe_path' | 'exe_on_host'>>): ProgramPathSeen[] {
  const seen = new Map<string, ProgramPathSeen>();
  for (const { exe_path, exe_on_host } of incidents) {
    if (exe_path) seen.set(`${exe_on_host === true}\u0000${exe_path}`, { path: exe_path, onHost: exe_on_host === true });
  }
  return [...seen.values()];
}

/** What the group's process did, one phrase for each kind of incident in it. */
export function groupBehaviour(group: Pick<IncidentGroup, 'incidents'>): string {
  return [...new Set(group.incidents.map((i) => (i.behaviour ? 'Behaved unlike itself' : incidentBehaviour(i))))].join('; ');
}

/** A chain that asks for a minimum severity no longer matches the lowered events; every other chain does. */
export const CHAIN_NOTE = 'A known-program rule does not stop a chain, unless the chain asks for a minimum severity.';

/** Why the group's process cannot be marked as a known program; '' when it can. */
export function knownProgramBlocker(group: Pick<IncidentGroup, 'comm' | 'incidents'>): string {
  if (group.comm === UNKNOWN_PROCESS) return 'These incidents have no process name, so there is no program to mark';
  if (group.incidents.every(fromCorrelationChain)) return `A correlation chain opened these incidents. ${CHAIN_NOTE}`;
  return '';
}

/** What the conditions of a saved exception leave as it was. */
function keptByConditions(conditions: readonly RuleCondition[]): string {
  // flags holds the open flags only for openat; for other events it is a mode, a group or a process ID.
  const onlyOpens = conditions.some((c) => c.field === 'event_name' && [c.value].flat().join() === 'openat' && (c.op === 'eq' || c.op === 'in'));
  const writes = onlyOpens && conditions.some((c) => c.field === 'flags' && c.op === 'bit_none' && Number(c.value) === OPEN_WRITE_FLAGS);
  return `${writes ? ' Writes to files are still reported.' : ''}${leavesPasswordFilesOut(conditions) ? ' Access to password files is still reported.' : ''}`;
}

/** What a rule saved from the prefill does; the operator may have changed the prefill before saving. */
export function savedExceptionText(
  rule: Pick<DetectionRule, 'action' | 'enabled' | 'severity_override' | 'priority' | 'conditions'>,
  comm: string,
): string {
  if (!rule.enabled) return 'The rule is saved but disabled, so it changes nothing yet.';
  if (rule.action === 'suppress') return `New events of ${comm} that match the rule are dropped as they arrive.${keptByConditions(rule.conditions)}`;
  if (rule.action === 'downgrade' && (rule.severity_override ?? 4) < 3) {
    const builtin = rule.priority >= FIRST_BUILTIN_RAISE_PRIORITY ? 'a built-in rule tags or raises them, ' : '';
    return `New events of ${comm} that match the rule stay in the activity view at ${severityLevelName(rule.severity_override)} severity and open no incidents, unless ${builtin}a correlation chain completes or an enforcement policy matches them.${keptByConditions(rule.conditions)}`;
  }
  return 'As saved, this rule does not stop new incidents.';
}

export type IncidentAction = 'ack' | 'resolve';

/** An incident the action changes: ack needs "open", resolve anything unresolved. */
export function incidentAccepts(incident: HostIncident, action: IncidentAction): boolean {
  return action === 'ack' ? incident.status === 'open' : incident.status !== 'resolved';
}

/** Ids of the incidents in `groups` that `action` changes. */
export function actionableIncidentIds(groups: readonly IncidentGroup[], action: IncidentAction): string[] {
  const ids: string[] = [];
  for (const group of groups) {
    for (const incident of group.incidents) if (incidentAccepts(incident, action)) ids.push(incident.id);
  }
  return ids;
}

export interface SelectionSummary {
  groups: number;
  incidents: number;
  acknowledgeable: number;
  resolvable: number;
  events: number;
}

export function summarizeSelection(groups: readonly IncidentGroup[]): SelectionSummary {
  return {
    groups: groups.length,
    incidents: groups.reduce((n, g) => n + g.incidents.length, 0),
    acknowledgeable: actionableIncidentIds(groups, 'ack').length,
    resolvable: actionableIncidentIds(groups, 'resolve').length,
    events: groups.reduce((n, g) => n + g.eventCount, 0),
  };
}

/** Largest note the dialog accepts (kept short so it fits an audit entry). */
export const NOTE_MAX_LENGTH = 500;

export interface BulkResult {
  succeeded: string[];
  failed: Array<{ id: string; error: string }>;
}

export type BulkStep = (id: string) => Promise<{ ok: boolean; error?: string }>;

/**
 * Runs `step` for every id with at most `concurrency` requests in flight.
 * Failures are collected, never thrown; `onProgress(done, total)` after each.
 * Stops early (remaining ids are neither succeeded nor failed) when `signal`
 * aborts.
 */
export async function runBulk(
  ids: readonly string[],
  step: BulkStep,
  opts: { concurrency?: number; onProgress?: (done: number, total: number) => void; signal?: AbortSignal } = {},
): Promise<BulkResult> {
  const result: BulkResult = { succeeded: [], failed: [] };
  const queue = [...ids];
  const total = queue.length;
  let done = 0;
  const concurrency = Math.max(1, Math.min(opts.concurrency ?? 4, total || 1));
  async function worker() {
    while (queue.length > 0) {
      if (opts.signal?.aborted) return;
      const id = queue.shift() as string;
      try {
        const outcome = await step(id);
        if (outcome.ok) result.succeeded.push(id);
        else result.failed.push({ id, error: outcome.error || 'Request failed' });
      } catch (error) {
        result.failed.push({ id, error: error instanceof Error ? error.message : 'Request failed' });
      }
      done += 1;
      opts.onProgress?.(done, total);
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker));
  return result;
}

export interface SuppressionPrefill {
  draft: DetectionRuleDraft;
  /** Host the rule is created for (detection rules are per host). */
  hostId: string;
  hostLabel?: string;
  /** Event names the exception covers (empty when the technique is unmapped). */
  eventNames: string[];
  /** Shown in the editor when the rule needs a second look. */
  warning?: string;
  /** Title of the editor. */
  title?: string;
  /** Said under the title in the editor. */
  context?: string;
}

/**
 * A detection-rule draft that registers the group's process as known: process name equals the group's
 * process AND event name is one of the events the control plane maps to the group's techniques. It lowers
 * those events instead of dropping them: they stay stored, and incidents start at high. When every incident
 * has a program path confirmed on the host, the path is a condition too. The rule runs before the built-in
 * rules only for one or two such paths of one program each (isOneProgram) that run as root; otherwise it runs
 * after them. It always leaves password files out. A rule for file opens leaves writes out; its flags condition
 * means that only for openat, so it covers no other event. The operator reviews and saves it; nothing is written here.
 */
export function suppressionPrefill(group: Pick<IncidentGroup, 'host' | 'tactic' | 'techniques' | 'comm' | 'incidents'>): SuppressionPrefill {
  // An incident a chain opened carries the chain's technique, which says nothing about what the program did.
  const own = group.incidents.filter((i) => !fromCorrelationChain(i));
  const mapped = eventNamesForTechniques(own.map((i) => i.technique_id ?? ''));
  const eventNames = mapped.includes('openat') ? ['openat'] : mapped;
  // flags are the open flags only for openat, so the condition may stand next to no other event.
  const opens = eventNames.join() === 'openat';
  // A list is typed with commas, so two or more paths cannot be one when a path holds a comma.
  const confirmed = own.every((i) => i.exe_on_host && i.exe_path) ? [...new Set(own.map((i) => i.exe_path!))].sort() : [];
  const paths = confirmed.length === 1 || confirmed.every((path) => !path.includes(',')) ? confirmed : [];
  const oneProgram = paths.length > 0 && paths.every(isOneProgram);
  const first = oneProgram && paths.length <= 2 && eventNames.length > 0;
  const conditions = [{ field: 'comm', op: 'eq', value: group.comm === UNKNOWN_PROCESS ? '' : group.comm }];
  if (paths.length > 0) conditions.push({ field: 'exe_path', op: paths.length === 1 ? 'eq' : 'in', value: paths.join(', ') });
  // Another user can start the same program with a library of their own (LD_PRELOAD).
  if (first) conditions.push({ field: 'uid', op: 'eq', value: '0' });
  // Without an event name the empty condition makes the operator choose one before the rule can be saved.
  conditions.push({ field: 'event_name', op: 'in', value: eventNames.join(', ') });
  if (opens) conditions.push({ field: 'flags', op: 'bit_none', value: String(OPEN_WRITE_FLAGS) });
  conditions.push({ field: 'filename', op: 'not_in', value: PASSWORD_FILES.join(', ') });
  const techniques = group.techniques.length ? group.techniques.join(', ') : 'no technique';
  // One path that is not confirmed leaves the rule with the name alone, which covers that program too.
  const unconfirmed = [...new Set(own.flatMap((i) => (i.exe_path && !i.exe_on_host ? [`“${i.exe_path}”`] : [])))];
  const named = unconfirmed.slice(0, 3).join(', ') + (unconfirmed.length > 3 ? ` and ${unconfirmed.length - 3} more` : '');
  const warnings = [
    unconfirmed.length
      ? `Not confirmed on the host: ${named}. The rule matches the process name only, so it also covers the program at ${unconfirmed.length === 1 ? 'that path' : 'those paths'}.`
      : '',
    eventNames.length === 0
      ? 'These incidents have no ATT&CK technique mapping, so enter the events to lower before saving. For openat, writes are lowered too unless you add the condition Operation flags has none of the bits 579.'
      : '',
    group.incidents.some(fromCorrelationChain) ? 'A correlation chain opened some of these incidents. The rule takes no events from them.' : '',
    mapped.length > eventNames.length ? `The rule covers the file opens only, not ${mapped.filter((n) => n !== 'openat').join(', ')}.` : '',
  ].filter(Boolean);
  let recognised = 'The program is recognised by its name only.';
  if (paths.length > 0) {
    recognised = 'Matched by name and program path, so a program elsewhere with the same name is still reported.';
    if (!oneProgram) recognised += ' Other programs or scripts run through this program too.';
    else if (first) recognised += ' The rule runs before the built-in rules and holds while the program runs as root.';
  }
  recognised += ' Access to password files is still reported.';
  const covers = opens
    ? 'The rule lowers every other file this program reads on this host, not only the ones in these incidents; writes are still reported.'
    : eventNames.length > 0
      ? 'The rule lowers every such event of this program on this host, not only the ones in these incidents.'
      : '';
  const stillReported = opens ? '; writes and password files are still reported' : '; access to password files is still reported';
  return {
    hostId: group.host.id,
    hostLabel: group.host.label,
    eventNames,
    warning: warnings.join(' ') || undefined,
    title: 'Mark as known program',
    context: [
      recognised,
      covers,
      first ? '' : 'Events that a built-in rule tags or raises keep their severity.',
      CHAIN_NOTE,
      'A condition on user ID, parent process or file path narrows the rule.',
    ].filter(Boolean).join(' '),
    draft: {
      name: `Known program: ${group.comm} · ${group.tactic}`.slice(0, 120),
      description: `Created from ${group.incidents.length} incident${group.incidents.length === 1 ? '' : 's'} (${techniques}) on ${group.host.label}. Lowers ${opens ? 'every file read' : 'these events'} of this program${paths.length > 0 ? ` at ${paths.join(', ')}` : ''} to low severity as they arrive${stillReported}.`,
      enabled: true,
      action: 'downgrade',
      conditions,
      severity_override: 1,
      priority: first ? ONE_PROGRAM_PRIORITY : DEFAULT_PRIORITY,
      tags: KNOWN_PROGRAM_TAG,
    },
  };
}

/** The exception made from one event: it drops that program's events of that name, after the built-in rules. */
export function eventExceptionPrefill(event: Pick<TraceEvent, 'comm' | 'event_name' | 'timestamp'>, hostId: string): SuppressionPrefill {
  const conditions = [{ field: 'comm', op: 'eq', value: event.comm ?? '' }];
  if (event.event_name) conditions.push({ field: 'event_name', op: 'eq', value: event.event_name });
  return {
    hostId,
    eventNames: event.event_name ? [event.event_name] : [],
    draft: {
      name: `Exception: ${event.comm || 'process'} ${event.event_name}`.trim(),
      description: `Created from a ${event.event_name} event of ${event.comm || 'an unknown process'} at ${formatDateTime(event.timestamp, { seconds: true })}.`,
      enabled: true,
      action: 'suppress',
      conditions,
      severity_override: null,
      priority: DEFAULT_PRIORITY,
      tags: 'explore-exception',
    },
  };
}
