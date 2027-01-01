/**
 * Detection rules (trace ingest rules, shared/tracefilter/trace_rules.go):
 * field and operator vocabulary, the editor draft and its conversion to the
 * API body. Conditions are AND-ed; rules apply in priority order.
 */
import type { CreateDetectionRuleBody, DetectionRule, RuleCondition } from '#lib/api.js';
import { conditionValue } from '../../detection-rule';

export type DetectionAction = CreateDetectionRuleBody['action'];

export const DETECTION_ACTIONS: ReadonlyArray<{ value: DetectionAction; label: string; help: string }> = [
  { value: 'suppress', label: 'Suppress', help: 'Drop matching events at ingest: they are not stored, do not raise incidents and do not count in statistics. Events that a policy matched stay.' },
  { value: 'escalate', label: 'Escalate', help: 'Raise the severity of matching events.' },
  { value: 'downgrade', label: 'Downgrade', help: 'Lower the severity of matching events.' },
  { value: 'tag', label: 'Tag', help: 'Add tags to matching events without changing them otherwise.' },
];

/** Fixed vocabulary for categorical badge tones (identity, not a verdict). */
export const DETECTION_ACTION_VALUES = DETECTION_ACTIONS.map((a) => a.value);

export const DETECTION_FIELDS: ReadonlyArray<{ value: string; label: string }> = [
  { value: 'comm', label: 'Process name (comm)' },
  { value: 'parent_comm', label: 'Parent process' },
  { value: 'grandparent_comm', label: 'Grandparent process' },
  { value: 'event_name', label: 'Event (syscall) name' },
  { value: 'category', label: 'Category' },
  { value: 'severity', label: 'Severity level (0 info – 4 critical)' },
  { value: 'filename', label: 'File path' },
  { value: 'exe_path', label: 'Program path on host' },
  { value: 'exe_verified', label: 'Program verified by the agent (true/false)' },
  { value: 'args', label: 'Rename destination (args)' },
  { value: 'addr', label: 'Network address' },
  { value: 'port', label: 'Port' },
  { value: 'uid', label: 'User ID (uid)' },
  { value: 'gid', label: 'Group ID (gid)' },
  { value: 'detail', label: 'Operation detail (target ID or socket type)' },
  { value: 'flags', label: 'Operation flags' },
  { value: 'ret_val', label: 'System call result (ret_val)' },
  { value: 'addr_family', label: 'Address family' },
  { value: 'container_image', label: 'Container image' },
  { value: 'container_name', label: 'Container name' },
  { value: 'is_container', label: 'Runs in a container (true/false)' },
];

const NUMERIC_FIELDS = new Set(['severity', 'port', 'uid', 'gid', 'addr_family', 'flags', 'detail', 'ret_val']);
const BOOLEAN_FIELDS = new Set(['is_container', 'exe_verified']);
const BITWISE_FIELDS = new Set(['flags', 'detail']);

export const DETECTION_OPS: ReadonlyArray<{ value: string; label: string }> = [
  { value: 'eq', label: 'equals' },
  { value: 'neq', label: 'does not equal' },
  { value: 'contains', label: 'contains' },
  { value: 'starts_with', label: 'starts with' },
  { value: 'glob', label: 'matches glob' },
  { value: 'in', label: 'is one of (comma-separated)' },
  { value: 'not_in', label: 'is none of (comma-separated)' },
  { value: 'gte', label: 'is at least' },
  { value: 'lte', label: 'is at most' },
  { value: 'bit_and', label: 'has any of the bits' },
  { value: 'bit_none', label: 'has none of the bits' },
];

/**
 * Operators the server accepts for a field (RuleCondition.Validate): string
 * fields take the text operators, numeric fields the comparisons (bitwise only
 * for flags and detail), true/false fields only equality.
 */
export function opsForField(field: string): ReadonlyArray<{ value: string; label: string }> {
  let allowed: string[];
  if (BOOLEAN_FIELDS.has(field)) allowed = ['eq', 'neq'];
  else if (NUMERIC_FIELDS.has(field)) {
    allowed = ['eq', 'neq', 'in', 'not_in', 'gte', 'lte'];
    if (BITWISE_FIELDS.has(field)) allowed.push('bit_and', 'bit_none');
  } else allowed = ['eq', 'neq', 'contains', 'starts_with', 'glob', 'in', 'not_in'];
  return DETECTION_OPS.filter((op) => allowed.includes(op.value));
}

/** `op` when the field accepts it, otherwise the field's first operator. */
export function compatibleOp(field: string, op: string): string {
  const ops = opsForField(field);
  return ops.some((o) => o.value === op) ? op : ops[0].value;
}

export const SEVERITY_LEVELS: ReadonlyArray<{ value: number; name: 'info' | 'low' | 'medium' | 'high' | 'critical'; label: string }> = [
  { value: 0, name: 'info', label: 'Info' },
  { value: 1, name: 'low', label: 'Low' },
  { value: 2, name: 'medium', label: 'Medium' },
  { value: 3, name: 'high', label: 'High' },
  { value: 4, name: 'critical', label: 'Critical' },
];

export interface ConditionDraft {
  field: string;
  op: string;
  /** Text as typed; lists are comma-separated. */
  value: string;
}

export interface DetectionRuleDraft {
  name: string;
  description: string;
  enabled: boolean;
  action: DetectionAction;
  conditions: ConditionDraft[];
  /** 0–4 or null to keep the event's severity. */
  severity_override: number | null;
  priority: number;
  /** Comma-separated. */
  tags: string;
}

/**
 * The first matching rule wins, lowest number first. At this priority the built-in rules that tag or raise
 * an event run before the operator's rule, so those events keep what the built-in rule says.
 */
export const DEFAULT_PRIORITY = 100;

/** Priority of a known-program rule that may run before the built-in rules. */
export const ONE_PROGRAM_PRIORITY = 1;

/** Folders of general tools: a program directly in one of them serves many callers. */
const SHARED_PROGRAM_DIRS = ['/bin', '/sbin', '/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin', '/snap/bin', '/usr/lib/cargo/bin', '/usr/lib/cargo/bin/coreutils'];

/**
 * Programs that run other code, so that an exception for one would cover whatever is given to it. The first line
 * holds the comm lists of the built-in rules at priority 33, 34 and 40 (test/frontend-fixtures/known-program.json).
 */
const SHARED_PROGRAM_NAMES = [
  'nginx', 'apache2', 'httpd', 'caddy', 'lighttpd', 'bash', 'sh', 'dash', 'zsh', 'ksh', 'python', 'perl', 'ruby', 'php', 'lua',
  // Other shells.
  'ash', 'csh', 'tcsh', 'fish', 'mksh', 'pdksh', 'yash', 'posh', 'rbash', 'sash', 'nu', 'elvish', 'xonsh',
  // Interpreters and language runtimes.
  'pypy', 'micropython', 'node', 'nodejs', 'deno', 'bun', 'qjs', 'electron', 'java', 'jshell', 'jjs', 'groovy', 'dotnet', 'mono', 'mono-sgen',
  'pwsh', 'tclsh', 'wish', 'expect', 'awk', 'gawk', 'mawk', 'nawk', 'luajit', 'julia', 'R', 'Rscript', 'guile', 'racket', 'sbcl', 'ocaml',
  'runghc', 'beam', 'beam.smp', 'erl', 'escript', 'elixir',
  // PHP, web and application servers.
  'php-fpm', 'php-cgi', 'phpdbg', 'lsphp', 'frankenphp', 'hhvm', 'uwsgi', 'unit', 'unitd', 'gunicorn', 'uvicorn', 'puma', 'unicorn',
  'PassengerAgent', 'rr', 'openresty', 'tengine', 'angie', 'litespeed', 'lshttpd', 'openlitespeed', 'h2o', 'thttpd', 'haproxy', 'envoy', 'traefik',
  // Database servers run code their clients send.
  'postgres', 'mysqld', 'mariadbd', 'mongod', 'redis-server',
  // Privilege, package and build tools, and others that start programs.
  'sudo', 'su', 'doas', 'pkexec', 'runuser', 'setpriv', 'capsh', 'chroot', 'nsenter', 'unshare', 'env', 'systemd', 'systemd-run', 'cron',
  'crond', 'runc', 'crun', 'docker', 'dockerd', 'podman', 'apt', 'apt-get', 'dpkg', 'rpm', 'yum', 'dnf', 'zypper', 'apk', 'pacman',
  'snap', 'snapd', 'flatpak', 'git', 'make', 'go', 'cargo', 'gdb', 'strace', 'valgrind', 'wine', 'wine64',
];
// A name with a version or a build flavour is the same program: python3.13t, platform-python3.6, lsphp81, nginx-debug.
const SHARED_PROGRAM = new RegExp(
  `^(platform-)?(${SHARED_PROGRAM_NAMES.join('|').replaceAll('.', '\\.')})([-_.]?v?\\d.*|[-.](debug|dbg|static|real|bin|worker|event|zts))?$`,
);
/** The dynamic loader starts any program given to it. */
const LOADER = /^(ld(64)?|libc)([-.].*)?\.so(\.\d+)*$/;
/** One file that is many tools, and emulators that run any program inside themselves. */
const MANY_IN_ONE = /^(busybox|toybox|coreutils|qemu)([-_.]|$)/;

/** Whether the program at `path` is one thing: no general tool, interpreter, loader, shell or server. */
export function isOneProgram(path: string): boolean {
  const slash = path.lastIndexOf('/');
  const name = path.slice(slash + 1);
  return !SHARED_PROGRAM_DIRS.includes(path.slice(0, slash)) && ![SHARED_PROGRAM, LOADER, MANY_IN_ONE].some((shared) => shared.test(name));
}

const isKnownProgramRule = (draft: Pick<DetectionRuleDraft, 'tags'>) =>
  draft.tags.split(',').some((tag) => tag.trim() === KNOWN_PROGRAM_TAG);

/**
 * The priority a draft has after its action changes: a Tag rule, or a known-program rule that drops events,
 * does not start before the built-in rules.
 */
export function priorityForAction(draft: Pick<DetectionRuleDraft, 'tags' | 'priority'>, action: DetectionAction): number {
  const late = action === 'tag' || (action === 'suppress' && isKnownProgramRule(draft));
  return late && draft.priority < DEFAULT_PRIORITY ? DEFAULT_PRIORITY : draft.priority;
}

/** A Tag or Downgrade rule that runs before built-in rules keeps them from being read; '' otherwise. */
export function builtinShadowWarning(draft: Pick<DetectionRuleDraft, 'action' | 'priority'>): string {
  if ((draft.action !== 'tag' && draft.action !== 'downgrade') || !(draft.priority < DEFAULT_PRIORITY)) return '';
  return `Below priority ${DEFAULT_PRIORITY} this rule runs before built-in rules. The first rule that matches decides, so a built-in rule that would raise the severity of the same event is not read any more.`;
}

/** Built-in rules that tag or raise an event start at this priority. */
export const FIRST_BUILTIN_RAISE_PRIORITY = 6;

/** O_WRONLY | O_RDWR | O_CREAT | O_TRUNC: the open flags the built-in rules that lower reads exclude. */
export const OPEN_WRITE_FLAGS = 579;

/** The password files of the classifier (shared/tracefilter). */
export const PASSWORD_FILES: readonly string[] = ['/etc/shadow', '/etc/gshadow', '/etc/master.passwd'];

/** Tag of the rules that register a program as known. */
export const KNOWN_PROGRAM_TAG = 'triage-exception';

/** Whether the conditions leave every password file out of the rule. */
export function leavesPasswordFilesOut(conditions: readonly RuleCondition[]): boolean {
  return conditions.some((c) => c.field === 'filename' && c.op === 'not_in' && Array.isArray(c.value) && PASSWORD_FILES.every((f) => (c.value as unknown[]).includes(f)));
}

/**
 * Why a rule cannot be saved as an exception at its priority; '' when it can. A rule that drops or lowers events,
 * tagged as a known program or not, runs before the built-in rules only for one or two programs at their path, run
 * by root, with password files left out.
 */
function exceptionProblem(draft: DetectionRuleDraft, conditions: readonly RuleCondition[]): string {
  const known = isKnownProgramRule(draft);
  const lowers = draft.action === 'suppress' || draft.action === 'downgrade';
  const passwords = `the condition File path is none of ${PASSWORD_FILES.join(', ')}`;
  if (draft.priority >= DEFAULT_PRIORITY) {
    return known && lowers && !leavesPasswordFilesOut(conditions) ? `A known program keeps access to password files reported. Add ${passwords}.` : '';
  }
  if (!known && !lowers) return '';
  const before = `Below priority ${DEFAULT_PRIORITY} this rule can run before the built-in rules.`;
  const otherwise = `or set priority ${DEFAULT_PRIORITY}.`;
  if (draft.action === 'suppress') return `${before} Such a rule cannot use Suppress: choose another action, ${otherwise}`;
  const program = conditions.some((c) => {
    if (c.field !== 'exe_path' || (c.op !== 'eq' && c.op !== 'in')) return false;
    const paths = [c.value].flat().map(String);
    return paths.length <= 2 && paths.every(isOneProgram);
  });
  if (!program) return `${before} Name the path of one or two programs that are not an interpreter, loader, shell, server or shared tool, ${otherwise}`;
  if (!conditions.some((c) => c.field === 'uid' && c.op === 'eq' && c.value === 0)) return `${before} Add the condition User ID equals 0, ${otherwise}`;
  if (!leavesPasswordFilesOut(conditions)) return `${before} Add ${passwords}, ${otherwise}`;
  return '';
}

export function emptyRuleDraft(): DetectionRuleDraft {
  return {
    name: '',
    description: '',
    enabled: true,
    action: 'suppress',
    conditions: [{ field: 'comm', op: 'eq', value: '' }],
    severity_override: null,
    priority: DEFAULT_PRIORITY,
    tags: '',
  };
}

function valueText(value: RuleCondition['value']): string {
  return Array.isArray(value) ? value.join(', ') : String(value ?? '');
}

export function draftFromRule(rule: DetectionRule): DetectionRuleDraft {
  return {
    name: rule.name,
    description: rule.description ?? '',
    enabled: rule.enabled,
    action: rule.action,
    conditions: (rule.conditions ?? []).map((c) => ({ field: c.field, op: c.op, value: valueText(c.value) })),
    severity_override: rule.severity_override ?? null,
    priority: rule.priority,
    tags: (rule.tags ?? []).join(', '),
  };
}

export interface RuleDraftResult {
  body?: Omit<CreateDetectionRuleBody, 'host_id'>;
  /** Form-level problem (name, priority, no conditions). */
  error?: string;
  /** Problem per condition index. */
  conditionErrors: Record<number, string>;
}

/** Whether an edit leaves what the rule matches and does as stored: only its name, description, tags or switch differ. */
function sameEffect(draft: DetectionRuleDraft, stored: DetectionRule): boolean {
  const effect = (d: DetectionRuleDraft) => JSON.stringify([d.action, d.priority, d.severity_override, d.conditions, isKnownProgramRule(d)]);
  return effect(draft) === effect(draftFromRule(stored));
}

/** Validates a draft and builds the create/update body. A stored rule keeps its effect even where a new one is refused. */
export function draftToBody(draft: DetectionRuleDraft, stored: DetectionRule | null = null): RuleDraftResult {
  const conditionErrors: Record<number, string> = {};
  const name = draft.name.trim();
  if (!name) return { error: 'Enter a rule name.', conditionErrors };
  if (!Number.isInteger(draft.priority) || draft.priority < 1 || draft.priority > 999) {
    return { error: 'Priority must be a whole number from 1 to 999.', conditionErrors };
  }
  if (draft.conditions.length === 0) return { error: 'Add at least one condition.', conditionErrors };
  const withSeverity = draft.action === 'escalate' || draft.action === 'downgrade';
  // The server requires the new severity for escalate and downgrade (DetectionRule.Validate).
  if (withSeverity && (draft.severity_override === null || !SEVERITY_LEVELS.some((s) => s.value === draft.severity_override))) {
    return { error: `Choose the severity to ${draft.action === 'escalate' ? 'raise' : 'lower'} matching events to.`, conditionErrors };
  }
  const conditions: RuleCondition[] = [];
  draft.conditions.forEach((condition, index) => {
    if (condition.value.trim() === '') {
      conditionErrors[index] = 'Enter a value.';
      return;
    }
    if (!opsForField(condition.field).some((op) => op.value === condition.op)) {
      conditionErrors[index] = `"${opLabel(condition.op)}" does not apply to ${fieldLabel(condition.field)}.`;
      return;
    }
    try {
      conditions.push({ field: condition.field, op: condition.op, value: conditionValue(condition.field, condition.op, condition.value) });
    } catch (error) {
      conditionErrors[index] = error instanceof Error ? error.message : 'Invalid value.';
    }
  });
  // The server refuses an args condition without event_name eq rename (DetectionRule.Validate).
  if (Object.keys(conditionErrors).length === 0 && !conditions.some((c) => c.field === 'event_name' && c.op === 'eq' && c.value === 'rename')) {
    draft.conditions.forEach((condition, index) => {
      if (condition.field === 'args') conditionErrors[index] = 'A condition on the rename destination needs the condition Event (syscall) name equals rename.';
    });
  }
  if (Object.keys(conditionErrors).length > 0) return { error: 'Fix the highlighted conditions.', conditionErrors };
  const problem = stored && sameEffect(draft, stored) ? '' : exceptionProblem(draft, conditions);
  if (problem) return { error: problem, conditionErrors };
  const body: Omit<CreateDetectionRuleBody, 'host_id'> = {
    name,
    description: draft.description.trim(),
    enabled: draft.enabled,
    action: draft.action,
    conditions,
    priority: draft.priority,
    tags: draft.tags.split(',').map((tag) => tag.trim()).filter(Boolean),
  };
  if (withSeverity && draft.severity_override !== null) body.severity_override = draft.severity_override;
  return { body, conditionErrors };
}

/** The checks of the built-in rules on what a service does. The server refuses them in a rule of the operator's own. */
const BEHAVIOUR_CHECKS: Readonly<Record<string, string>> = {
  login_service: 'A login service starts a program',
  server_start: 'A web server or database starts a program',
  script_host: 'PHP, Apache, PostgreSQL or mail starts a tool',
  temporary_start: 'A service starts a temporary file or a bare shell',
  made_permanent: 'A server or PHP service makes a file that runs again',
};

export function fieldLabel(field: string): string {
  if (field === 'behaviour') return 'Service behaviour';
  return DETECTION_FIELDS.find((f) => f.value === field)?.label ?? field;
}

export function opLabel(op: string): string {
  return DETECTION_OPS.find((o) => o.value === op)?.label ?? op;
}

/** A condition's value as text to read: a behaviour check in words, and an empty program path in a built-in rule as the event that carries none. */
export function shownValue({ field, value }: RuleCondition): string {
  if (field === 'behaviour') return BEHAVIOUR_CHECKS[valueText(value)] ?? valueText(value);
  if (field !== 'exe_path') return valueText(value);
  return [value].flat().map((v) => (v === '' ? 'no program path' : String(v))).join(', ');
}

/** One-line summary: `Process name (comm) equals "sshd" AND …`. */
export function formatConditions(conditions: readonly RuleCondition[] | null | undefined): string {
  return (conditions ?? [])
    // A behaviour check is a sentence of its own; field and operator would only push the rule name aside.
    .map((c) => (c.field === 'behaviour' ? shownValue(c) : `${fieldLabel(c.field)} ${opLabel(c.op)} "${shownValue(c)}"`))
    .join(' AND ');
}

export function severityLevelName(level: number | null | undefined): string {
  if (level === null || level === undefined) return '';
  return SEVERITY_LEVELS.find((s) => s.value === level)?.name ?? '';
}
