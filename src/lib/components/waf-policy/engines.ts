import type { PathRuleDraft, PolicyDraft, SemanticDraft, SemanticOverrideDraft } from './draft';

export const SEMANTIC_KEYS = [
  'sql', 'xss', 'cmd', 'php', 'python', 'lfi', 'ssrf', 'java',
  'nosql', 'ssti', 'xxe', 'deser', 'ldap', 'proto_pollution', 'jwt', 'graphql',
  'header_injection', 'open_redirect', 'prompt_injection', 'anomaly'
] as const;
export type SemanticKey = (typeof SEMANTIC_KEYS)[number];

export interface SemanticEngineMeta {
  key: SemanticKey;
  label: string;
  /** Default evidence thresholds of a threshold engine; 0 for an engine that has none. */
  defaultBlock: number;
  defaultSoft: number;
  /**
   * LDAP, prototype pollution, JWT, GraphQL, header and line-break injection, open redirect, prompt injection and
   * anomalies: the stored entry takes only `disabled` and `action`, no evidence thresholds.
   */
  switchOnly?: boolean;
  /** One plain sentence of what the engine finds, shown under its name. */
  summary: string;
  /** What happens while the engine is off, when "Requests are not checked for this." is not the whole story. */
  offNote?: string;
}

export const SEMANTIC_ENGINES: readonly SemanticEngineMeta[] = [
  { key: 'sql', label: 'SQL injection', defaultBlock: 4.0, defaultSoft: 2.5, summary: 'Injected SQL that changes a database query.' },
  { key: 'xss', label: 'Cross-site scripting', defaultBlock: 3.8, defaultSoft: 2.2, summary: 'Script and markup injected into pages, and server-side include directives.' },
  { key: 'cmd', label: 'Command injection', defaultBlock: 3.2, defaultSoft: 1.6, summary: 'Shell commands injected into a request, and server-side include commands.' },
  { key: 'php', label: 'PHP injection', defaultBlock: 3.2, defaultSoft: 1.6, summary: 'PHP code injected into a request.' },
  { key: 'python', label: 'Python injection', defaultBlock: 3.2, defaultSoft: 1.6, summary: 'Python code injected into a request.' },
  { key: 'lfi', label: 'Local file inclusion', defaultBlock: 3.2, defaultSoft: 1.5, summary: 'Path traversal, file inclusion and uploads named like scripts.' },
  { key: 'ssrf', label: 'Server-side request forgery', defaultBlock: 2.5, defaultSoft: 1.5, summary: 'Requests that make the server call internal addresses or probe hosts.' },
  { key: 'java', label: 'Java / EL injection', defaultBlock: 3.2, defaultSoft: 1.6, summary: 'Java code and expression language injection.' },
  { key: 'nosql', label: 'NoSQL injection', defaultBlock: 3.0, defaultSoft: 1.5, summary: 'NoSQL operators injected into a query.' },
  { key: 'ssti', label: 'Template injection (SSTI)', defaultBlock: 3.0, defaultSoft: 1.8, summary: 'Template syntax injected into a server-side template.' },
  { key: 'xxe', label: 'XML external entities (XXE)', defaultBlock: 2.5, defaultSoft: 1.5, summary: 'External entities, XPath injection and probes in XML.' },
  { key: 'deser', label: 'Deserialization', defaultBlock: 2.5, defaultSoft: 1.5, summary: 'Serialized objects that run code when they are read.' },
  { key: 'ldap', label: 'LDAP injection', defaultBlock: 0, defaultSoft: 0, switchOnly: true, summary: 'Injected filters in an LDAP query.' },
  { key: 'proto_pollution', label: 'Prototype pollution', defaultBlock: 0, defaultSoft: 0, switchOnly: true, summary: 'Keys that change the prototype of an object.' },
  { key: 'jwt', label: 'JWT attacks', defaultBlock: 0, defaultSoft: 0, switchOnly: true, summary: 'Forged or tampered JWT headers.' },
  { key: 'graphql', label: 'GraphQL introspection and batch limit', defaultBlock: 0, defaultSoft: 0, switchOnly: true, summary: 'Blocks a batch over the operation limit. Introspection queries are only logged.', offNote: 'A batch over the limit is no longer blocked and introspection is no longer logged.' },
  { key: 'header_injection', label: 'Header and line-break injection', defaultBlock: 0, defaultSoft: 0, switchOnly: true, summary: 'Blocks a mail or cache command behind a line break, and a header behind an encoded one. A header behind a plain line break is only logged.', offNote: 'Line breaks that inject a header or a command are no longer blocked or logged.' },
  { key: 'open_redirect', label: 'Open redirect', defaultBlock: 0, defaultSoft: 0, switchOnly: true, summary: 'Logs redirect parameters that name another site. It never blocks.', offNote: 'Open redirects are no longer logged.' },
  { key: 'prompt_injection', label: 'Prompt injection', defaultBlock: 0, defaultSoft: 0, switchOnly: true, summary: 'Blocks instructions aimed at a language model on its chat paths. Anywhere else they are only logged.', offNote: 'Chat paths of language models are no longer blocked.' },
  { key: 'anomaly', label: 'Anomalies and scanners', defaultBlock: 0, defaultSoft: 0, switchOnly: true, summary: 'Blocks scanner User-Agents. Control characters, odd long values and unseen query parameters are only logged.', offNote: 'Scanner User-Agents are no longer blocked, and the list of known query parameters keeps learning.' }
];

/**
 * Engines a path exception may override (semantic_override): every semantic
 * engine. The engines without evidence thresholds take only `disabled` and `action`.
 */
export const PATH_OVERRIDE_ENGINES: readonly SemanticEngineMeta[] = SEMANTIC_ENGINES;

export function semanticMeta(key: SemanticKey): SemanticEngineMeta {
  return SEMANTIC_ENGINES.find((engine) => engine.key === key)!;
}

// An engine has two stored keys, on `semantic_policies.<key>` (the policy) and on `semantic_override.<key>` (a path).
// `disabled: true` turns it off (the agent reports engine_disabled:<key>); `action: "log"` keeps it on and holds back
// what it would block, as a LOG decision (the agent reports engine_log_only:<key>). `action` is "block" or absent
// for Block. `disabled` wins over `action`. A path entry also replaces the engine's thresholds, so an entry carries
// them, and an entry without `action` inherits the policy's.

/**
 * What an engine does, in the words of the editor: Block (a detection of the engine can block a request), Log only
 * (the detection is recorded as LOG and the request goes on) or Off. The policy table and the path editor both build
 * their choice from this list.
 */
export const ENGINE_ACTIONS = [
  { value: 'block', label: 'Block' },
  { value: 'log', label: 'Log only' },
  { value: 'off', label: 'Off' }
] as const;
export type EngineAction = (typeof ENGINE_ACTIONS)[number]['value'];
type EngineActionOption = { value: EngineAction; label: string };

/** A path adds one more choice: the engine does what the policy says. */
export type EngineState = 'inherit' | EngineAction;
const INHERIT = { value: 'inherit', label: 'Inherit' } as const;

/** The stored `action` of an engine policy. */
export type StoredEngineAction = 'block' | 'log';

/**
 * Engines of which no detection blocks a request: they only record a LOG decision, so Block and Log only mean the same
 * for them and the editor offers one choice, Log. Every other engine can block, and a few of those also log a weaker
 * kind (see the sentence of each). Read from the agent source: wafio-agent-waf, crates/engine/src/fastscan.rs
 * scan_window, where only open redirect (15) produces no block result, and the three other engines with only a soft
 * result there block elsewhere (graphql batch limit and anomaly scanner User-Agents in crates/application/src/analyze.rs,
 * prompt injection on a chat path at analyze.rs:996). tests/engine-actions.test.ts pins this list.
 */
export const LOG_ONLY_ENGINES: readonly SemanticKey[] = ['open_redirect'];

/** The sentence under an engine that is on Log only. */
export const ENGINE_LOG_ONLY_NOTE = 'Detections are recorded as LOG and the request is let through.';

const optionOf = (value: EngineAction, key?: SemanticKey): EngineActionOption => {
  const option = ENGINE_ACTIONS.find((action) => action.value === value)!;
  return key && LOG_ONLY_ENGINES.includes(key) && value === 'log' ? { value, label: 'Log' } : option;
};

/** The choice of an engine in the policy: Block, Log only and Off, or Log and Off for an engine that never blocks. */
export function engineOptions(key: SemanticKey): EngineActionOption[] {
  const on = LOG_ONLY_ENGINES.includes(key) ? (['log'] as const) : (['block', 'log'] as const);
  return [...on, 'off' as const].map((value) => optionOf(value, key));
}

/** The choice of an engine on a rule path: Inherit, what it does when on, and Off. */
export function pathEngineOptions(key: SemanticKey): { value: EngineState; label: string }[] {
  return [INHERIT, ...engineOptions(key)];
}

/** What an engine does when it is on, from its stored action. */
function onActionOf(key: SemanticKey, action: StoredEngineAction | undefined): 'block' | 'log' {
  return LOG_ONLY_ENGINES.includes(key) || action === 'log' ? 'log' : 'block';
}

/** The action of an engine in the policy. */
export function engineActionOf(key: SemanticKey, engine: Pick<SemanticDraft, 'enabled' | 'action'>): EngineAction {
  return engine.enabled ? onActionOf(key, engine.action) : 'off';
}

/** The words for what an engine does in the policy (or "Off"). */
export function engineActionLabel(key: SemanticKey, engine: Pick<SemanticDraft, 'enabled' | 'action'>): string {
  return optionOf(engineActionOf(key, engine), key).label;
}

/** Sets what an engine does. Block drops a stored Log only; a stored "block" stays as the document had it. */
export function setEngineAction(key: SemanticKey, engine: Pick<SemanticDraft, 'enabled' | 'action'>, action: EngineAction): void {
  engine.enabled = action !== 'off';
  if (LOG_ONLY_ENGINES.includes(key) || action === 'off') return;
  if (action === 'log') engine.action = 'log';
  else if (engine.action === 'log') delete engine.action;
}

/** Policy engines that are switched off, in table order. */
export function enginesOff(draft: Pick<PolicyDraft, 'semantic'>): SemanticEngineMeta[] {
  return SEMANTIC_ENGINES.filter((meta) => !draft.semantic[meta.key]?.enabled);
}

/** Policy engines that are on and only log, in table order. Open redirect is not one of them: it never blocks. */
export function enginesLogOnly(draft: Pick<PolicyDraft, 'semantic'>): SemanticEngineMeta[] {
  return SEMANTIC_ENGINES.filter((meta) => !LOG_ONLY_ENGINES.includes(meta.key) && draft.semantic[meta.key]?.enabled && draft.semantic[meta.key].action === 'log');
}

/** The one-line warning that names the engines that are off ("2 engines are off: A, B."); empty when none is. */
export function enginesOffLine(engines: readonly { label: string }[], where = ''): string {
  if (engines.length === 0) return '';
  const count = engines.length === 1 ? '1 engine is' : `${engines.length} engines are`;
  return `${count} off${where}: ${engines.map((meta) => meta.label).join(', ')}.`;
}

/** The one-line notice that names the engines that only log ("2 engines only log: A, B."); empty when none does. */
export function enginesLogOnlyLine(engines: readonly { label: string }[], where = ''): string {
  if (engines.length === 0) return '';
  const count = engines.length === 1 ? '1 engine only logs' : `${engines.length} engines only log`;
  return `${count}${where}: ${engines.map((meta) => meta.label).join(', ')}.`;
}

/** The sentence under an engine that is off. */
export function engineOffNote(meta: Pick<SemanticEngineMeta, 'offNote'>): string {
  return meta.offNote ?? 'Requests are not checked for this.';
}

/**
 * What a rule path says about one engine: nothing (the policy decides), Block, Log only or off. An entry that is on and
 * names no action does what the policy does, which is Inherit while the policy has the engine on and the policy's
 * action while it has it off (the entry starts the engine).
 */
export function engineStateOf(rule: Pick<PathRuleDraft, 'semanticOverride'>, key: SemanticKey, policy: Pick<PolicyDraft, 'semantic'>): EngineState {
  const entry = rule.semanticOverride[key];
  if (!entry) return 'inherit';
  if (entry.disabled) return 'off';
  const global = policy.semantic[key];
  if (LOG_ONLY_ENGINES.includes(key)) return global.enabled ? 'inherit' : 'log';
  if (entry.action) return entry.action;
  return global.enabled ? 'inherit' : onActionOf(key, global.action);
}

/** A path entry that starts from the policy's values, so a choice for the path does not move thresholds. */
function entryFromPolicy(policy: Pick<PolicyDraft, 'semantic'>, key: SemanticKey, disabled: boolean): SemanticOverrideDraft {
  const meta = semanticMeta(key);
  const global = policy.semantic[key];
  if (meta.switchOnly) return { disabled, block: null, soft: null };
  return { disabled, block: global.block ?? meta.defaultBlock, soft: global.soft ?? meta.defaultSoft };
}

/**
 * Sets a path's choice for one engine. "Inherit" removes the entry (and so its thresholds). Block and Log only write
 * the action on the entry, Off writes `disabled` and drops the action, which it would override.
 */
export function setEngineState(rule: Pick<PathRuleDraft, 'semanticOverride'>, policy: Pick<PolicyDraft, 'semantic'>, key: SemanticKey, state: EngineState): void {
  if (state === 'inherit') {
    delete rule.semanticOverride[key];
    return;
  }
  const entry = (rule.semanticOverride[key] ??= entryFromPolicy(policy, key, state === 'off'));
  entry.disabled = state === 'off';
  // Open redirect never blocks, so its entry names no action: the choice is only on or off.
  if (state === 'off' || LOG_ONLY_ENGINES.includes(key)) delete entry.action;
  else entry.action = state;
}

/** Own values for an engine: an entry that keeps the engine on and inherits its action, starting from the policy's values. */
export function setOwnValues(rule: Pick<PathRuleDraft, 'semanticOverride'>, policy: Pick<PolicyDraft, 'semantic'>, key: SemanticKey, on: boolean): void {
  if (!on) delete rule.semanticOverride[key];
  else rule.semanticOverride[key] ??= entryFromPolicy(policy, key, false);
}

/** Whether a path gives a threshold engine values of its own: an entry that is on and names no action, or one whose values differ from the policy's. */
export function pathHasOwnValues(rule: Pick<PathRuleDraft, 'semanticOverride'>, policy: Pick<PolicyDraft, 'semantic'>): boolean {
  return SEMANTIC_ENGINES.some((meta) => {
    const entry = rule.semanticOverride[meta.key];
    if (meta.switchOnly || !entry || entry.disabled) return false;
    if (!entry.action) return true;
    const base = entryFromPolicy(policy, meta.key, false);
    return entry.block !== base.block || entry.soft !== base.soft;
  });
}

/** Engines a path holds on Log only by its own entry (not counting an entry that is off), in table order. */
export function pathEnginesLogOnly(rule: Pick<PathRuleDraft, 'semanticOverride'>): SemanticKey[] {
  return SEMANTIC_ENGINES.filter((meta) => !LOG_ONLY_ENGINES.includes(meta.key) && rule.semanticOverride[meta.key]?.disabled === false && rule.semanticOverride[meta.key]?.action === 'log').map((meta) => meta.key);
}

/**
 * Engines that do not run on a path: switched off by the path's override, or skipped by its detection tuning
 * (tuning is applied after the override, so a skip wins). Skipping every engine is "inspection off", not counted here.
 */
export function pathEnginesOff(rule: Pick<PathRuleDraft, 'semanticOverride' | 'tuning'>): SemanticKey[] {
  const skipped = new Set(rule.tuning.effect.skip_semantic);
  return SEMANTIC_ENGINES.filter((meta) => rule.semanticOverride[meta.key]?.disabled === true || skipped.has(meta.key)).map((meta) => meta.key);
}

/**
 * Evidence thresholds of the defaults a new project starts with (internal/engine/config.go defaultRulesJSON).
 * "Reset to default" restores these values. tests/waf-policy-form.test.ts checks them against the backend defaults
 * fixture so the two cannot drift apart.
 */
export const PROJECT_DEFAULT_SENSITIVITY = {
  sql: { block: 4.0, soft: 2.5 },
  xss: { block: 3.8, soft: 2.2 },
  cmd: { block: 3.2, soft: 1.6 },
  lfi: { block: 3.2, soft: 1.5 },
  ssrf: { block: 2.5, soft: 1.5 },
  php: { block: 3.2, soft: 1.6 },
  python: { block: 3.2, soft: 1.6 },
  java: { block: 3.2, soft: 1.6 },
  nosql: { block: 3.0, soft: 1.5 },
  ssti: { block: 3.0, soft: 1.8 },
  xxe: { block: 2.5, soft: 1.5 },
  deser: { block: 2.5, soft: 1.5 }
} as const;
