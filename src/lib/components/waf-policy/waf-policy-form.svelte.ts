/**
 * WafPolicyForm, reactive state of the WAF policy editor.
 *
 *   const form = WafPolicyForm.fromRules(rules, { includeWebSocket: true });
 *   <input bind:value={form.draft.bot.scoreThreshold} />
 *   form.isDirty, form.changes, form.issues          // reactive
 *   await onSave({ rules_json: form.toRules() });
 *   form.markSaved();
 *
 * `toRules()` writes the draft on top of the rules it was loaded from, so
 * keys the form does not manage survive; `fromRules(form.toRules())` gives
 * the same draft back (tests/waf-policy-form.test.ts).
 */
import { createDirtyTracker, deepEqual, type ConfirmFn, type DirtyTracker } from '../../dirty.svelte';
import {
  draftFromRules,
  rulesFromDraft,
  toJsonValue,
  type Json,
  type PolicyDraft,
  type PolicyOptions,
  type ResponsesDraft
} from './model';
import { validatePolicy, fieldId, refusedIssue, type PolicyIssue, type SectionId, type ValidationContext } from './validate';
import { diffPolicy, type PolicyChange } from './review';
import { RULE_KEYS, type TemplateKey } from './responses';
import type { TypedChallengeKeys } from './draft';
import type { ConfigSecretFlags } from '../../api';
import type { InspectionScope } from '../../inspection';

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/** Draft path lookup ("bot.scoreThreshold"). */
export function readPath(source: unknown, path: string): unknown {
  let current: unknown = source;
  for (const key of path.split('.')) {
    if (current === null || current === undefined || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

/** An address limit of 0 and an empty one are both none. */
const comparable = (draft: PolicyDraft): PolicyDraft => ({ ...draft, flood: { ...draft.flood, maxPerAddress: draft.flood.maxPerAddress || null } });

/** The agent uses no entry of such a list, so its error shows before any edit. */
const SHOWN_AT_LOAD = new Set(['bot.uaBlocklist', 'bot.uaAllowlist']);

/** A provider's two keys are asked for as soon as the provider is picked. */
const SHOWN_WITH: Record<string, string> = { 'challenge.siteKey': 'challenge.type', 'challenge.secretKey': 'challenge.type' };

export class WafPolicyForm {
  /** Editable draft; bind inputs directly to its fields. */
  draft = $state<PolicyDraft>(draftFromRules({}));
  /** Set after a save attempt: every issue is shown, not only those of edited fields. */
  submitted = $state(false);
  /** Country codes known to the server (upper case), for validation. */
  countryCodes = $state.raw<ReadonlySet<string>>(new Set());
  /** Credential flags of the loaded config; secrets_redacted = viewer read, never save. */
  secrets = $state.raw<ConfigSecretFlags | null>(null);
  /** Challenge keys of the types looked at since the last load or save. */
  typedKeys: TypedChallengeKeys = {};
  /** Application or project defaults: whom the inspection texts talk about. */
  engineScope = $state<InspectionScope>('project');
  /** The server's refusal of the last save and the value it refused; shown at that field until the value changes. */
  #refused = $state.raw<{ issue: NonNullable<ReturnType<typeof refusedIssue>>; value: string } | null>(null);
  /** A section/group the error summary asks to reveal (e.g. open "Advanced scoring"). */
  reveal = $state<{ section: SectionId; group?: string; seq: number } | null>(null);

  readonly options: Readonly<PolicyOptions>;
  #original = $state.raw<Json>({});
  #tracker: DirtyTracker<PolicyDraft>;
  #confirm: ConfirmFn | undefined;

  readonly isDirty: boolean = $derived.by(() => this.#tracker.isDirty);
  readonly #checked: PolicyIssue[] = $derived.by(() =>
    validatePolicy(this.draft, { countryCodes: this.countryCodes, includeWebSocket: this.options.includeWebSocket, stored: this.#tracker.baseline })
  );
  /** What holds up a save. */
  readonly issues: PolicyIssue[] = $derived(this.#checked.filter((issue) => !issue.note));
  readonly changes: PolicyChange[] = $derived.by(() =>
    this.#tracker.isDirty ? diffPolicy(this.#tracker.baseline, $state.snapshot(this.draft) as PolicyDraft, { includeWebSocket: this.options.includeWebSocket }) : []
  );
  readonly changeCount: number = $derived(this.changes.length);

  constructor(rules: Json | null | undefined, options: PolicyOptions = {}) {
    this.options = { ...options };
    this.#original = clone(rules ?? {});
    this.draft = draftFromRules(this.#original);
    this.#tracker = createDirtyTracker(() => this.draft, {
      equals: (a, b) => deepEqual(comparable(a), comparable(b)),
      confirm: (message) => (this.#confirm ? this.#confirm(message) : typeof window !== 'undefined' && typeof window.confirm === 'function' ? window.confirm(message) : true)
    });
  }

  /** Prompt used by confirmDiscard() and the navigation guard (default window.confirm). */
  setConfirm(confirm: ConfirmFn | undefined): void {
    this.#confirm = confirm;
  }

  static fromRules(rules: Json | null | undefined, options: PolicyOptions = {}): WafPolicyForm {
    return new WafPolicyForm(rules, options);
  }

  /** The rules the form was loaded from (read-only copy). */
  get original(): Json {
    return this.#original;
  }

  get baseline(): PolicyDraft {
    return this.#tracker.baseline;
  }

  /**
   * Whether a response template is the customer's own: one the control plane names in `own_pages`, or one changed
   * since the last save. A control plane that sends no names counts every text.
   */
  ownTemplate(key: TemplateKey, responses: ResponsesDraft = this.draft.responses): boolean {
    const value = responses[key].trim();
    const own = this.secrets?.own_pages;
    return value !== '' && (!own || own.includes(RULE_KEYS[key]) || value !== this.baseline.responses[key].trim());
  }

  /** rules_json to save: the draft written on top of the loaded rules (no `undefined` members). */
  toRules(): Json {
    return toJsonValue(rulesFromDraft($state.snapshot(this.draft) as PolicyDraft, this.#original, this.options));
  }

  /** Validation with an explicit context (tests); the reactive list is `issues`. */
  validate(ctx: ValidationContext = {}): PolicyIssue[] {
    return validatePolicy(this.draft, { countryCodes: this.countryCodes, includeWebSocket: this.options.includeWebSocket, stored: this.#tracker.baseline, ...ctx }).filter((issue) => !issue.note);
  }

  /** Field changed since load/save (its errors show before the first save attempt). */
  isChanged(path: string): boolean {
    return JSON.stringify(readPath(this.draft, path)) !== JSON.stringify(readPath(this.#tracker.baseline, path));
  }

  /** Visible error for a draft path, or undefined. */
  error(path: string): string | undefined {
    return this.visibleIssues.find((issue) => issue.path === path)?.message;
  }

  /** What to know about a stored value, or ''. */
  note(path: string): string {
    const found = this.#checked.find((issue) => issue.note && issue.path === path);
    return found ? `Note: ${found.message}` : '';
  }

  /** Visible issues (all after a save attempt, otherwise those of edited fields and of stored values without effect). */
  get visibleIssues(): PolicyIssue[] {
    const issues = this.submitted ? this.issues : this.issues.filter((issue) => SHOWN_AT_LOAD.has(issue.path) || this.isChanged(issue.path) || this.isChanged(SHOWN_WITH[issue.path] ?? issue.path));
    return this.refused ? [...issues, this.refused] : issues;
  }

  /** The refusal of the last save, while the value it names is still the refused one. */
  get refused() {
    const refused = this.#refused;
    return refused && JSON.stringify(readPath(this.draft, refused.issue.path)) === refused.value ? refused.issue : null;
  }

  /** Keeps what the server said about a save (null: forget it). */
  refuse(message: string | null): void {
    const issue = message ? refusedIssue(message) : null;
    this.#refused = issue ? { issue, value: JSON.stringify(readPath(this.draft, issue.path)) } : null;
  }

  issueCount(section: SectionId): number {
    return this.visibleIssues.filter((issue) => issue.section === section).length;
  }

  changedSection(section: SectionId): boolean {
    return this.changes.some((change) => change.section === section);
  }

  /** Plain copy of the current draft (e.g. the state being saved). */
  snapshot(): PolicyDraft {
    return clone($state.snapshot(this.draft) as PolicyDraft);
  }

  /**
   * Makes the saved state the baseline after a successful save: `draft` is
   * the snapshot taken when the save started (edits typed while it was in
   * flight stay unsaved); without it the current draft is used.
   */
  markSaved(rules?: Json, draft?: PolicyDraft): void {
    if (rules) this.#original = clone(rules);
    if (draft) this.#tracker.reset(draft);
    else this.#tracker.reset();
    this.typedKeys = {};
    this.submitted = false;
    this.#refused = null;
  }

  /**
   * Replaces the loaded rules in place (reload after a conflict, a restore
   * or a new revision from the page). Unsaved edits are dropped; the same
   * instance keeps its navigation guard.
   */
  load(rules: Json | null | undefined): void {
    this.#original = clone(rules ?? {});
    this.draft = draftFromRules(this.#original);
    this.#tracker.reset();
    this.typedKeys = {};
    this.submitted = false;
    this.#refused = null;
    this.reveal = null;
  }

  /** Restores the last saved draft. */
  discard(): void {
    this.draft = clone(this.#tracker.baseline);
    this.typedKeys = {};
    this.submitted = false;
    this.#refused = null;
  }

  /** Asks the error summary target's section to show the control (opens a collapsed group). */
  revealIssue(issue: Pick<PolicyIssue, 'section' | 'group'>): void {
    this.reveal = { section: issue.section, group: issue.group, seq: (this.reveal?.seq ?? 0) + 1 };
  }

  /** True when not dirty or the operator agrees to discard. */
  confirmDiscard(message?: string): Promise<boolean> {
    return this.#tracker.confirmDiscard(message);
  }

  /** Navigation guard; call during component initialisation. */
  guardNavigation(): void {
    this.#tracker.guardNavigation();
  }
}

export { fieldId };
