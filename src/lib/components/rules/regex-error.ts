// The control plane reports per rule why a regex (condition or tuning
// target) is invalid or over the program budget. Agents drop such a rule at
// bundle load, so the dashboard flags it as not applied.
import type { CustomRule } from '#lib/api.js';
import { ALL_TRANSFORMS, agentReadsField, conditionMeaning, isKnownOperator } from './registry';

/** The trimmed regex_error, or "" when the rule is usable. */
export function ruleRegexError(rule: Pick<CustomRule, 'regex_error'> | null | undefined): string {
  return typeof rule?.regex_error === 'string' ? rule.regex_error.trim() : '';
}

/** User-facing notice for an affected rule, or "" when there is none. */
export function regexNotAppliedMessage(rule: Pick<CustomRule, 'regex_error'> | null | undefined): string {
  const err = ruleRegexError(rule);
  return err ? `Not applied by agents: ${err}` : '';
}

/** The spelling_error as a sentence, or "" when every name is known. */
export function spellingNote(rule: Pick<CustomRule, 'spelling_error'> | null | undefined): string {
  const err = typeof rule?.spelling_error === 'string' ? rule.spelling_error.trim() : '';
  return err ? `${err[0].toUpperCase()}${err.slice(1)}.` : '';
}

/** Whether the rule has a name that no save corrects: one that other case or spacing does not make a known one. */
export function hasUnknownName(rule: Pick<CustomRule, 'mode' | 'conditions' | 'tuning'> | null | undefined): boolean {
  const conditions = (rule?.mode === 'tuning' ? rule.tuning?.scope.conditions : rule?.conditions) ?? [];
  return conditions.some(
    (c) =>
      !agentReadsField(c.field) ||
      !isKnownOperator(conditionMeaning(c).operator) ||
      (c.transforms ?? []).some((t) => !ALL_TRANSFORMS.includes(t.trim().toLowerCase()))
  );
}
