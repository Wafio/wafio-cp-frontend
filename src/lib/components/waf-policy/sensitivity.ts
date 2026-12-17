import type { PathRuleDraft, PolicyDraft } from './draft';
import { SEMANTIC_ENGINES, type SemanticEngineMeta, setOwnValues } from './engines';

/** What a path chooses for the sensitivity of an engine: the policy's values, a level, or a pair that is no level. */
export type PathSensitivity = 'policy' | SensitivityLevel | 'custom';

/** The sensitivity choice of a path for an engine. An entry that is off, or no entry, follows the policy. */
export function pathSensitivityOf(rule: Pick<PathRuleDraft, 'semanticOverride'>, meta: SemanticEngineMeta): PathSensitivity {
  const entry = rule.semanticOverride[meta.key];
  if (!entry || entry.disabled) return 'policy';
  return sensitivityLevelOf(meta, entry.block, entry.soft);
}

/**
 * Sets the sensitivity choice of a path. 'policy' drops the path's own values (setOwnValues); a level gives the path
 * an entry with the values of that level. 'custom' is a state, not a choice, and changes nothing.
 */
export function setPathSensitivity(rule: Pick<PathRuleDraft, 'semanticOverride'>, policy: Pick<PolicyDraft, 'semantic'>, meta: SemanticEngineMeta, choice: PathSensitivity): void {
  if (choice === 'custom') return;
  if (choice === 'policy') return setOwnValues(rule, policy, meta.key, false);
  setOwnValues(rule, policy, meta.key, true);
  const entry = rule.semanticOverride[meta.key]!;
  const values = sensitivityValues(meta, choice);
  entry.block = values.block;
  entry.soft = values.soft;
}

/** Engines with evidence thresholds; the others take only a switch. */
export const SENSITIVITY_ENGINES: readonly SemanticEngineMeta[] = SEMANTIC_ENGINES.filter((meta) => !meta.switchOnly);

/**
 * The three sensitivity levels of an engine. Balanced is the default pair of evidence values (defaultBlock and
 * defaultSoft). Strict asks for about a fifth less evidence and Relaxed for about a quarter more. The pairs below are the
 * ones the levels were measured with; the stored policy holds the numbers only.
 */
export const SENSITIVITY_LEVELS = [
  { value: 'relaxed', label: 'Relaxed' },
  { value: 'balanced', label: 'Balanced' },
  { value: 'strict', label: 'Strict' }
] as const;
export type SensitivityLevel = (typeof SENSITIVITY_LEVELS)[number]['value'];

/**
 * [block, soft] per engine key. Local file inclusion keeps its Balanced block value at Strict and only logs more: any
 * lower block value blocked about ninety more normal requests of the blazehttp sample set.
 */
const STRICT_VALUES: Record<string, readonly [number, number]> = {
  sql: [3.2, 2.0], xss: [3.0, 1.8], cmd: [2.6, 1.3], php: [2.6, 1.3], python: [2.6, 1.3], lfi: [3.2, 1.2],
  ssrf: [2.0, 1.2], java: [2.6, 1.3], nosql: [2.4, 1.2], ssti: [2.4, 1.4], xxe: [2.0, 1.2], deser: [2.0, 1.2]
};
const RELAXED_VALUES: Record<string, readonly [number, number]> = {
  sql: [5.0, 3.1], xss: [4.8, 2.8], cmd: [4.0, 2.0], php: [4.0, 2.0], python: [4.0, 2.0], lfi: [4.0, 1.9],
  ssrf: [3.1, 1.9], java: [4.0, 2.0], nosql: [3.8, 1.9], ssti: [3.8, 2.2], xxe: [3.1, 1.9], deser: [3.1, 1.9]
};

/** The evidence values an engine has at a level. */
export function sensitivityValues(meta: SemanticEngineMeta, level: SensitivityLevel): { block: number; soft: number } {
  if (level === 'balanced') return { block: meta.defaultBlock, soft: meta.defaultSoft };
  const [block, soft] = (level === 'strict' ? STRICT_VALUES : RELAXED_VALUES)[meta.key];
  return { block, soft };
}

/** The level a pair of evidence values is, or 'custom' when it is none of the three (an empty field is the default). */
export function sensitivityLevelOf(meta: SemanticEngineMeta, block: number | null | undefined, soft: number | null | undefined): SensitivityLevel | 'custom' {
  const b = block ?? meta.defaultBlock;
  const so = soft ?? meta.defaultSoft;
  if (meta.switchOnly) return 'balanced';
  for (const level of SENSITIVITY_LEVELS) {
    const v = sensitivityValues(meta, level.value);
    if (v.block === b && v.soft === so) return level.value;
  }
  return 'custom';
}

/** Number of engines whose block or soft threshold differs from its default (an empty field is the default). */
export function customSensitivityCount(draft: Pick<PolicyDraft, 'semantic'>): number {
  return SENSITIVITY_ENGINES.filter((meta) => {
    const s = draft.semantic[meta.key];
    return (s.block ?? meta.defaultBlock) !== meta.defaultBlock || (s.soft ?? meta.defaultSoft) !== meta.defaultSoft;
  }).length;
}

/** Puts the thresholds of every threshold engine back to their defaults. */
export function resetSensitivity(draft: Pick<PolicyDraft, 'semantic'>): void {
  for (const meta of SENSITIVITY_ENGINES) {
    draft.semantic[meta.key].block = meta.defaultBlock;
    draft.semantic[meta.key].soft = meta.defaultSoft;
  }
}
