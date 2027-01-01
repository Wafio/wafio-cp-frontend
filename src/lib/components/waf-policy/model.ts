/**
 * WAF policy draft model.
 *
 * `draftFromRules()` turns a saved `rules_json` into a typed, form-friendly
 * draft; `rulesFromDraft()` writes a draft back on top of the original rules
 * with `mergeWafRules`, so every key the form does not know (future fields,
 * method/route tuning, unknown categories, unknown path-rule keys) survives a
 * save. Pure functions only; the reactive wrapper is WafPolicyForm.
 *
 * Numbers edited in `<input type="number">` are `number | null` (null = the
 * field is empty); validation reports empty required fields before a save.
 *
 * The parts live in draft.ts (types), engines.ts (engine catalogue and
 * switches), sensitivity.ts, path-rules.ts, good-bots.ts, from-rules.ts and to-rules.ts;
 * this file re-exports what callers use.
 */
export * from './draft';
export * from './engines';
export * from './sensitivity';
export * from './path-rules';
export * from './good-bots';
export * from './from-rules';
export * from './to-rules';
export { joinLines, splitLines, parseEngineByteSize, formatEngineByteSize } from './helpers';
