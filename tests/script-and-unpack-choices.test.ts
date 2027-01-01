/** An exemption by file ending and a body past the unpacking limits: absent keys stay absent, new ones get the choice. */
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import { renderComponent } from './support/ssr';
import { draftFromRules, newPathRule, pathRuleFromRaw, pathRuleToJson, rulesFromDraft, toJsonValue, type Json } from '../src/lib/components/waf-policy/model';
import { diffPolicy } from '../src/lib/components/waf-policy/review';
import { fileEndingNote } from '../src/lib/components/rules/path-pattern';

const { WafPolicyForm } = await import('../src/lib/components/waf-policy/waf-policy-form.svelte');
const section = async (name: string, rules: Json) => {
  const { default: Section } = await import(`../src/lib/components/waf-policy/${name}.svelte`);
  return renderComponent(Section, { form: WafPolicyForm.fromRules(rules) } as never);
};
const saved = (rules: Json) => toJsonValue(rulesFromDraft(draftFromRules(rules), rules)) as Json;

const css: Json = { path: '\\.css$', match: 'regex', inspection_off: true };

describe('an exemption by file ending', () => {
  test('stored without the key stays so, and one switch changes it', () => {
    const rule = pathRuleFromRaw(css);
    expect(rule.matchScript).toBe(false);
    expect(pathRuleToJson(rule)).not.toHaveProperty('match_script');
    rule.matchScript = true;
    const on = pathRuleToJson(rule);
    expect(on.match_script).toBe(true);
    expect(pathRuleToJson(pathRuleFromRaw(on))).toEqual(on);
    rule.matchScript = false;
    expect(pathRuleToJson({ ...rule, raw: on }).match_script).toBe(false);
    const change = diffPolicy(draftFromRules({ path_exceptions: [css] }), draftFromRules({ path_exceptions: [on] }));
    expect(JSON.stringify(change)).toContain('script that runs');
  });

  test('made in the dashboard asks for the script', () => {
    const rule = { ...newPathRule(), path: '\\.css$', match: 'regex' as const, inspectionOff: true };
    expect(pathRuleToJson(rule).match_script).toBe(true);
  });

  test('a stored rule that becomes one gets the key with it', () => {
    const rule = pathRuleFromRaw({ path: '/static', match: 'prefix', inspection_off: true });
    expect(pathRuleToJson(rule)).not.toHaveProperty('match_script');
    Object.assign(rule, { path: '\\.css$', match: 'regex' });
    expect(pathRuleToJson(rule).match_script).toBe(true);
  });

  test('other rules get no key', () => {
    for (const change of [
      { path: '/api/', match: 'prefix', inspectionOff: true },
      { path: '/a.css', match: 'exact', inspectionOff: true },
      { path: '^/api/', match: 'regex', inspectionOff: true },
      { path: '\\.css$', match: 'regex' },
      { path: '\\.css$', match: 'regex', inspectionOff: true, block: { status: 403, message: '' } }
    ] as const) {
      expect(pathRuleToJson({ ...newPathRule(), ...change })).not.toHaveProperty('match_script');
    }
  });

  test('the list names a stored one and offers the switch', async () => {
    const html = await section('PathRulesSection', { path_exceptions: [css] });
    expect(html).toContain('go by file ending alone');
    expect(html).toContain('Check the script too');
    expect(await section('PathRulesSection', { path_exceptions: [{ ...css, match_script: true }] })).not.toContain('go by file ending alone');
  });

  test('the pattern preview keeps its note only while the script is not checked', () => {
    expect(fileEndingNote('\\.css$', 'regex', false, false)).toContain('FastCGI');
    expect(fileEndingNote('\\.css$', 'regex', false, true)).toBe('');
  });
});

describe('a compressed body past the unpacking limits', () => {
  const WARNING = 'is not read in full and still reaches the application';

  test('stored without the key stays so and is named', async () => {
    expect(draftFromRules({}).engines.refusePastLimit).toBe(false);
    expect(JSON.stringify(saved({}))).not.toContain('on_decompress_limit');
    expect(await section('ProtectionSection', {})).toContain(WARNING);
  });

  test('one switch writes block, and turning it back off writes log', async () => {
    const draft = draftFromRules({});
    draft.engines.refusePastLimit = true;
    const on = toJsonValue(rulesFromDraft(draft, {})) as Json;
    expect(on).toMatchObject({ semantic_policies: { on_decompress_limit: 'block' } });
    expect(await section('ProtectionSection', on)).not.toContain(WARNING);
    const back = draftFromRules(on);
    back.engines.refusePastLimit = false;
    expect(toJsonValue(rulesFromDraft(back, on))).toMatchObject({ semantic_policies: { on_decompress_limit: 'log' } });
    expect(saved({ semantic_policies: { on_decompress_limit: 'log' } })).toMatchObject({ semantic_policies: { on_decompress_limit: 'log' } });
    expect(JSON.stringify(diffPolicy(draftFromRules({}), draftFromRules(on)))).toContain('past the unpacking limits');
  });

  test('a new project document shows it on', () => {
    expect(draftFromRules({ semantic_policies: { on_decompress_limit: 'block' } }).engines.refusePastLimit).toBe(true);
  });
});
