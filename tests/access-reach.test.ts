/** Settings whose absent key keeps the behaviour a stored policy has, while anything new gets the better one. */
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import { renderComponent } from './support/ssr';
import { accessStopsAtLongerPaths, draftFromRules, newPathRule, pathRuleFromRaw, pathRuleToJson, rulesFromDraft, toJsonValue, type Json } from '../src/lib/components/waf-policy/model';
import { diffPolicy } from '../src/lib/components/waf-policy/review';

const { WafPolicyForm } = await import('../src/lib/components/waf-policy/waf-policy-form.svelte');
const section = async (name: string, rules: Json, props: Record<string, unknown> = {}) => {
  const { default: Section } = await import(`../src/lib/components/waf-policy/${name}.svelte`);
  return renderComponent(Section, { form: WafPolicyForm.fromRules(rules), ...props } as never);
};
const KEY = 'a'.repeat(64);

describe('a stored path rule', () => {
  const stored: Json = {
    path: '/admin', match: 'prefix', ip_rules: { mode: 'allowlist', ips: ['203.0.113.7'] },
    rate_limit: { max_requests: 5, window_sec: 60 },
    field_rules: [{ field: 'card', source: 'body.json', action: 'encrypt_aes', aes_key: KEY }]
  };

  test('gets none of the new keys from a save', () => {
    const saved = pathRuleToJson(pathRuleFromRaw(stored));
    expect(saved).toMatchObject(stored);
    expect(saved).not.toHaveProperty('access_below');
    expect(saved.rate_limit).toEqual(stored.rate_limit);
    expect((saved.field_rules as Json[])[0]).not.toHaveProperty('on_failure');
  });

  test('takes each new behaviour with one switch and shows it in the review', () => {
    const rule = pathRuleFromRaw(stored);
    rule.accessBelow = true;
    rule.rateLimit!.ipv6Network = true;
    rule.fieldRules[0].refuseOnFailure = true;
    const saved = pathRuleToJson(rule);
    expect(saved).toMatchObject({ access_below: true, rate_limit: { ipv6_network: true }, field_rules: [{ on_failure: 'refuse' }] });
    expect(pathRuleToJson(pathRuleFromRaw(saved))).toEqual(saved);
    const before = draftFromRules({ path_exceptions: [stored] });
    const text = JSON.stringify(diffPolicy(before, draftFromRules({ path_exceptions: [saved] })));
    for (const part of ['reach of the access rules', 'rate limit', 'field rules']) expect(text).toContain(part);
  });

  test('without access rules gets the new reach with its first one', () => {
    const rule = pathRuleFromRaw({ path: '/a', match: 'prefix', body_size_limit: 100 });
    expect(pathRuleToJson(rule)).not.toHaveProperty('access_below');
    rule.block = { status: 403, message: '' };
    expect(pathRuleToJson(rule).access_below).toBe(true);
  });
});

test('a new path rule holds on longer paths; kept open is written only when chosen', () => {
  const rule = { ...newPathRule(), path: '/admin', block: { status: 403, message: '' } };
  expect(pathRuleToJson(rule)).toMatchObject({ access_below: true });
  expect(pathRuleToJson(rule)).not.toHaveProperty('access_open');
  expect(pathRuleToJson({ ...newPathRule(), path: '/admin/health', accessOpen: true })).toMatchObject({ access_open: true });
});

describe('the list of rule paths', () => {
  const rules = { path_exceptions: [{ path: '/admin', match: 'prefix', block: { status: 403 } }, { path: '/admin/api', match: 'prefix', body_size_limit: 100 }] };

  test('names the stored rules whose access rules stop at a longer path, and offers one button', async () => {
    const html = await section('PathRulesSection', rules);
    expect(html).toContain('stop where a more specific rule path matches');
    expect(html).toContain('Hold on longer paths too');
  });

  test('keeps naming held rules while the agent of the application does not apply the choice', async () => {
    const held = { path_exceptions: [{ ...rules.path_exceptions[0], access_below: true }, rules.path_exceptions[1]] };
    expect(await section('PathRulesSection', held, { agentBehind: true })).toContain('does not apply this yet');
    expect(await section('PathRulesSection', held)).not.toContain('does not apply this yet');
  });

  test('says nothing for one rule alone, or for rules that hold below', async () => {
    expect(accessStopsAtLongerPaths(draftFromRules({ path_exceptions: rules.path_exceptions.slice(0, 1) }).pathRules)).toEqual([]);
    const held = { path_exceptions: [{ ...rules.path_exceptions[0], access_below: true }, rules.path_exceptions[1]] };
    expect(await section('PathRulesSection', held)).not.toContain('Hold on longer paths too');
  });
});

describe('Monitor mode and the browser check', () => {
  test('a stored check without the key is named as still answering, and a save adds no key', async () => {
    const rules = { challenge: { enabled: true } };
    expect(await section('ChallengeSection', rules)).toContain('Visitors of an application in Monitor mode still get the check page.');
    expect(await section('ChallengeSection', { challenge: { enabled: true, follow_mode: true } })).not.toContain('still get the check page');
    expect(toJsonValue(rulesFromDraft(draftFromRules(rules), rules)).challenge).not.toHaveProperty('follow_mode');
  });

  test('IP reputation alone names it only when one level shows a check page', async () => {
    const only = (level2: boolean) => ({ challenge: { ip_rep_enabled: true, ip_rep_block_level1: true, ip_rep_block_level2: level2 } });
    expect(await section('ChallengeSection', only(true))).not.toContain('still get the check page');
    expect(await section('ChallengeSection', only(false))).toContain('still get the check page');
  });

  test('the three keys are written once they are chosen', () => {
    const draft = draftFromRules({});
    draft.challenge.followMode = draft.flood.ipv6Network = draft.blockPolicy.ipv6Network = true;
    expect(toJsonValue(rulesFromDraft(draft, {}))).toMatchObject({ challenge: { follow_mode: true }, l7_flood: { ipv6_network: true }, block_policy: { ipv6_network: true } });
  });
});
