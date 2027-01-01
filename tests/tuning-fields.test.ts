// An exemption for named body fields: from a decision to the saved rule, what stays
// unchosen, what a stored rule shows, and the display of names a sender chose.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import type { CustomRule, WAFDecisionRow } from '../src/lib/api';
import { cleanFields, effectSentences, fieldError, fieldLabel, publicWarning, shownText, toField } from '../src/lib/tuning-target';
import { tuningDraftFromDecision, tuningRuleSearch, unnamedFieldNote } from '../src/lib/components/apps/decision-actions';
import { tuningPrefillRule, tuningPrefillSource } from '../src/lib/components/rules/tuning-prefill';
import { buildTuningPayload, emptyTuningState, emptyConditionRow, tuningFromRule, tuningStateError } from '../src/lib/components/rules/registry';
import { tuningSummary, tuningTurnsInspectionOff } from '../src/lib/components/rules/rule-risk';
import { emptyTuning, tuningFromRaw, tuningToJson } from '../src/lib/components/waf-policy/path-rules';
import { pathEnginesOff } from '../src/lib/components/waf-policy/engines';
import { checkImportEntry } from '../src/lib/custom-rules-io';
import { renderComponent } from './support/ssr';

Bun.plugin({
  name: 'app-environment-stub-fields',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { default: DecisionReview } = await import('../src/lib/components/rules/DecisionReview.svelte');
const { default: TuningTab } = await import('../src/lib/components/rules/TuningTab.svelte');

const decision = (over: Partial<WAFDecisionRow> = {}) =>
  ({
    id: 9, method: 'POST', host: 'blog.example.com', uri: '/wp-json/wp/v2/posts/12?_locale=user', remote_addr: '203.0.113.9',
    action: 'block', score: 90, categories: ['XSS'], match_detail: 'xss:tag', signed_in: true, ...over,
  }) as unknown as WAFDecisionRow;

const prefill = (d: WAFDecisionRow) => {
  const params = new URLSearchParams(tuningRuleSearch(tuningDraftFromDecision(d, 'app-1')));
  return { rule: tuningPrefillRule(params, 'app-1') as CustomRule, source: tuningPrefillSource(params) };
};

const hostile = 'json:/<img src=x onerror=alert(1)>';

describe('a decision that names a field', () => {
  const named = decision({ tuning_components: ['json:/content'], tuning_engines: ['cmd', 'xss', 'sql', 'unknown_engine'] });

  test('saves an exemption for that field and every engine the decision lists', () => {
    const { rule, source } = prefill(named);
    const state = tuningFromRule(rule);
    expect(state.target).toBe('fields');
    expect(tuningStateError(state)).toBeNull();
    const { scope, ...effect } = buildTuningPayload(state);
    expect(scope.conditions.map((c) => [c.field, c.value])).toEqual([['path', '/wp-json/wp/v2/posts/12'], ['method', 'POST']]);
    expect(effect).toEqual({
      target: { components: ['json:/content'], match: 'exact' },
      effect: { skip_semantic_in_target: ['cmd', 'xss', 'sql'] },
    });
    expect(source).toEqual({ decision: '9', from: '203.0.113.9', host: 'blog.example.com', path: '/wp-json/wp/v2/posts/12', signedIn: true });
  });

  test('a stored exemption opens and saves unchanged, turns nothing off and reads apart from a whole-request rule', () => {
    const tuning = buildTuningPayload(tuningFromRule(prefill(named).rule));
    expect(buildTuningPayload(tuningFromRule({ tuning } as CustomRule))).toEqual(tuning);
    expect(tuningTurnsInspectionOff(tuning)).toBe(false);
    expect(tuningSummary(tuning)).toBe('only field "content" of the JSON body: skip Command injection, XSS, SQL injection');
    expect(tuningSummary({ ...tuning, target: { components: [], match: 'exact' }, effect: { skip_semantic: ['xss'] } })).toBe('whole request: skip XSS');
  });
});

describe('a decision that names no field', () => {
  test('prefills engines only, and the editor saves nothing until the operator chooses', () => {
    const { rule } = prefill(decision({ tuning_components: [], tuning_engines: [] }));
    expect(rule.tuning?.target.components).toEqual([]);
    expect(rule.tuning?.effect).toEqual({ skip_semantic: ['xss'] });
    const state = tuningFromRule(rule);
    state.target = ''; // what the editor does for a rule from a decision
    expect(tuningStateError(state)).toContain('Choose what to leave unchecked');
  });

  test('a new rule starts with nothing chosen, and a field choice needs a field and an engine', () => {
    const state = emptyTuningState();
    expect(state.target).toBe('');
    state.scopeConditions = [emptyConditionRow()];
    state.target = 'fields';
    expect(tuningStateError(state)).toContain('field');
    state.fields = ['form:body'];
    state.skipSemantic = ['*'];
    expect(tuningStateError(state)).toContain('engine');
  });
});

describe('field names', () => {
  test('are bounded and well formed', () => {
    expect(cleanFields(['json:/a', 'json:/a', 'json:a', 'json:', 'form:', 'query:q', 'json:/~2', `form:${'x'.repeat(300)}`, 5])).toEqual(['json:/a']);
    expect(cleanFields(Array.from({ length: 12 }, (_, i) => `form:f${i}`))).toHaveLength(8);
    expect(cleanFields(undefined)).toEqual([]);
    expect(toField('json', ' content ')).toBe('json:/content');
    expect(toField('json', '/posts/*/lexical')).toBe('json:/posts/*/lexical');
    expect(toField('multipart', 'body')).toBe('multipart:body');
    expect(fieldError('multipart:a,b')).toBeNull();
  });

  test('show hidden characters and are cut', () => {
    expect(shownText('content\u200b\u202e')).toBe('content\\u200b\\u202e');
    expect(shownText('a'.repeat(200))).toHaveLength(81);
    expect(fieldLabel('form:comment')).toBe('Field "comment" of the form');
  });

  test('a name holding markup is text in the editor and in the check before saving', async () => {
    const { rule, source } = prefill(decision({ tuning_components: [hostile], tuning_engines: ['xss'] }));
    const tuning = tuningFromRule(rule);
    expect(tuning.fields).toEqual([hostile]);
    for (const html of [
      (await renderComponent(DecisionReview, { source, tuning } as never)) as unknown,
      (await renderComponent(TuningTab, { tuning } as never)) as unknown,
    ]) {
      const out = JSON.stringify(html);
      expect(out).toContain('&lt;img src=x');
      expect(out).not.toContain('<img src=x');
    }
  });
});

describe('what the operator is told', () => {
  test('says what is skipped and what is still checked', () => {
    const [skipped, still] = effectSentences({ target: 'fields', fields: ['json:/content'], engines: ['XSS'] });
    expect(skipped).toContain('field "content" of the JSON body');
    expect(still).toContain('headers, cookies and uploads');
    expect(effectSentences({ target: '', fields: [], engines: ['XSS'] })).toEqual([]);
  });

  test('warns where visitors need no sign-in', () => {
    for (const path of ['/wp-comments-post.php', '/wp-admin/admin-ajax.php', '/Contact', '/register', '/signup', '/xmlrpc.php']) {
      expect(publicWarning([path], true)).toContain('Anyone can send');
    }
    expect(publicWarning(['/wp-json/wp/v2/posts'], true)).toBe('');
    expect(publicWarning(['/wp-json/wp/v2/posts'], false)).toContain('anyone can send there');
    expect(publicWarning(['/wp-json/wp/v2/posts'])).toBe('');
  });
});

describe('the tuning of a path rule and of an import', () => {
  test('round-trips a field exemption and leaves the engines of the path on', () => {
    const raw = { target: { components: ['json:/content'], match: 'exact' }, effect: { skip_semantic_in_target: ['xss'] } };
    const form = tuningFromRaw(raw);
    expect(tuningToJson(form)).toEqual(raw);
    expect(pathEnginesOff({ semanticOverride: {}, tuning: form })).toEqual([]);
    expect(tuningFromRaw({ target: null, effect: { skip_semantic: ['xss'] } }).target).toBeUndefined();
    expect(tuningFromRaw(undefined)).toEqual(emptyTuning());
  });

  test('an import keeps the exemption and refuses a mixed or unnamed one', () => {
    const entry = (tuning: unknown) => checkImportEntry({ name: 'n', mode: 'tuning', tuning });
    const scope = { logic: 'and', conditions: [{ field: 'path', operator: 'equals', value: '/a' }] };
    const good = { scope, target: { components: ['form:body'], match: 'exact' }, effect: { skip_semantic_in_target: ['cmd'] } };
    expect(entry(good).body?.tuning).toEqual(good as never);
    expect(entry({ ...good, effect: { ...good.effect, skip_semantic: ['sql'] } }).error).toContain('skip_semantic');
    expect(entry({ ...good, effect: { skip_semantic_in_target: ['*'] } }).error).toContain('not an engine');
    expect(entry({ ...good, target: { components: [], match: 'exact' } }).error).toContain('1 to 8');
  });
});

describe('a refusal that names no field', () => {
  const refused = (over: Partial<WAFDecisionRow> = {}) =>
    decision({ analyze_method: 'semantic', match_source: 'body:content', body_size: 5000, tuning_components: [], ...over });

  test('says why, and what to do', () => {
    for (const row of [refused(), refused({ tuning_components: undefined }), refused({ tuning_components: ['query:q'] })]) {
      expect(unnamedFieldNote(row)).toContain('An agent older than 2.4.0 never names one.');
      expect(unnamedFieldNote(row)).toContain('add it to the rule by hand');
    }
  });

  test('says nothing when a field is named, or when the body was not the reason', () => {
    expect(unnamedFieldNote(refused({ tuning_components: ['form:content'] }))).toBeNull();
    expect(unnamedFieldNote(refused({ match_source: 'query:q' }))).toBeNull();
    expect(unnamedFieldNote(refused({ analyze_method: 'policy' }))).toBeNull();
    expect(unnamedFieldNote(refused({ action: 'log' }))).toBeNull();
  });
});
