// each_value of a rule condition: what the editor keeps and sends, where it offers the control and what it says
// about the agent.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import type { CustomRuleCondition } from '../src/lib/api/custom-rules';
import { checkImportEntry } from '../src/lib/custom-rules-io';
import { eachValueSupportNote } from '../src/lib/inspection';
import { conditionToRow, eachValueApplies, emptyConditionRow, rowsToConditions } from '../src/lib/components/rules/registry';
import { renderComponent } from './support/ssr';

Bun.plugin({
  name: 'app-environment-stub',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { default: ConditionRow } = await import('../src/lib/components/rules/ConditionRow.svelte');

const stored: CustomRuleCondition = { field: 'query:role', operator: 'equals', value: 'admin' };
const saved = (c: CustomRuleCondition) => rowsToConditions([conditionToRow(c)])[0];

describe('what a save and a copy send', () => {
  test('a stored condition without each_value is saved as off, never turned on', () => {
    expect(saved(stored).each_value).toBe(false);
  });

  test('a stored choice is kept, which a copy of the rule goes through too', () => {
    expect(saved({ ...stored, each_value: true }).each_value).toBe(true);
    expect(saved({ ...stored, each_value: false }).each_value).toBe(false);
  });

  test('a new condition is on, except in a tuning scope', () => {
    expect(rowsToConditions([emptyConditionRow()])[0].each_value).toBe(true);
    expect(rowsToConditions([emptyConditionRow(false)])[0].each_value).toBe(false);
  });

  test('a choice hidden by the operator or target is still sent as stored', () => {
    expect(saved({ field: 'header:x-id', operator: 'exists', value: '', each_value: true }).each_value).toBe(true);
  });

  test('an imported file keeps the key and refuses one that is not true or false', () => {
    const rule = { name: 'r', mode: 'gui', action: 'block', condition_logic: 'and' };
    const ok = checkImportEntry({ ...rule, conditions: [{ ...stored, each_value: true }] });
    expect(ok.body?.conditions?.[0].each_value).toBe(true);
    expect(checkImportEntry({ ...rule, conditions: [{ ...stored, each_value: 'yes' }] }).error).toContain('each_value must be true or false');
  });
});

describe('where the control changes something', () => {
  const row = (over: Partial<CustomRuleCondition> = {}) => conditionToRow({ ...stored, ...over });

  test('a Block, Challenge or Log rule that looks for something in a target with single values', () => {
    for (const action of ['block', 'challenge', 'log']) expect(eachValueApplies(row(), action)).toBe(true);
    for (const field of ['json', 'json:/role', 'param:role', 'query:role', 'form:role', 'multipart:role', 'multipart:filename:f', 'multipart:filename', 'multipart:content_type', 'header:x-role', 'cookie:role']) {
      expect([field, eachValueApplies(row({ field }), 'block')]).toEqual([field, true]);
    }
  });

  test('nowhere else', () => {
    expect(eachValueApplies(row(), 'allow')).toBe(false);
    expect(eachValueApplies(row(), undefined)).toBe(false);
    for (const over of [{ negate: true }, { operator: 'not_equals' }, { operator: 'len_lt' }, { operator: 'len_eq' }, { operator: 'exists' }, { transforms: ['length'] }]) {
      expect([over, eachValueApplies(row(over), 'block')]).toEqual([over, false]);
    }
    for (const field of ['path', 'uri', 'body', 'ip', 'header_names', 'files_count', 'user_agent', 'method']) {
      expect([field, eachValueApplies(row({ field }), 'block')]).toEqual([field, false]);
    }
  });

  test('the row draws the box with the stored state, and no box for an Allow rule or a tuning scope', async () => {
    const draw = (over: Partial<CustomRuleCondition>, action?: string) =>
      renderComponent(ConditionRow, { cond: row(over), rowId: '1', action, onremove: () => {} } as never);
    const box = (html: string) => /<label class="crow-each[^"]*"[^>]*>\s*<input type="checkbox"([^>]*)>/.exec(html)?.[1];
    expect(box(await draw({ each_value: true }, 'block'))).toContain('checked');
    expect(box(await draw({}, 'block'))).not.toContain('checked');
    expect(await draw({ each_value: true }, 'allow')).not.toContain('Check each value');
    expect(await draw({ each_value: true })).not.toContain('Check each value');
  });

  test('a header condition says when trailer lines are not read: Allow rules, tuning scopes and NOT', async () => {
    const draw = (over: Partial<CustomRuleCondition>, action?: string) =>
      renderComponent(ConditionRow, { cond: row({ field: 'header:x-debug', ...over }), rowId: '1', action, onremove: () => {} } as never);
    const note = 'read the header lines only';
    expect(await draw({}, 'allow')).toContain(note);
    expect(await draw({})).toContain(note);
    expect(await draw({ negate: true }, 'block')).toContain(note);
    expect(await draw({}, 'block')).not.toContain(note);
    expect(await draw({ field: 'query:x' }, 'allow')).not.toContain(note);
  });
});

describe('what the editor says about the agent', () => {
  test('older agent: upgrade it; never connected: not known; applies it or no agent: nothing', () => {
    expect(eachValueSupportNote(false)).toMatchObject({ tone: 'warning' });
    expect(eachValueSupportNote(false)?.text).toContain('Upgrade the agent');
    expect(eachValueSupportNote(null)).toMatchObject({ tone: 'info' });
    expect(eachValueSupportNote(null)?.text).toContain('has not reported yet');
    expect(eachValueSupportNote(true)).toBeNull();
    expect(eachValueSupportNote(undefined)).toBeNull();
  });
});
