// registry.ts: how a stored condition becomes an editor row.
import { describe, expect, test } from 'bun:test';
import { ALL_FIELDS, agentReadsField, conditionFieldError, buildTuningPayload, conditionToRow, rowToCondition, tuningFromRule } from '../src/lib/components/rules/registry';

const row = (field: string, extra: Record<string, unknown> = {}) =>
  conditionToRow({ field, operator: 'contains', value: 'v', ...extra } as never);

describe('conditionToRow field split', () => {
  const cases: [string, string, string][] = [
    ['header:x-id', 'header', 'x-id'],
    ['header:', 'header', ''],
    ['query:token', 'query', 'token'],
    ['cookie:sid', 'cookie', 'sid'],
    ['json:/user/name', 'json_pointer', '/user/name'],
    ['form:password', 'form', 'password'],
    ['param:user.email', 'param', 'user.email'],
    ['multipart:filename:avatar', 'multipart_filename', 'avatar'],
    ['multipart:filename', 'multipart_filename', ''],
    ['multipart:content_type', 'multipart_content_type', ''],
    ['multipart:photo', 'multipart', 'photo'],
    ['multipart:', 'multipart', ''],
    ['path', 'path', ''],
    ['json', 'json', ''],
    ['query', 'query', ''],
    ['legacy_field', 'legacy_field', ''],
    ['constructor', 'constructor', ''],
  ];
  for (const [field, fieldType, name] of cases) {
    test(`${field} is ${fieldType} with name "${name}"`, () => {
      const r = row(field);
      expect(r.fieldType).toBe(fieldType);
      expect(r.name).toBe(name);
    });
  }
});

test('every field of the editor is saved under a name the control plane accepts', () => {
  for (const def of Object.values(ALL_FIELDS)) {
    const { field } = rowToCondition({ ...row('path'), fieldType: def.value, name: def.needsName ? 'name' : '' });
    expect([def.value, conditionFieldError(field)]).toEqual([def.value, null]);
    expect(conditionToRow({ field, operator: 'contains', value: 'v' } as never).fieldType).toBe(def.value);
  }
});

describe('conditionToRow operator and flags', () => {
  test('legacy negated operators become the positive operator with negate', () => {
    for (const [legacy, op] of [['not_contains', 'contains'], ['not_equals', 'equals'], ['not_cidr', 'cidr'], ['not_in', 'in']]) {
      expect(row('path', { operator: legacy })).toMatchObject({ operator: op, negate: true });
      expect(row('path', { operator: legacy, negate: true })).toMatchObject({ operator: op, negate: false });
    }
  });

  test('regex is another name for matches, not a negation', () => {
    expect(row('path', { operator: 'regex' })).toMatchObject({ operator: 'matches', negate: false });
    expect(row('path', { operator: ' Regex ', negate: true })).toMatchObject({ operator: 'matches', negate: true });
  });

  test('a current operator keeps its spelling and negate comes from the condition', () => {
    expect(row('path', { operator: 'equals' })).toMatchObject({ operator: 'equals', negate: false });
    expect(row('path', { operator: 'equals', negate: true }).negate).toBe(true);
    expect(row('path', { negate: 'yes' }).negate).toBe(false);
  });

  test('case flag, transforms and body scope', () => {
    const r = row('json', { case_sensitive: true, transforms: ['lowercase', 'not_a_transform', 'trim'], body_scope: 'key' });
    expect(r.caseSensitive).toBe(true);
    expect(r.transforms).toEqual(['lowercase', 'trim']);
    expect(r.bodyScope).toBe('key');
    const d = row('json', { transforms: 'trim', body_scope: 'other' });
    expect(d).toMatchObject({ caseSensitive: false, transforms: [], bodyScope: 'all', value: 'v' });
  });

  test('every row gets its own key', () => {
    expect(row('path').id).not.toBe(row('path').id);
  });
});

// Every operator name the control plane accepts (ConditionOperators), with what it means: the test, and
// whether the name itself negates it.
const ACCEPTED: [string, string, boolean][] = [
  ['contains', 'contains', false], ['not_contains', 'contains', true], ['contains_word', 'contains_word', false],
  ['starts_with', 'starts_with', false], ['ends_with', 'ends_with', false], ['equals', 'equals', false],
  ['not_equals', 'equals', true], ['matches', 'matches', false], ['regex', 'matches', false],
  ['wildcard', 'wildcard', false], ['in', 'in', false], ['not_in', 'in', true], ['cidr', 'cidr', false],
  ['not_cidr', 'cidr', true], ['exists', 'exists', false], ['len_eq', 'len_eq', false], ['len_gt', 'len_gt', false],
  ['len_lt', 'len_lt', false], ['num_gt', 'num_gt', false], ['num_ge', 'num_ge', false], ['num_lt', 'num_lt', false],
  ['num_le', 'num_le', false],
];

describe('a stored operator means the same after a save without an edit', () => {
  for (const [stored, operator, negates] of ACCEPTED) {
    for (const negate of [false, true]) {
      test(`${stored}${negate ? ' with negate' : ''}`, () => {
        const condition = { field: 'path', operator: stored, value: '1', negate };
        const meant = { operator, negate: negates !== negate };
        expect(rowToCondition(conditionToRow(condition))).toMatchObject(meant);
        // A tuning scope goes through the same rows, both from a tuning rule and from the conditions of a rule.
        const scoped = [
          tuningFromRule({ tuning: { scope: { logic: 'and', conditions: [condition] }, effect: {} } } as never),
          tuningFromRule({ conditions: [condition] } as never),
        ];
        for (const state of scoped) expect(buildTuningPayload(state).scope.conditions[0]).toMatchObject(meant);
      });
    }
  }

  test('a doubly negated condition does not start to read single values', () => {
    const condition = { field: 'header:x', operator: 'not_contains', value: 'v', negate: true, each_value: true };
    expect(rowToCondition(conditionToRow(condition)).each_value).toBe(false);
  });
});

test('a field name the agent reads nothing for is told from one it reads', () => {
  for (const field of ['path', 'Path', 'path:x', 'query', 'query:a', 'header:x', 'json', 'json:', 'json:/a']) expect([field, agentReadsField(field)]).toEqual([field, true]);
  for (const field of [' path', 'url', 'header', 'header:', 'query:', 'json:user']) expect([field, agentReadsField(field)]).toEqual([field, false]);
});

test('a name typed for another field is not saved with a field that takes none', () => {
  for (const def of Object.values(ALL_FIELDS).filter((d) => !d.needsName)) {
    const { field } = rowToCondition({ ...row('path'), fieldType: def.value, name: 'left' });
    expect(conditionToRow({ field, operator: 'contains', value: 'v' } as never)).toMatchObject({ fieldType: def.value, name: '' });
  }
});

test('a stored tuning rule that names parts of the request says so and is saved without them', () => {
  const stored = (components: string[]) => tuningFromRule({ tuning: { scope: { logic: 'and', conditions: [] }, target: { components, match: 'exact' }, effect: { skip_semantic: ['sql'] } } } as never);
  expect(stored(['query:other', 'request']).storedParts).toEqual(['query:other']);
  expect(stored(['request']).storedParts).toEqual([]);
  expect(buildTuningPayload(stored(['query:other'])).target.components).toEqual([]);
});
