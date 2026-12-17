// registry.ts: how a stored condition becomes an editor row.
import { describe, expect, test } from 'bun:test';
import { conditionToRow } from '../src/lib/components/rules/registry';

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

describe('conditionToRow operator and flags', () => {
  test('legacy negated operators become the positive operator with negate', () => {
    for (const [legacy, op] of [['not_contains', 'contains'], ['not_equals', 'equals'], ['not_cidr', 'cidr'], ['not_in', 'in'], ['regex', 'matches']]) {
      const r = row('path', { operator: legacy });
      expect(r.operator).toBe(op);
      expect(r.negate).toBe(true);
    }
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
