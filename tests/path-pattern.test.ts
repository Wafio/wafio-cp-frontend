import { describe, expect, test } from 'bun:test';
import { fileEndingNote, unmatchableNote, type PathMatchKind } from '../src/lib/components/rules/path-pattern';

describe('a pattern that no request path can match', () => {
  const never: [PathMatchKind, string][] = [
    ['exact', '/admin/'], ['exact', 'admin'], ['exact', '//admin'], ['exact', '/a/./b'], ['prefix', '/a/..'],
    ['exact', '/a%20b'], ['prefix', '/shop%2Fx'], ['prefix', '/a;b'], ['regex', '^/admin/$'],
  ];
  for (const [match, path] of never) {
    test(`${match} ${path} gets a note`, () => expect(unmatchableNote(path, match)).not.toBe(''));
  }

  const fine: [PathMatchKind, string][] = [
    ['exact', '/'], ['prefix', '/'], ['prefix', '/admin/'], ['prefix', '/a//'], ['prefix', '/.well-known'],
    ['exact', '/a/..b'], ['exact', '/100%'], ['regex', '/$'], ['regex', '^/a/?$'], ['regex', '^/a/$|^/b'],
    ['regex', '(?i)^/a/$'],
  ];
  for (const [match, path] of fine) {
    test(`${match} ${path} gets none`, () => expect(unmatchableNote(path, match)).toBe(''));
  }
});

test('an exemption by file ending is warned about, a block by file ending is not', () => {
  for (const path of ['\\.css$', '\\.(css|js|png)$', '.*\\.(?:png|jpe?g)$']) expect(fileEndingNote(path, 'regex', false)).toContain('FastCGI');
  expect(fileEndingNote('\\.css$', 'regex', true)).toBe('');
  expect(fileEndingNote('^/static/', 'regex', false)).toBe('');
  expect(fileEndingNote('/a.css', 'prefix', false)).toBe('');
});
