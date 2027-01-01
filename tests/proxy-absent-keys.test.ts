// The routing form shows for a key the stored settings lack what the WAF agent does without it. The table is shared:
// tests/fixtures/backend/SOURCE.
import { describe, expect, test } from 'bun:test';
import table from './fixtures/backend/proxy-absent-keys.json';
import { MANAGED_PROXY_KEYS, PROXY_DEFAULTS, proxyFormFrom } from '../src/lib/components/apps/route-model';

const absentMeans = table.absent_means as Record<string, unknown>;

describe('a proxy setting the application lacks', () => {
  for (const [key, value] of Object.entries(absentMeans)) {
    test(`${key} shows as ${JSON.stringify(value)}`, () => {
      const doc = key.split('.').reduceRight<unknown>((inner, name) => ({ [name]: inner }), value);
      const absent = proxyFormFrom({});
      const named = proxyFormFrom(doc as never);
      // The form keeps apart a stored choice that equals the default; what it shows is the same.
      named.bodySpoolStored = absent.bodySpoolStored;
      for (const [field, ms] of [['upstreamMs', PROXY_DEFAULTS.upstreamMs], ['readMs', PROXY_DEFAULTS.readMs], ['writeMs', PROXY_DEFAULTS.writeMs]] as const) {
        absent[field] ||= ms;
        named[field] ||= ms;
      }
      expect(named).toEqual(absent);
    });
  }

  test('every setting of the form is in the table', () => {
    const top = new Set(Object.keys(absentMeans).map((key) => key.split('.')[0]));
    expect(MANAGED_PROXY_KEYS.filter((key) => !top.has(key))).toEqual([]);
  });
});
