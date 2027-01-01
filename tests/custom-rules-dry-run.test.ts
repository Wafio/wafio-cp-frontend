import { describe, expect, test } from 'bun:test';
import { traceGlyph, uncertainText } from '../src/lib/components/rules/dry-run';

describe('a test result the server is not sure of', () => {
  test('says that live traffic can differ', () => {
    expect(uncertainText({ uncertain: true })).toContain('live traffic can get a different result');
  });
  test('adds nothing to a sure one', () => {
    expect(uncertainText({})).toBeNull();
  });
});

describe('the mark before a line of the trace', () => {
  test('a condition that failed and a rule that did not match are not ticked', () => {
    expect(traceGlyph('  uri matches ^/a → false')).toBe('✗');
    expect(traceGlyph('  uri matches ^/a → false (not certain)')).toBe('✗');
    expect(traceGlyph('rule preview: no-match')).toBe('✗');
    expect(traceGlyph('tuning preview: scope not matched')).toBe('✗');
  });

  test('what held is ticked, whatever the value says, and a note has neither mark', () => {
    expect(traceGlyph('  path contains error → true')).toBe('✓');
    expect(traceGlyph('rule preview: matched')).toBe('✓');
    expect(traceGlyph('tuning preview: scope matched')).toBe('✓');
    expect(traceGlyph('not certain: a pattern may need more states than the agent keeps')).toBe('•');
  });
});
