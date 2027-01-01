import type { CustomRuleDryRunResult } from '#lib/api.js';

/** What to add beside a test result the server is not sure of; null when it is sure. */
export function uncertainText(res: Pick<CustomRuleDryRunResult, 'uncertain'>): string | null {
  return res.uncertain
    ? 'The WAF agent may be unable to check a pattern on a value this long. It then skips that condition, so live traffic can get a different result.'
    : null;
}

/** The mark before a line of the evaluation trace: what held, what did not, or a note. */
export function traceGlyph(line: string): '✓' | '✗' | '•' {
  // Read from the end: the value of a condition can hold any of these words.
  if (/(→ false|: no-match|: scope not matched)( \(not certain\))?$/.test(line)) return '✗';
  if (/(→ true|: matched|: scope matched)( \(not certain\))?$/.test(line)) return '✓';
  return '•';
}
