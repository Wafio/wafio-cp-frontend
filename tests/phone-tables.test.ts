// Tables and the time range on a phone: long text keeps a readable width. No DOM here lays a page out, so the
// sources are read.
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const src = (file: string) => readFileSync(join(import.meta.dir, '../src', file), 'utf8');

describe('tables with long text', () => {
  test.each([
    ['lib/components/apps/DecisionFeed.svelte', 'Application decisions'],
    ['routes/projects/[id]/audit-log/+page.svelte', 'Audit events'],
    ['routes/admin/audit-log/+page.svelte', 'Administrator audit events'],
    ['routes/projects/[id]/waf/[agentId]/+page.svelte', 'Applications served by'],
    ['routes/projects/[id]/apps/+page.svelte', 'Applications'],
    ['lib/components/runtime/ExploreView.svelte', 'Enforcement actions'],
  ])('%s: the rows of "%s" stack where the table is narrow', (file, caption) => {
    expect(src(file)).toMatch(new RegExp(`caption=["{\`]+${caption}[^\\n]*\\n\\s+stack\\n`));
  });

  test('the URI keeps a width where the decisions are still a table: added columns, or a smaller screen', () => {
    const feed = src('lib/components/apps/DecisionFeed.svelte');
    expect(feed).toContain('const added = $derived(columns.some((c) => !(DEFAULT_COLUMNS as string[]).includes(c.key)));');
    expect(feed).toContain("['uri', added && 'floor']");
    expect(feed).toContain('.tags.floor :global(.badge) { white-space: nowrap; }');
    expect(feed).toContain('.uri.floor { display: inline-block; min-width: 10rem; }');
    expect(feed).toContain('.uri { display: inline-block; min-width: 10rem; }\n    .tags :global(.badge) { white-space: nowrap; }');
  });

  test('the name of a credential keeps a width', () => {
    expect(src('routes/projects/[id]/settings/credentials/+page.svelte')).toContain('.binding { display: block; min-width: 10rem;');
  });
});

test('the time range keeps its options on one line on a narrow phone', () => {
  const css = src('lib/components/ui/TimeRangePicker.svelte');
  expect(css).toMatch(/\.ui-trp \{[^}]*flex-wrap: wrap;/);
  expect(css).toContain('@media (max-width: 360px) { .ui-trp-option { padding-inline: var(--sp-2); } }');
});
