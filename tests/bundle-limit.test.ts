// A WAF agent whose settings are over its size limit: the warning on a save, and the marks in the agent list and on
// the agent's page.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import { api } from '../src/lib/api';
import { toast } from '../src/lib/stores/toast';
import { bundleOverLimitText } from '../src/lib/waf-health';
import { get } from 'svelte/store';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/bundle-limit-entry');
const over = { size: 4_600_000, limit: 4_193_280 };
const agent = { id: 'a1', name: 'edge-1', kind: 'waf', is_online: true, created_at: '2026-10-01T00:00:00Z', bundle_over_limit: over };

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/projects/p1/waf' });
  ui = await bundleForBrowser(join(import.meta.dir, 'support/bundle-limit-entry.ts'));
}, 30_000);

afterAll(async () => {
  await GlobalRegistrator.unregister();
});

test('a saved change with bundle_warning is shown once as a warning that stays', async () => {
  toast.clear();
  let text = 'Saved, but the configuration of the WAF agent "edge-1" is 4,600,000 bytes.';
  globalThis.fetch = (async () => Response.json({ ok: true, bundle_warning: text })) as unknown as typeof fetch;
  const first = await api<Record<string, unknown>>('/api/x', { method: 'PUT', json: {} });
  expect(first.data).toEqual({ ok: true });
  text = 'Saved, but the configuration of the WAF agent "edge-1" is 4,500,000 bytes.';
  await api('/api/x', { method: 'PUT', json: {} });
  expect(get(toast).map(({ type, message, duration }) => ({ type, message, duration }))).toEqual([{ type: 'warning', message: text, duration: 0 }]);
  toast.clear();
});

test('a size just over the limit does not read as the limit', () => {
  expect(bundleOverLimitText({ size: 4_193_281, limit: 4_193_280 })).toBe(
    'Its settings are 4.20 MB and the agent accepts 4.19 MB, so new changes do not reach it.',
  );
});

async function page(view: 'WafAgents' | 'WafAgent', find: () => Element | null | undefined): Promise<Element> {
  globalThis.fetch = (async (url: string) => {
    const path = String(url).split('?')[0]!;
    if (path.endsWith('/fleet/agents')) return Response.json({ agents: [agent], total: 1, limit: 100, offset: 0 });
    if (path.endsWith('/fleet/agents/')) return Response.json(agent);
    if (path.endsWith('/routes')) return Response.json({ routes: [], total: 0 });
    return Response.json({ error: 'not here' }, { status: 404 });
  }) as unknown as typeof fetch;
  document.body.innerHTML = '';
  const component = ui.mount(ui.BundlePage, { target: document.body, props: { view: ui[view] } as never });
  try {
    for (let turn = 0; turn < 150; turn++) {
      ui.flushSync();
      const found = find();
      if (found) return found.cloneNode(true) as Element;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    throw new Error(`not rendered: ${document.body.textContent}`);
  } finally {
    await ui.unmount(component);
  }
}

const holding = (selector: string, text: string) => () => [...document.querySelectorAll(selector)].find((el) => el.textContent!.includes(text));

test('the agent list marks an agent that gets no changes', async () => {
  const row = await page('WafAgents', holding('tbody tr', 'edge-1'));
  expect(row.textContent).toContain('Settings too large');
});

test("the agent's page says both sizes and what to do", async () => {
  const alert = await page('WafAgent', holding('[role="status"]', 'gets no new settings'));
  expect(alert.textContent).toContain('Its settings are 4.60 MB and the agent accepts 4.19 MB');
  expect(alert.textContent).toContain('Delete or shorten custom rules or lists, or move applications to another agent.');
});
