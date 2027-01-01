// The settings page takes the names of the customer's own pages from the answer to a save.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/project-settings-entry');
let component: Record<string, unknown> | undefined;

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/projects/p1/settings/general' });
  ui = await bundleForBrowser(join(import.meta.dir, 'support/project-settings-entry.ts'));
}, 30_000);

afterAll(async () => {
  if (component) await ui.unmount(component);
  await GlobalRegistrator.unregister();
});

const wait = () => new Promise((resolve) => setTimeout(resolve, 20));

/** Waits for what a page renders after its requests, which takes longer on a busy host. */
async function seen<T>(find: () => T | null | undefined | false): Promise<T> {
  for (let turn = 0; turn < 150; turn++) {
    ui.flushSync();
    const found = find();
    if (found) return found;
    await wait();
  }
  throw new Error(`not rendered: ${find}`);
}
// Without spaces: the part of a label that only a screen reader gets is set against the visible word.
const bare = (text: string) => text.replace(/\s+/g, '');
const button = (label: string, within = 'button') => seen(() => [...document.querySelectorAll<HTMLButtonElement>(within)].find((b) => bare(b.textContent!) === bare(label)));
const statusCell = () => [...document.querySelectorAll('tbody tr')].find((tr) => tr.querySelector('th')?.textContent === 'WAF block')?.querySelector('.wp-resp-status');
const status = () => statusCell()!.textContent!.trim();
/** The save is over once the page shows the new revision and what follows it in the same turn has run. */
async function saveShown(revision: RegExp) {
  await seen(() => revision.test(document.body.textContent!.replace(/\s+/g, ' ')));
  await wait();
  ui.flushSync();
}

test('a saved page is named as the answer to the save says', async () => {
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const path = String(url).split('?')[0]!;
    let body: unknown = {};
    if (path.endsWith('/projects/p1/config')) {
      body = init?.method === 'PUT'
        ? { ok: true, config_revision: 2, own_pages: [] }
        : { rules_json: { challenge: { custom_block_html: '<p>ours</p>' } }, config_revision: 1, own_pages: ['custom_block_html'] };
    }
    return new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;

  component = ui.mount(ui.ProjectSettings, { target: document.body.appendChild(document.createElement('div')) });
  await seen(statusCell);
  expect(status()).toBe('Custom HTML');

  document.querySelector<HTMLElement>('#wp-challenge-enabled')!.click();
  ui.flushSync();
  (await button('Save policy', '.wp-savebar button')).click();
  await saveShown(/revision\s?2/i);
  expect(status()).toBe('Built-in page');
});

// An application's panel reads the saved rules again, and the control plane puts its own text into an emptied page.
test('an emptied page of an application shows as built-in after the save, with nothing left to save', async () => {
  let saved = false;
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const path = String(url).split('?')[0]!;
    let body: unknown = {};
    if (path.endsWith('/routes/r1/config')) {
      if (init?.method === 'PUT') saved = true;
      const rules = { challenge: { custom_block_html: saved ? '<p>built-in</p>' : '<p>ours</p>' } };
      body = { rules_json: rules, source: 'app', config_revision: saved ? 2 : 1, own_pages: saved ? [] : ['custom_block_html'] };
    }
    return new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;

  if (component) await ui.unmount(component);
  document.body.innerHTML = '';
  component = ui.mount(ui.AppConfigPanel, {
    target: document.body.appendChild(document.createElement('div')),
    props: { projectId: 'p1', agentId: 'a1', appId: 'r1', appName: 'Shop', canConfigure: true } as never
  });
  (await button('Edit WAF block response')).click();
  (await button('Clear WAF block HTML template')).click();
  (await button('Done')).click();
  ui.flushSync();
  (await button('Save policy', '.wp-savebar button')).click();
  await saveShown(/revision\s?2/i);

  expect(saved).toBe(true);
  expect(status()).toBe('Built-in page');
  expect(document.querySelector('.wp-savebar')!.classList.contains('is-dirty')).toBe(false);
});

test('a save the agent has no room for shows the text of the server, not that someone else saved', async () => {
  const refusal = 'The WAF agent "edge-1" can receive a configuration of at most 4,193,280 bytes; with this change it would be 4,200,000 bytes.';
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const path = String(url).split('?')[0]!;
    if (init?.method === 'PUT') return Response.json({ error: refusal, code: 'BUNDLE_TOO_LARGE' }, { status: 409 });
    const body = path.endsWith('/routes/r1/config')
      ? { rules_json: { challenge: { custom_block_html: '<p>ours</p>' } }, source: 'app', config_revision: 1, own_pages: ['custom_block_html'] }
      : {};
    return Response.json(body);
  }) as typeof fetch;

  if (component) await ui.unmount(component);
  document.body.innerHTML = '';
  component = ui.mount(ui.AppConfigPanel, {
    target: document.body.appendChild(document.createElement('div')),
    props: { projectId: 'p1', agentId: 'a1', appId: 'r1', appName: 'Shop', canConfigure: true } as never
  });
  await seen(statusCell);
  document.querySelector<HTMLElement>('#wp-challenge-enabled')!.click();
  ui.flushSync();
  (await button('Save policy', '.wp-savebar button')).click();
  await seen(() => document.body.textContent!.includes(refusal));
  expect(document.body.textContent).not.toContain('Someone else saved');
});
