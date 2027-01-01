// The three dialogs that save or turn on a Kill policy say when it ends sudo.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/sudo-warning-entry');
let policies: unknown[] = [];
let mounted: Record<string, unknown> | null = null;

const WARNING = 'sudo, su and passwd open the password files on every use';
const kill = (match_filename: string, enabled: boolean) => ({
  id: 1, name: 'Guard files', description: '', enabled, event_types: ['openat'], min_severity: 'info',
  match_comm: '', match_filename, match_uid: null, match_dest_port: '', action: 'kill', kernel_enforce: false, hit_count: 0,
});
const hosts = ['h1', 'h2'].map((id) => ({ id, name: `web-${id}`, status: 'active', labels: {}, protection: { agents: { host: { connected: true }, waf: [] } } }));
const scope = { epoch: 0, isStale: () => false, agentId: 'g1', hostId: 'h1' };

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string) => {
    const path = new URL(input, 'http://localhost').pathname;
    const answer = path.endsWith('/policies') ? policies : { results: [{ host_id: 'h2', host_name: 'web-h2', status: 'would_apply' }], summary: {} };
    return new Response(JSON.stringify(answer), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/sudo-warning-entry.ts'));
});

afterAll(async () => {
  if (mounted) await ui.unmount(mounted);
  await GlobalRegistrator.unregister();
});

const settle = () => new Promise((done) => setTimeout(done, 20));
const button = (text: string) => [...document.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.textContent?.trim() === text)!;
const dialog = () => [...document.querySelectorAll('dialog[open]')].map((d) => d.textContent).join(' ');

async function show(component: Parameters<typeof ui.mount>[0], props: Record<string, unknown>) {
  if (mounted) await ui.unmount(mounted);
  document.body.innerHTML = '';
  mounted = ui.mount(component, { target: document.body, props: props as never });
  ui.flushSync();
  await settle();
}

describe.each([
  ['/etc/shadow', true],
  ['/var/lib/app/secret', false],
] as const)('a Kill policy on %s', (file, warned) => {
  const check = (text: string) => (warned ? expect(text).toContain(WARNING) : expect(text).not.toContain(WARNING));

  test('turned on from the list', async () => {
    policies = [kill(file, false)];
    await show(ui.EnforcementPolicies, { projectId: 'p1', scope, canConfigure: true, onedit: () => {}, ontemplates: () => {} });
    document.querySelector<HTMLInputElement>('input[role="switch"]')!.click();
    await settle();
    expect(dialog()).toContain('Enable kill policy "Guard files"?');
    check(dialog());
  });

  test('saved in the editor', async () => {
    await show(ui.PolicyEditor, { open: true, projectId: 'p1', scope, policy: kill(file, true), eventTypes: [], range: '1h', canConfigure: true, onclose: () => {}, onsaved: () => {} });
    check(dialog());
    document.querySelector('form')!.requestSubmit();
    await settle();
    check([...document.querySelectorAll('.confirm-body')].map((body) => body.textContent).join(' '));
  });

  test('copied to another host', async () => {
    policies = [kill(file, true)];
    await show(ui.CopyRuntimeFlow, { open: true, projectId: 'p1', kind: 'policies', sourceHostId: 'h1', itemIds: [1], hosts, initialHostIds: ['h2'], onclose: () => {} });
    button('Run dry run').click();
    await settle();
    button('Next').click();
    await settle();
    expect(dialog()).toContain('Copy 1 policy from web-h1');
    check(dialog());
  });
});
