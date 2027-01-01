// While tracing does not run, the policy list says that its policies do not act, and the Agent tab
// does not ask to enable what is enabled already.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/tracing-entry');
let mounted: Record<string, unknown> | null = null;
let tracingEnabled = true;

const policy = (id: number, name: string, over = {}) => ({
  id, name, description: '', enabled: true, event_types: [], min_severity: 'info', match_comm: 'nc',
  match_filename: '', match_uid: null, match_dest_port: '', action: 'kill', kernel_enforce: false, hit_count: 0, ...over,
});
const scope = { epoch: 0, isStale: () => false, agentId: 'g1', hostId: 'h1' };

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string) => {
    const path = new URL(input, 'http://localhost').pathname;
    const answer = path.endsWith('/policies')
      ? [policy(1, 'Userspace one'), policy(2, 'Kernel one', { kernel_enforce: true, enforcement_mode: 'kernel' })]
      : { enabled: tracingEnabled, event_types: [], min_severity: 'info', filter_self: true };
    return new Response(JSON.stringify(answer), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/tracing-entry.ts'));
});

afterAll(async () => {
  if (mounted) await ui.unmount(mounted);
  await GlobalRegistrator.unregister();
});

async function show(component: Parameters<typeof ui.mount>[0], props: Record<string, unknown>): Promise<string> {
  if (mounted) await ui.unmount(mounted);
  document.body.innerHTML = '';
  mounted = ui.mount(component, { target: document.body, props: props as never });
  ui.flushSync();
  await new Promise((done) => setTimeout(done, 20));
  return document.body.textContent!.replace(/\s+/g, ' ');
}

const list = (running: boolean) => show(ui.EnforcementPolicies, { projectId: 'p1', scope, canConfigure: true, traceStatus: { running }, onedit: () => {}, ontemplates: () => {} });
const agentTab = () => show(ui.AgentView, { projectId: 'p1', scope, hostLabel: 'web-1', status: { running: false, agent_online: true }, stats: null, eventTypes: [], onsaved: () => {} });

test('the policy list and its count say that the policies do not act', async () => {
  const stopped = await list(false);
  expect(stopped).toContain('2 set to kill');
  expect(stopped).toContain('these policies do not act, except what the kernel already enforces');
  // The row of the policy the kernel holds claims nothing.
  expect(stopped.match(/Not acting: tracing is not running/g)).toHaveLength(1);
  const running = await list(true);
  expect(running).toContain('2 enforcing (kill)');
  expect(running).not.toContain('not act');
});

test('the Agent tab asks to enable tracing only while it is off', async () => {
  const on = await agentTab();
  expect(on).toContain('Tracing is enabled but not running');
  expect(on).not.toContain('Enable it below');
  tracingEnabled = false;
  expect(await agentTab()).toContain('Enable it below');
});
