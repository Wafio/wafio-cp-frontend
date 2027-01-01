// Notes about what a setting leaves open, and what a switch fills in, running in a DOM.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/coverage-notes-entry');
let policies: unknown[] = [];
let me: Record<string, unknown> = {};
let mounted: Record<string, unknown> | null = null;

const IPV6 = 'An IPv6 client can change its address inside its /64 network and start a new count.';
const STANDARD = 'Standard coverage does not match the same action done another way.';
const PROGRAM = 'It also refuses to start a program whose file the policy names.';
const PROXY = 'the control plane does not trust that peer';
const policy = (over: Record<string, unknown> = {}) => ({
  id: 1, name: 'Guard files', description: '', enabled: true, event_types: ['openat'], min_severity: 'info',
  match_comm: '', match_filename: '/tmp/', match_uid: null, match_dest_port: '', action: 'kill', kernel_enforce: false, hit_count: 0, ...over,
});
const status = { running: true, probes: 1, probe_names: [], events_total: 0, events_dropped: 0, uptime_ms: 1, ringbuf_size_mb: 16, enforcement: true, policies_total: 1, enforcement_coverage_supported: true };
const scope = { epoch: 0, isStale: () => false, agentId: 'g1', hostId: 'h1' };

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string) => {
    const path = new URL(input, 'http://localhost').pathname;
    const answer = path === '/api/me' ? me : policies;
    return new Response(JSON.stringify(answer), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/coverage-notes-entry.ts'));
});

afterAll(async () => {
  if (mounted) await ui.unmount(mounted);
  await GlobalRegistrator.unregister();
});

const settle = () => new Promise((done) => setTimeout(done, 20));
const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');

async function show(component: unknown, props: Record<string, unknown> = {}) {
  if (mounted) await ui.unmount(mounted);
  document.body.innerHTML = '';
  mounted = ui.mount(component as never, { target: document.body, props: props as never });
  ui.flushSync();
  await settle();
  ui.flushSync();
}

describe('turning repeat-offender blocking on', () => {
  const toggle = () => {
    document.querySelector<HTMLElement>('#wp-blockPolicy-enabled')!.click();
    ui.flushSync();
  };

  test('a new block starts its count again after a day, and turning it off again adds nothing', async () => {
    const form = ui.WafPolicyForm.fromRules({});
    await show(ui.RateLimitSection, { form });
    toggle();
    expect(form.draft.blockPolicy.countWindowSec).toBe(86400);
    toggle();
    expect(form.draft.blockPolicy.countWindowSec).toBe(0);
  });

  test('a block that runs keeps its count without a period', async () => {
    const form = ui.WafPolicyForm.fromRules({ block_policy: { enabled: true } });
    await show(ui.RateLimitSection, { form });
    toggle();
    toggle();
    expect(form.draft.blockPolicy.countWindowSec).toBe(0);
  });
});

describe('a path rate limit', () => {
  const open = async (ipv6Network: boolean) => {
    const rule = { ...ui.newPathRule(), path: '/api', rateLimit: { maxRequests: 10, windowSec: 60, ipv6Network } };
    await show(ui.PathRuleEditor, { open: true, rule, policy: ui.WafPolicyForm.fromRules({}).draft, onapply: () => {}, onclose: () => {} });
    [...document.querySelectorAll<HTMLButtonElement>('button[role="tab"]')].find((b) => b.textContent?.trim().startsWith('Limits'))!.click();
    ui.flushSync();
    await settle();
  };

  test('warns about IPv6 only while the network is not counted', async () => {
    await open(false);
    expect(text()).toContain(IPV6);
    await open(true);
    expect(text()).not.toContain(IPV6);
  });
});

describe('runtime policy coverage', () => {
  const list = async (over: Record<string, unknown>) => {
    policies = [policy(over)];
    await show(ui.EnforcementPolicies, { projectId: 'p1', scope, canConfigure: true, traceStatus: status, onedit: () => {}, ontemplates: () => {} });
  };

  test('the list warns about an enabled policy without full coverage', async () => {
    await list({});
    expect(text()).toContain('Standard coverage');
    await list({ enforcement_coverage: 'full' });
    expect(text()).not.toContain('Standard coverage');
    await list({ enabled: false });
    expect(text()).not.toContain('Standard coverage');
  });

  const edit = (over: Record<string, unknown>) =>
    show(ui.PolicyEditor, { open: true, projectId: 'p1', scope, policy: policy(over), eventTypes: [], range: '1h', status, canConfigure: true, onclose: () => {}, onsaved: () => {} });

  test('the editor warns while Standard is chosen', async () => {
    await edit({});
    expect(text()).toContain(STANDARD);
    await edit({ enforcement_coverage: 'full' });
    expect(text()).not.toContain(STANDARD);
  });

  test('the editor says that a Kill policy naming a file also refuses to start it', async () => {
    await edit({});
    expect(text()).toContain(PROGRAM);
    await edit({ event_types: ['connect'] });
    expect(text()).not.toContain(PROGRAM);
    await edit({ action: 'alert' });
    expect(text()).not.toContain(PROGRAM);
  });
});

describe('an untrusted proxy', () => {
  test('is named only when the control plane says so', async () => {
    me = { id: 'u1', role: 'admin', proxy_not_trusted: true };
    await show(ui.ProxyTrustAlert);
    expect(text()).toContain(PROXY);
    me = { id: 'u1', role: 'admin' };
    await show(ui.ProxyTrustAlert);
    expect(text()).not.toContain(PROXY);
  });

  test('the Projects page and the Administration shell show it once', () => {
    for (const file of ['../src/routes/projects/+page.svelte', '../src/routes/admin/+layout.svelte']) {
      expect(readFileSync(new URL(file, import.meta.url), 'utf8').split('<ProxyTrustAlert />')).toHaveLength(2);
    }
  });
});
