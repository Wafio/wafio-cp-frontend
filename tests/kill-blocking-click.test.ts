// Kill blocking with the components running in a DOM: what a click, Enter and Space on the switch send, and the
// policy list following the status.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import type { TraceStatus } from '../src/lib/api';
import { nextTraceStatus } from '../src/lib/trace-status';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/kill-blocking-entry');
let sent: { method: string; path: string; body?: unknown }[] = [];
let refusal: { status: number; body: Record<string, string> } | null = null;
let refreshed = 0;
let policies: { id: number; name: string; action: 'kill'; enabled: boolean; match_comm?: string; match_comm_mode?: 'word' | 'exact' }[] = [];
let mounted: Record<string, unknown> | null = null;

const status: TraceStatus = {
  running: true, probes: 40, probe_names: [], events_total: 0, events_dropped: 0, uptime_ms: 1, ringbuf_size_mb: 16, enforcement: true, policies_total: 1,
  agent_online: true, lsm_state: 'off', kill_blocking: null, kill_blocking_unavailable: '',
};
const on: Partial<TraceStatus> = { lsm_state: 'active', kill_blocking: true };
const unsupported: Partial<TraceStatus> = { lsm_state: 'kernel_unsupported', kill_blocking_unavailable: 'kernel_unsupported' };
const PUT = { method: 'PUT', path: '/api/projects/p1/host/trace/kill-blocking?agent_id=g1' };

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string, init: RequestInit = {}) => {
    const url = new URL(input, 'http://localhost');
    const method = init.method ?? 'GET';
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    sent.push({ method, path: url.pathname + url.search, ...(body && { body }) });
    const answer = method === 'PUT' ? (refusal?.body ?? body) : url.pathname.endsWith('/policies') ? policies : { ...status, lsm_candidate_ids: [1] };
    return new Response(JSON.stringify(answer), { status: (method === 'PUT' && refusal?.status) || 200, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/kill-blocking-entry.ts'));
});

afterAll(async () => {
  if (mounted) await ui.unmount(mounted);
  await GlobalRegistrator.unregister();
});

async function open(over: Partial<TraceStatus> = {}) {
  if (mounted) await ui.unmount(mounted);
  document.body.innerHTML = '';
  sent = [];
  refreshed = 0;
  refusal = null;
  policies = [];
  const target = document.body.appendChild(document.createElement('div'));
  const scope = { epoch: 0, isStale: () => false, agentId: 'g1', hostId: '' };
  const props = { projectId: 'p1', scope, hostLabel: 'web-01', status: { ...status, ...over }, canConfigure: true, canManage: true, onchanged: () => void refreshed++ };
  mounted = ui.mount(ui.KillBlocking, { target, props: props as never });
  ui.flushSync();
  return target.querySelector<HTMLButtonElement>('button[role="switch"]')!;
}

/** A browser turns these keys on a button into a click, Enter on keydown and Space on keyup, unless a handler prevents it. */
function use(button: HTMLButtonElement, how: 'click' | 'Enter' | 'Space') {
  expect(button.tagName).toBe('BUTTON');
  button.focus();
  if (how === 'click') return button.click();
  const press = (type: string) => button.dispatchEvent(new KeyboardEvent(type, { key: how === 'Space' ? ' ' : 'Enter', bubbles: true, cancelable: true }));
  const down = press('keydown');
  const up = how === 'Enter' || press('keyup');
  if (down && up) button.click();
}

const settle = () => new Promise((done) => setTimeout(done, 20));
const dialogButton = (text: string) => [...document.querySelectorAll<HTMLButtonElement>('dialog button')].find((b) => b.textContent?.trim() === text);
const puts = () => sent.filter((r) => r.method === 'PUT');

describe.each(['click', 'Enter', 'Space'] as const)('%s on the switch', (how) => {
  test.each([
    ['off', {}, 'Turn on blocking', true],
    ['on', on, 'Turn off blocking', false],
  ] as const)('%s: asks first, then sends the other choice', async (_, over, confirm, choice) => {
    const control = await open(over);
    use(control, how);
    await settle();
    expect(puts()).toEqual([]);
    use(dialogButton(confirm)!, how);
    await settle();
    expect(puts()).toEqual([{ ...PUT, body: { kill_blocking: choice } }]);
    expect(refreshed).toBe(1);
  });

  test('locked: sends nothing and stays', async () => {
    const control = await open(unsupported);
    use(control, how);
    await settle();
    expect(sent).toEqual([]);
    expect(document.querySelector('dialog[open]')).toBeNull();
    expect(control.getAttribute('aria-checked')).toBe('false');
  });
});

test.each([
  ['exact', 'These Kill policies start to block:'],
  ['word', 'These Kill policies start to block. One that matches part of a process name blocks only a process whose name equals a term:'],
] as const)('turning on names each Kill policy under the text that says what it will do (%s name)', async (match_comm_mode, blocks) => {
  const control = await open();
  policies = [
    { id: 1, name: 'Stop shells', action: 'kill', enabled: true, match_comm: 'sh', match_comm_mode },
    { id: 2, name: 'Guard tmp', action: 'kill', enabled: true },
  ];
  use(control, 'click');
  await settle();
  const lists = [...document.querySelectorAll('dialog ul')].map((list) => [list.previousElementSibling?.textContent, [...list.children].map((item) => item.textContent)]);
  expect(lists).toEqual([
    [blocks, ['Stop shells']],
    ['These only kill, as now, because the kernel cannot match them exactly:', ['Guard tmp']],
  ]);
});

test('the policy list shows the status the page holds, also after a stream frame', async () => {
  await open();
  await ui.unmount(mounted!);
  document.body.innerHTML = '';
  sent = [];
  policies = [{ id: 7, name: 'Protect certificates', action: 'kill', enabled: true }];
  const props = ui.reactive({
    projectId: 'p1',
    scope: { epoch: 0, isStale: () => false, agentId: 'g1', hostId: '' },
    section: 'enforcement',
    status: { ...status, lsm_state: 'active', lsm_policy_ids: [7] } as TraceStatus,
  });
  mounted = ui.mount(ui.PoliciesView, { target: document.body, props: props as never });
  await settle();
  expect(document.body.textContent).toContain('Blocks, then kills');
  // The agent leaves the empty list out.
  props.status = nextTraceStatus(props.status, { running: true, lsm_state: 'active' } as TraceStatus, true);
  ui.flushSync();
  expect(document.body.textContent).toContain('Kills only');
  expect(document.body.textContent).not.toContain('Blocks, then kills');
  expect(sent.filter((r) => r.path.includes('/status'))).toEqual([]);
});

test('a host that is not connected any more: the message shows, the switch stays, the status is read again', async () => {
  const control = await open();
  refusal = { status: 409, body: { error: 'Not connected.', code: 'KILL_BLOCKING_UNAVAILABLE', reason: 'not_connected' } };
  use(control, 'click');
  await settle();
  use(dialogButton('Turn on blocking')!, 'click');
  await settle();
  expect(document.querySelector('[role="alert"]')?.textContent).toContain('Not connected.');
  expect(document.querySelector('dialog[open]')).toBeNull();
  expect(control.getAttribute('aria-checked')).toBe('false');
  expect(refreshed).toBe(1);
});
