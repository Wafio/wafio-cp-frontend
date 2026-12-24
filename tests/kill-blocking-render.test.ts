// The Kill blocking section as it is rendered on the server, without a DOM: what the switch says to assistive
// technology, and where the Agent tab shows it. Clicks cannot run here; what a click decides is tested in
// kill-blocking.test.ts.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import type { TraceStatus } from '../src/lib/api';
import { renderComponent } from './support/ssr';

// The UI barrel pulls in PageHeader, which reads `dev` from SvelteKit.
Bun.plugin({
  name: 'app-environment-stub',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { default: KillBlocking } = await import('../src/lib/components/runtime/KillBlocking.svelte');
const { default: AgentView } = await import('../src/lib/components/runtime/AgentView.svelte');
const { default: Switch } = await import('../src/lib/components/ui/Switch.svelte');

const status: TraceStatus = {
  running: true, probes: 40, probe_names: [], events_total: 0, events_dropped: 0, uptime_ms: 1, ringbuf_size_mb: 16, enforcement: true, policies_total: 1,
  agent_online: true, lsm_state: 'off', kill_blocking: null, kill_blocking_unavailable: '',
};
const scope = { epoch: 0, isStale: () => false, agentId: 'g1', hostId: 'h1' };
const section = (over: Partial<TraceStatus> = {}, props: { canConfigure?: boolean; canManage?: boolean } = {}) =>
  renderComponent(KillBlocking, { projectId: 'p1', scope, hostLabel: 'web-01', status: { ...status, ...over }, canConfigure: true, canManage: true, onchanged: () => {}, ...props } as never);

/** The switch button and the text of each element it is described by. */
function switchOf(html: string): { tag: string; described: string[] } {
  const tag = /<button[^>]*role="switch"[^>]*>/.exec(html)![0];
  const ids = /aria-describedby="([^"]*)"/.exec(tag)?.[1].split(' ') ?? [];
  const text = (id: string) => new RegExp(`<(p|div) id="${id}"[^>]*>([\\s\\S]*?)</\\1>`).exec(html)![2].replace(/<[^>]*>/g, '').trim();
  return { tag, described: ids.map(text) };
}

describe('Kill blocking section', () => {
  test('a switch that can be used is described by its line', async () => {
    const { tag, described } = switchOf(await section());
    expect(tag).toContain('aria-checked="false"');
    expect(tag).not.toContain('disabled');
    expect(described).toEqual(['Off: Kill policies only kill, after the operation has run.']);
  });

  test('a locked switch stays focusable and is described by its line and by the reason under it', async () => {
    const { tag, described } = switchOf(await section({}, { canManage: false }));
    expect(tag).toContain('aria-disabled="true"');
    expect(tag).not.toMatch(/ disabled[ =>]/);
    expect(described).toEqual(['Off: Kill policies only kill, after the operation has run.', 'Only a project owner can turn this on. A member can turn it off.']);
  });

  test('commands are code, and unchecked operations are counted below', async () => {
    const html = await section({ lsm_state: 'kernel_lacks_bpf', kill_blocking_unavailable: 'kernel_lacks_bpf' });
    expect(html).toMatch(/<code[^>]*>wafio-host-agent lsm enable<\/code>/);
    expect(html).not.toContain('`');
    const blocking = await section({ lsm_state: 'active', lsm_unsure: 2 });
    expect(blocking).toContain('2 operations could not be checked and were not blocked');
  });
});

describe('Switch without locked', () => {
  test('renders as before', async () => {
    const html = await renderComponent(Switch, { label: 'Enabled', hint: 'On by default.', id: 'x', disabled: true } as never);
    const { tag, described } = switchOf(html);
    expect(tag).toMatch(/ disabled[ =>]/);
    expect(tag).not.toContain('aria-disabled');
    expect(tag).toContain('aria-describedby="x-hint"');
    expect(described).toEqual(['On by default.']);
    expect(html).not.toContain('x-more');
  });
});

describe('Agent tab', () => {
  const view = (over: Partial<TraceStatus>) =>
    renderComponent(AgentView, { projectId: 'p1', scope, hostLabel: 'web-01', status: { ...status, ...over }, stats: null, eventTypes: [], canConfigure: true, canManage: true, onsaved: () => {} } as never);

  test('has Kill blocking between Agent status and Capture health, and no row for it among the facts', async () => {
    const html = await view({});
    const at = (title: string) => html.indexOf(`>${title}</h2>`);
    expect(at('Agent status')).toBeGreaterThan(-1);
    expect(at('Kill blocking (BPF-LSM)')).toBeGreaterThan(at('Agent status'));
    expect(at('Capture health')).toBeGreaterThan(at('Kill blocking (BPF-LSM)'));
    expect(html).not.toContain('<dt>Kill blocking</dt>');
  });
});
