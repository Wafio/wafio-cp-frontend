// The hosts page, running in a DOM: the host agents no host owns are listed and can be deleted there.
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/hosts-page-entry');
let mounted: Record<string, unknown> | null = null;
let configure = true;
let hosts: unknown[] = [];
let agents: Array<{ id: string; name: string; kind: string; hostname: string; host_id?: string; is_online: boolean; last_seen?: string; created_at: string }> = [];
let deletes: string[] = [];
let lists: string[] = [];
let fleetReads = 0;
let listFails = false;
let fleetFails = false;
/** The second window starts one row early, as when an agent registered between two reads. */
let repeatRow = false;

const agent = (id: string, over: Partial<(typeof agents)[number]> = {}) => ({
  id, name: id, kind: 'host', hostname: `${id}.local`, is_online: false, created_at: '2026-10-01T00:00:00Z', ...over,
});

const host = {
  id: 'h1', name: 'edge-1', labels: {}, status: 'online', host_key_prefix: 'wafh_ab12', hostname: 'edge-1', host_os: 'linux', host_os_version: '', host_kernel: '', host_arch: '',
  last_seen: null, created_at: '2026-09-01T10:00:00Z', revoked_at: null,
  protection: {
    firewall: { state: 'enforce', attached: true, xdp_mode: 'native', features: [], degraded: false, degraded_reasons: [], reported_at: null },
    runtime: { state: 'on', enforcing_policies: 0, enabled_policies: 0, missing_probes: 0, reported_at: null },
    incidents: { open_critical: 0, open_high: 0, acknowledged: 0 },
    agents: { host: null, waf: { count: 0, online: 0, outdated: false, oldest_version: null, agents: [] } },
    attention: [],
  },
};

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string, init: RequestInit = {}) => {
    const url = new URL(input, 'http://localhost');
    if (init.method === 'DELETE') {
      deletes.push(url.pathname + url.search);
      const id = url.pathname.split('/').pop();
      if (agents.find((a) => a.id === id)?.is_online && !url.searchParams.has('force')) {
        return json({ error: 'The agent is online.', code: 'AGENT_ONLINE', hint: 'Retry with ?force=1.' }, 409);
      }
      agents = agents.filter((a) => a.id !== id);
      return json({ status: 'ok', ok: true });
    }
    if (url.pathname.endsWith('/hosts/fleet')) {
      fleetReads++;
      if (fleetFails) return json({ error: 'Fleet failed.' }, 500);
      return json({ hosts, total: hosts.length, control_plane_version: '', unlinked_host_agents: agents.filter((a) => a.kind === 'host' && !a.host_id).length });
    }
    if (url.pathname.endsWith('/fleet/agents')) {
      lists.push(url.search);
      if (listFails) return json({ error: 'Agent list failed.' }, 500);
      // As the control plane: by kind, then one window of at most 100.
      const all = agents.filter((a) => a.kind === (url.searchParams.get('kind') ?? a.kind));
      const offset = Number(url.searchParams.get('offset') ?? 0);
      const limit = Math.min(Number(url.searchParams.get('limit') ?? 100), 100);
      const from = repeatRow && offset ? offset - 1 : offset;
      return json({ agents: all.slice(from, from + limit), total: all.length, limit, offset });
    }
    return json({ id: 'p1', name: 'P', effective_role: configure ? 'member' : 'viewer', permissions: { read: true, configure } });
  }) as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/hosts-page-entry.ts'));
});

afterEach(async () => {
  repeatRow = false;
  if (mounted) await ui.unmount(mounted);
  mounted = null;
  document.body.innerHTML = '';
});

afterAll(async () => {
  await GlobalRegistrator.unregister();
});

const settle = async () => {
  await new Promise((done) => setTimeout(done, 40));
  ui.flushSync();
};

async function show(over: { hosts?: unknown[]; agents?: typeof agents; configure?: boolean; listFails?: boolean }) {
  hosts = over.hosts ?? [host];
  agents = over.agents ?? [];
  configure = over.configure ?? true;
  deletes = [];
  lists = [];
  fleetReads = 0;
  listFails = over.listFails ?? false;
  fleetFails = false;
  const target = document.body.appendChild(document.createElement('div'));
  mounted = ui.mount(ui.HostsPage as never, { target });
  await settle();
  return target;
}

const button = (label: string) => [...document.querySelectorAll<HTMLButtonElement>('button')].find((b) => (b.getAttribute('aria-label') ?? b.textContent?.trim()) === label);
const openDialog = () => document.querySelector('dialog[open]');

describe('host agents without a host', () => {
  test('are listed with their hostname and connection; linked agents are not', async () => {
    const page = await show({ agents: [agent('lost', { is_online: true }), agent('quiet'), agent('linked', { host_id: 'h1' })] });
    expect(page.textContent).toContain('2 host agents are not linked to a host');
    expect(page.textContent).toContain('lost.local');
    expect(page.textContent).toContain('Online');
    expect(page.textContent).toContain('Never');
    expect(page.textContent).not.toContain('linked.local');
  });

  test('are read page by page until all that the count names are found', async () => {
    const linked = Array.from({ length: 120 }, (_, i) => agent(`linked-${i}`, { host_id: 'h1' }));
    const rest = Array.from({ length: 120 }, (_, i) => agent(`tail-${i}`, { host_id: 'h1' }));
    const page = await show({ agents: [...linked, agent('old'), ...rest, agent('waf', { kind: 'waf' })] });
    expect(page.textContent).toContain('old.local');
    expect(page.textContent).not.toContain('waf.local');
    expect(page.textContent).not.toContain('could be read');
    expect(lists).toEqual(['?kind=host&project=p1&limit=100&offset=0', '?kind=host&project=p1&limit=100&offset=100']);
  });

  test('a row that a new agent pushes to the next page is listed once', async () => {
    const linked = Array.from({ length: 99 }, (_, i) => agent(`linked-${i}`, { host_id: 'h1' }));
    repeatRow = true;
    const page = await show({ agents: [...linked, agent('edge'), agent('old')] });
    expect(lists).toHaveLength(2);
    expect(page.querySelectorAll('button[aria-label="Delete edge"]')).toHaveLength(1);
    expect(page.textContent).toContain('old.local');
  });

  test('a list that does not load says so and loads on retry', async () => {
    const page = await show({ agents: [agent('lost')], listFails: true });
    expect(page.textContent).toContain('Agent list failed.');
    expect(page.textContent).not.toContain('lost.local');
    listFails = false;
    [...page.querySelectorAll('button')].find((b) => /retry|try again/i.test(b.textContent ?? ''))!.click();
    await settle();
    expect(page.textContent).toContain('lost.local');
  });

  test('a cancelled delete resumes the refresh, and a failed reload keeps the list', async () => {
    const page = await show({ hosts: [], agents: [agent('lost')] });
    button('Delete lost')!.click();
    await settle();
    fleetFails = true;
    const before = fleetReads;
    button('Cancel')!.click();
    await settle();
    expect(fleetReads).toBe(before + 1);
    expect(deletes).toEqual([]);
    expect(page.textContent).toContain('Fleet failed.');
    expect(page.textContent).toContain('lost.local');
  });

  test('are listed on a project without hosts', async () => {
    const page = await show({ hosts: [], agents: [agent('lost')] });
    expect(page.textContent).toContain('No hosts yet');
    expect(page.textContent).toContain('1 host agent is not linked to a host');
    expect(button('Delete lost')).toBeDefined();
  });

  test('a role that cannot configure sees them and has no delete', async () => {
    const page = await show({ agents: [agent('lost')], configure: false });
    expect(page.textContent).toContain('lost.local');
    expect(page.textContent).toContain('A project member or owner can delete it.');
    expect(button('Delete lost')).toBeUndefined();
  });

  test('an online agent takes the typed name, then "Delete anyway", and both say the firewall goes', async () => {
    const page = await show({ hosts: [], agents: [agent('lost', { is_online: true })] });
    button('Delete lost')!.click();
    await settle();
    expect(button('Delete agent')!.disabled).toBe(true);
    expect(openDialog()!.textContent).toContain('removed together with its firewall rules and runtime security policies');
    const typed = openDialog()!.querySelector('input')!;
    typed.value = 'lost';
    typed.dispatchEvent(new Event('input', { bubbles: true }));
    ui.flushSync();
    button('Delete agent')!.click();
    await settle();
    expect(openDialog()!.textContent).toContain('lost is online');
    expect(openDialog()!.textContent).toContain('systemctl stop wafio-host-agent');
    expect(openDialog()!.textContent).not.toContain('force=1');
    expect(openDialog()!.textContent).toContain('the rules it enforces now are cleared');
    const before = fleetReads;
    button('Delete anyway')!.click();
    await settle();
    expect(fleetReads).toBe(before + 1);
    expect(document.activeElement).toBe(page.querySelector('h1'));
    expect(document.body.textContent).not.toContain('Delete lost?');
    expect(deletes).toEqual(['/api/projects/p1/agents/lost', '/api/projects/p1/agents/lost?force=1']);
    expect(openDialog()).toBeNull();
    expect(page.textContent).not.toContain('not linked to a host');
  });
});
