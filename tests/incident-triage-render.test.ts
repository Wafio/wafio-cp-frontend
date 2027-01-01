// What a reader of the incident queue sees, with the components running in a DOM: the behaviour in plain words, the
// known-program button, what is said about automatic closing, and the list of known programs.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import type { DetectionRule, HostIncident } from '../src/lib/api';
import { updateProject } from '../src/lib/api/projects';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/incident-entry');
let incidents: HostIncident[] = [];
let rules: DetectionRule[] = [];
let overview: unknown = null;
let bodies: unknown[] = [];
let mounted: Record<string, unknown> | null = null;

function incident(id: string, technique: string, comm: string, extra: Partial<HostIncident> = {}): HostIncident {
  return {
    id, project_id: 'p1', agent_id: 'g1', technique_id: technique, tactic: technique ? 'Discovery' : '', comm, severity: 4, severity_name: 'critical',
    status: 'open', event_count: 10, first_seen_at: '2026-09-27T09:00:00Z', last_seen_at: '2026-09-27T10:00:00Z', sample_description: 'sample', ...extra,
  };
}

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string, init: RequestInit = {}) => {
    const url = new URL(input, 'http://localhost');
    if (init.method === 'PUT') bodies.push(JSON.parse(String(init.body)));
    const answer = url.pathname.endsWith('/incidents')
      ? { incidents, total: incidents.length }
      : url.pathname.endsWith('/detection-rules') || url.pathname.endsWith('/rules')
        ? { rules, total: rules.length }
        : url.pathname.endsWith('/overview')
          ? overview
          : null;
    return new Response(JSON.stringify(answer ?? { ok: true }), { status: answer || init.method === 'PUT' ? 200 : 404, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/incident-entry.ts'));
});

afterAll(async () => {
  if (mounted) await ui.unmount(mounted);
  await GlobalRegistrator.unregister();
});

const settle = () => new Promise((done) => setTimeout(done, 30));
const scope = { epoch: 0, isStale: () => false, agentId: 'g1', hostId: 'h1' };

async function show(component: unknown, props: Record<string, unknown>) {
  if (mounted) await ui.unmount(mounted);
  document.body.innerHTML = '';
  const target = document.body.appendChild(document.createElement('div'));
  mounted = ui.mount(component as never, { target, props: props as never });
  ui.flushSync();
  await settle();
  ui.flushSync();
  return target;
}

const triage = (over: Record<string, unknown> = {}) =>
  show(ui.TriageView, {
    projectId: 'p1', scope, hostLabel: 'web-01', range: '1h', stats: null, canConfigure: true, technique: '', statusFilter: 'unresolved', scopeMode: 'host',
    onexplore: () => {}, onsuppress: () => {}, knownHref: () => '/known', ...over,
  });
const text = (node: Element) => (node.textContent ?? '').replace(/\s+/g, ' ');
const markButton = (target: Element, group: string) => target.querySelector<HTMLButtonElement>(`button[aria-label="Mark as known program: ${group}"]`)!;

describe('incident queue', () => {
  test('a row says what the program did, with the MITRE code as a second line', async () => {
    incidents = [incident('i1', 'T1083', 'YDService')];
    const page = text(await triage());
    expect(page).toContain('Tried to open sensitive files MITRE T1083 Discovery');
    expect(page).toContain('An incident is behaviour to check, not proof of an attack');
  });

  test('the program can be marked as known, except without a name or when a chain opened the incidents', async () => {
    incidents = [
      incident('i1', 'T1083', 'YDService'),
      incident('i2', '', ''),
      incident('i3', 'T1059', 'sh', { tactic: 'Execution', sample_description: 'execve /bin/sh [correlation:Web_Shell_Execution_Chain]' }),
    ];
    const target = await triage();
    expect(markButton(target, 'YDService · Discovery').disabled).toBe(false);
    expect(markButton(target, 'unknown · Unmapped').disabled).toBe(true);
    expect(markButton(target, 'unknown · Unmapped').title).toContain('no process name');
    expect(markButton(target, 'sh · Execution').disabled).toBe(true);
    expect(markButton(target, 'sh · Execution').title).toContain('correlation chain');
    expect(text(target)).toContain('Matched a correlation chain');
  });

  test.each([
    ['unknown', true, 'no process name'],
    ['YDService', false, 'Requires the member or owner role'],
  ] as const)('the opened row of %s says why the known-program button is off', async (comm, canConfigure, why) => {
    incidents = [incident('i1', 'T1083', 'YDService'), incident('i2', '', '')];
    const target = await triage({ canConfigure });
    expect(text(target)).not.toContain('is not available');
    [...target.querySelectorAll<HTMLButtonElement>('button[aria-expanded="false"]')].find((b) => b.getAttribute('aria-label')?.includes(comm))?.click();
    ui.flushSync();
    expect(text(target)).toContain('“Mark as known program” is not available.');
    expect(text(target)).toContain(why);
  });

  test.each([
    [true, 'closes by itself after 14 days', 'Project settings'],
    [false, 'do not close by themselves', '14 days'],
    [undefined, 'Incident queue', 'by themselves'],
  ] as const)('automatic closing %s', async (autoClose, said, notSaid) => {
    incidents = [incident('i1', 'T1083', 'YDService')];
    const target = await triage({ autoClose });
    expect(text(target)).toContain(said);
    expect(text(target)).not.toContain(notSaid);
    expect(target.querySelector('a[href="/projects/p1/settings/general"]') !== null).toBe(autoClose === false);
  });

  test('an incident the control plane closed says so instead of naming a user', async () => {
    incidents = [incident('i1', 'T1083', 'YDService', { status: 'resolved', resolved_at: '2026-10-11T10:00:00Z', resolved_by: 'auto' })];
    const target = await triage({ statusFilter: 'resolved' });
    [...target.querySelectorAll<HTMLButtonElement>('button[aria-expanded="false"]')].find((b) => b.getAttribute('aria-label')?.includes('YDService'))?.click();
    ui.flushSync();
    expect(text(target)).toContain('closed by the system');
    expect(text(target)).not.toContain('by auto');
  });
});

describe('program path', () => {
  const long = '/usr/local/qcloud/YunJing/YDEyes/YDService';
  const pathButton = (target: Element) => [...target.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.getAttribute('aria-label') === `Program path ${long}`);

  test('is under the process name, cut in the middle, and a press shows the whole of it', async () => {
    incidents = [incident('i1', 'T1083', 'YDService', { exe_path: long, exe_on_host: true })];
    const target = await triage();
    const button = pathButton(target)!;
    expect(button.getAttribute('aria-expanded')).toBe('false');
    expect(button.textContent).toContain('…');
    button.click();
    ui.flushSync();
    expect(button.getAttribute('aria-expanded')).toBe('true');
    expect(button.textContent!.trim()).toBe(long);
    expect(text(target)).not.toContain('path not confirmed');
  });

  test('says when it was not confirmed, and when it is not known', async () => {
    incidents = [incident('i1', 'T1083', 'sh', { exe_path: '/bin/sh' }), incident('i2', 'T1083', 'old')];
    const target = await triage();
    expect(text(target)).toContain('/bin/sh path not confirmed');
    expect(text(target).match(/Program path not known/g)).toHaveLength(1);
  });

  const event = { event_name: 'openat', category: 'file', comm: 'agent', pid: 7, severity: 3, severity_name: 'high', timestamp: '2026-09-27T10:00:00Z', action: 0, action_name: '' };
  test.each([
    ['confirmed', { exe_path: long, exe_on_host: true }, long, 'Not confirmed'],
    ['not confirmed', { exe_path: long }, 'Not confirmed on the host: the program runs in a container or a sandboxed service, its file was deleted or replaced, or users other than root can change it.', 'No path:'],
    ['not sent', {}, 'No path: the agent on this host is older, or the process was gone before the agent could read it.', 'Not confirmed'],
  ] as const)('in the event detail, a path %s', async (_, fields, said, notSaid) => {
    const detail = text(await show(ui.TraceEventDetail, { event: { ...event, ...fields } }));
    expect(detail).toContain('Program path');
    expect(detail).toContain(said);
    expect(detail).not.toContain(notSaid);
  });

  test('an enforcement action without a path does not blame the agent for it', async () => {
    const entry = { timestamp: event.timestamp, policy_id: 1, policy_name: 'p', action: 'alert', success: true, mode: 'kernel', event };
    const detail = text(await show(ui.TraceEventDetail, { event, entry }));
    expect(detail).toContain('No path: enforcement actions are recorded without it.');
    expect(detail).not.toContain('older');
  });

  test('is shown for a known program in the rules list', async () => {
    const known: DetectionRule = {
      id: 'r1', project_id: 'p1', host_id: 'h1', name: 'Known program: YDService', description: '', enabled: true, built_in: false, action: 'downgrade',
      conditions: [{ field: 'comm', op: 'eq', value: 'YDService' }, { field: 'exe_path', op: 'eq', value: long }],
      severity_override: 1, priority: 1, tags: ['triage-exception'], hit_count: 0, created_at: '2026-09-27T09:00:00Z', updated_at: '2026-09-27T09:00:00Z',
    };
    rules = [known];
    const target = await show(ui.DetectionRules, { projectId: 'p1', scope, canConfigure: true, onedit: () => {}, onfilter: () => {}, filter: 'known' });
    expect(pathButton(target)).toBeDefined();
    expect(text(target)).not.toContain('path not confirmed');
  });

  const openGroup = (target: Element) => {
    target.querySelector<HTMLButtonElement>('button[aria-expanded="false"][aria-label^="Incidents of"]')?.click();
    ui.flushSync();
    return [...target.querySelectorAll('.incident-table tbody tr')];
  };

  test('of an opened row is the path of one event, confirmed or not', async () => {
    incidents = [
      incident('i1', 'T1083', 'agent', { exe_path: '/opt/a/agent', exe_on_host: true }),
      incident('i2', 'T1083', 'agent', { exe_path: '/tmp/agent', agent_id: 'g2' }),
      incident('i3', 'T1083', 'agent', { agent_id: 'g3' }),
    ];
    const rows = openGroup(await triage()).map((row) => text(row));
    const row = (path: string) => rows.find((r) => r.includes(path))!;
    expect(row('/opt/a/agent')).toContain('Path of one event /opt/a/agent');
    expect(row('/opt/a/agent')).not.toContain('path not confirmed');
    expect(row('/tmp/agent')).toContain('Path of one event /tmp/agent path not confirmed');
    expect(rows.filter((r) => r.includes('Path of one event'))).toHaveLength(2);
    expect(rows.filter((r) => r.includes('Program path not known'))).toHaveLength(1);
  });

  test('in the overview says for each runtime event whether it was confirmed', async () => {
    const at = (pid: number, exe_path: string, exe_on_host?: boolean) => ({ ...event, pid, exe_path, exe_on_host });
    overview = { host_trace_events: [at(1, '/opt/a/agent', true), at(2, '/tmp/agent')] };
    const target = await show(ui.OverviewPage, {});
    const rows = [...target.querySelectorAll('tr')].filter((r) => r.querySelector('.program-path')).map((r) => text(r));
    expect(rows).toHaveLength(2);
    expect(rows[0]).toContain('/opt/a/agent');
    expect(rows[0]).not.toContain('path not confirmed');
    expect(rows[1]).toContain('/tmp/agent path not confirmed');
  });

  test('is shown in the overview under the program', async () => {
    const item = { id: 'i1', label: 'YDService', detail: '3 events', severity: 'high', observedAt: null, dueAt: null, href: '/x', program: { path: long, onHost: true } };
    const group = { key: 'k', kind: 'incident', severity: 'high', title: 't', summary: 's', count: 1, lastObserved: null, action: { label: 'Open incident', href: '/x' }, items: [item] };
    const props = { evidence: null, loading: false, error: null, notices: [], scopeLabel: 'all hosts', onrefresh: () => {} };
    expect((await show(ui.OverviewEvidence, { ...props, groups: [group] })).querySelectorAll('.program-path')).toHaveLength(1);
    const two = { ...group, count: 2, items: [item, { ...item, id: 'i2', program: undefined }] };
    expect((await show(ui.OverviewEvidence, { ...props, groups: [two] })).querySelectorAll('li .program-path')).toHaveLength(1);
    const elsewhere = { ...group, items: [{ ...item, program: { path: '/tmp/agent', onHost: false } }] };
    expect(text(await show(ui.OverviewEvidence, { ...props, groups: [elsewhere] }))).toContain('Path of one event /tmp/agent path not confirmed');
  });
});

describe('rule editor', () => {
  const prefill = () => ({
    draft: {
      name: 'Known program: agent', description: '', enabled: true, action: 'downgrade', severity_override: 1, priority: 1, tags: 'triage-exception',
      conditions: [{ field: 'comm', op: 'eq', value: 'agent' }, { field: 'exe_path', op: 'neq', value: '/opt/a/agent' }],
    },
  });
  const editor = () => show(ui.DetectionRuleEditor, { open: true, projectId: 'p1', hostId: 'h1', prefill: prefill(), canConfigure: true, onclose: () => {}, onsaved: () => {} });

  test('a known-program rule changed to Suppress goes behind the built-in rules', async () => {
    await editor();
    const priority = () => document.querySelector<HTMLInputElement>('input[type="number"]')!.value;
    expect(priority()).toBe('1');
    document.querySelector<HTMLButtonElement>('button[id$="-action"]')!.click();
    await settle();
    [...document.querySelectorAll<HTMLElement>('[role="option"]')].find((o) => text(o).trim() === 'Suppress')!.click();
    ui.flushSync();
    expect(priority()).toBe('100');
  });

  test('says where the built-in rules are, and what a path that is not equal leaves out', async () => {
    await editor();
    expect(text(document.body)).toContain('A rule at 100 runs after nearly all built-in rules');
    const hint = 'A program whose path is not confirmed on the host does not match this condition, so the rule skips it.';
    const value = [...document.querySelectorAll<HTMLInputElement>('input[aria-describedby]')].find((i) => i.value === '/opt/a/agent')!;
    expect(document.getElementById(value.getAttribute('aria-describedby')!)?.textContent).toBe(hint);
  });
});

describe('detection rules list', () => {
  const rule = (id: string, name: string, tags: string[]): DetectionRule => ({
    id, project_id: 'p1', host_id: 'h1', name, description: '', enabled: true, built_in: false, action: 'downgrade', conditions: [{ field: 'comm', op: 'eq', value: name }],
    severity_override: 1, priority: 1, tags, hit_count: 0, created_at: '2026-09-27T09:00:00Z', updated_at: '2026-09-27T09:00:00Z',
  });

  test('draws every rule when a stored one names a path twice', async () => {
    const twice = { ...rule('r1', 'first', ['triage-exception']), conditions: [{ field: 'exe_path', op: 'in', value: ['/opt/a', '/opt/a'] }] };
    rules = [twice, rule('r2', 'second', [])];
    const target = await show(ui.DetectionRules, { projectId: 'p1', scope, canConfigure: true, onedit: () => {}, onfilter: () => {}, filter: '' });
    expect(text(target)).toContain('second');
    expect(target.querySelectorAll('.program-path')).toHaveLength(1);
  });

  test('can show only the known programs', async () => {
    rules = [rule('r1', 'Known program: YDService', ['triage-exception']), rule('r2', 'Tag crontab changes', [])];
    const props = { projectId: 'p1', scope, canConfigure: true, onedit: () => {}, onfilter: () => {} };
    expect(text(await show(ui.DetectionRules, { ...props, filter: '' }))).toContain('Tag crontab changes');
    const known = text(await show(ui.DetectionRules, { ...props, filter: 'known' }));
    expect(known).toContain('Known program: YDService');
    expect(known).not.toContain('Tag crontab changes');
  });
});

describe('overview queue', () => {
  const group = { key: 'k', kind: 'incident', severity: 'critical', title: 't', summary: 's', mitre: 'MITRE T1083 Discovery', count: 1, lastObserved: null, action: { label: 'Open incident', href: '/x' }, items: [] };
  const props = { evidence: null, loading: false, error: null, notices: [], scopeLabel: 'all hosts', onrefresh: () => {} };

  test('says once what an incident is, and only when there is one', async () => {
    const shown = text(await show(ui.OverviewEvidence, { ...props, groups: [group, { ...group, key: 'k2' }] }));
    expect(shown.split('not proof of an attack')).toHaveLength(2);
    expect(shown).toContain('MITRE T1083 Discovery');
    expect(text(await show(ui.OverviewEvidence, { ...props, groups: [{ ...group, kind: 'certificate', mitre: undefined }] }))).not.toContain('not proof of an attack');
  });
});

test('the project update sends automatic closing only when the control plane has the setting', async () => {
  bodies = [];
  await updateProject('p1', 'Shop', '', true);
  await updateProject('p1', 'Shop', '', false);
  await updateProject('p1', 'Shop', '');
  expect(bodies).toEqual([
    { name: 'Shop', description: '', incident_auto_close: true },
    { name: 'Shop', description: '', incident_auto_close: false },
    { name: 'Shop', description: '' },
  ]);
});

describe('narrow screens', () => {
  test('each cell of the queue says what it is, for when the rows stack', async () => {
    incidents = [incident('i1', 'T1083', 'YDService')];
    const target = await triage();
    expect(target.querySelector('.ui-dt.is-stack td[data-label="Behaviour"]')).not.toBeNull();
  });
});

describe('detection rules', () => {
  test('the count line counts the rules that are shown', async () => {
    const rule = (id: string, tags: string[]): DetectionRule => ({
      id, project_id: 'p1', host_id: 'h1', name: id, description: '', enabled: true, built_in: false, action: 'suppress',
      conditions: [{ field: 'comm', op: 'eq', value: id }], severity_override: null, priority: 1, tags, hit_count: 0,
      created_at: '2026-09-27T09:00:00Z', updated_at: '2026-09-27T09:00:00Z',
    } as DetectionRule);
    rules = [rule('r1', ['triage-exception']), rule('r2', [])];
    const target = await show(ui.DetectionRules, { projectId: 'p1', scope, canConfigure: true, onedit: () => {}, onfilter: () => {}, filter: 'known' });
    expect(text(target)).toMatch(/must match\. 1 suppress/i);
  });
});
