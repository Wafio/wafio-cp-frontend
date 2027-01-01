// What a reader sees when a service behaves unlike itself: the incident and its accept, the Services list, the project
// switch and the built-in rules in words, with the components running in a DOM.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { BehaviourEntry, BehaviourPage, DetectionRule, HostIncident } from '../src/lib/api';
import { acceptableActs } from '../src/lib/components/runtime/behaviour';
import { DETECTION_FIELDS, formatConditions } from '../src/lib/components/runtime/detection';
import { auditActionLabel, PROJECT_AUDIT_CATEGORIES } from '../src/lib/audit-labels';
import { readRuntimeUrl } from '../src/lib/components/runtime/url';
import { groupAttention } from '../src/lib/overview';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/behaviour-entry');
let mounted: Record<string, unknown> | null = null;
let incidents: HostIncident[] = [];
let rules: DetectionRule[] = [];
let behaviour: BehaviourPage;
let project: Record<string, unknown> = {};
let sent: { method: string; path: string; search: string; body?: any }[] = [];
let refusal: { status: number; body: unknown; method?: string } | null = null;
/** Answers the list by its query instead of `behaviour`. */
let answer: ((query: URLSearchParams) => BehaviourPage) | null = null;
/** Keeps the next list back until it settles. */
let hold: Promise<void> | null = null;

const incident = (id: string, extra: Partial<HostIncident> = {}): HostIncident => ({
  id, project_id: 'p1', agent_id: 'g1', technique_id: 'T1059', tactic: 'Execution', comm: 'php8.3-fpm.service', severity: 3, severity_name: 'high',
  status: 'open', event_count: 1, first_seen_at: '2026-12-27T09:00:00Z', last_seen_at: '2026-12-27T10:00:00Z',
  sample_description: 'php8.3-fpm.service started curl. First seen today, the service has been watched for 23 days.', exe_path: 'curl', ...extra,
});
const one = (extra: Partial<HostIncident> = {}) =>
  incident('i1', { behaviour: 'one', behaviour_entries: [{ id: 'e1', question: 'start', target: '/usr/bin/curl', accepted: false }], ...extra });
const entry = (id: string, extra: Partial<BehaviourEntry> = {}): BehaviourEntry => ({
  id, host_id: 'h1', service: 'nginx.service', question: 'start', target: 'bare sh', state: 'new', first_seen_at: '2026-12-20T09:00:00Z', last_seen_at: '2026-12-27T09:00:00Z', ...extra,
});
const page = (extra: Partial<BehaviourPage> = {}): BehaviourPage => ({ alerts: true, please_check: 0, would_report: 0, unlisted: [], data: [], total: 0, project_accepts: [], ...extra });

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string, init: RequestInit = {}) => {
    const url = new URL(input, 'http://localhost');
    const method = init.method ?? 'GET';
    sent.push({ method, path: url.pathname, search: url.search, body: init.body ? JSON.parse(String(init.body)) : undefined });
    if (refusal && url.pathname.includes('/behaviour') && (!refusal.method || refusal.method === method)) return Response.json(refusal.body, { status: refusal.status });
    const path = url.pathname;
    if (method === 'POST') return Response.json({ accepts: [], resolved_incidents: ['i1'] });
    if (method !== 'GET') return Response.json({ ok: true });
    if (path.endsWith('/incidents')) return Response.json({ incidents, total: incidents.length });
    if (path.endsWith('/behaviour')) {
      const now = answer ? answer(url.searchParams) : behaviour;
      const wait = hold;
      hold = null;
      await wait;
      return Response.json(now);
    }
    if (path.endsWith('/rules') || path.endsWith('/detection-rules')) return Response.json({ rules, total: rules.length });
    if (path === '/api/projects/p1') return Response.json(project);
    if (path.endsWith('/config')) return Response.json({ rules_json: {}, config_revision: 1 });
    return Response.json({ error: 'not here' }, { status: 404 });
  }) as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/behaviour-entry.ts'));
});

beforeEach(() => {
  sent = [];
  refusal = null;
  answer = null;
  hold = null;
  incidents = [];
  rules = [];
  behaviour = page();
});

afterAll(async () => {
  if (mounted) await ui.unmount(mounted);
  await GlobalRegistrator.unregister();
});

const settle = async () => {
  await new Promise((done) => setTimeout(done, 30));
  ui.flushSync();
};
const scope = { epoch: 0, isStale: () => false, agentId: 'g1', hostId: 'h1' };

async function show(component: unknown, props: Record<string, unknown>) {
  if (mounted) await ui.unmount(mounted);
  document.body.innerHTML = '';
  const target = document.body.appendChild(document.createElement('div'));
  mounted = ui.mount(component as never, { target, props: props as never });
  await settle();
  return target;
}

const triage = (over: Record<string, unknown> = {}) =>
  show(ui.TriageView, {
    projectId: 'p1', scope, hostLabel: 'web-01', range: '1h', stats: null, canConfigure: true, technique: '', statusFilter: 'unresolved', scopeMode: 'host',
    onexplore: () => {}, onsuppress: () => {}, knownHref: () => '/known', servicesHref: () => '/services', ...over,
  });
const services = (over: Record<string, unknown> = {}) => show(ui.ServicesView, { projectId: 'p1', hostId: 'h1', canConfigure: true, ...over });
const text = (node: Element) => (node.textContent ?? '').replace(/\s+/g, ' ');
const button = (name: string, root: ParentNode = document) =>
  [...root.querySelectorAll<HTMLButtonElement>('button')].find((b) => (b.getAttribute('aria-label') ?? text(b).trim()).startsWith(name));
const press = async (name: string, root: ParentNode = document) => {
  const found = button(name, root);
  if (!found) throw new Error(`no button ${name}`);
  found.click();
  await settle();
};
const dialog = () => document.querySelector<HTMLDialogElement>('dialog[open]');
const radios = () => [...dialog()!.querySelectorAll<HTMLInputElement>('input[type="radio"]')];
const boxes = () => [...dialog()!.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')];
/** A press by keyboard or pointer: the button has focus when it acts. */
const activate = async (found: HTMLButtonElement) => {
  found.focus();
  found.click();
  await settle();
};
const chooseState = async (label: string) => {
  document.getElementById('services-state')!.click();
  await settle();
  [...document.querySelectorAll<HTMLElement>('[role="option"]')].find((o) => text(o).trim() === label)!.click();
  await settle();
};
const posted = () => sent.filter((r) => r.method === 'POST').map((r) => r.body);

describe('the incident', () => {
  test('says what the service did and offers to accept it, not to mark a known program', async () => {
    incidents = [one()];
    const target = await triage();
    expect(text(target)).toContain('Behaved unlike itself');
    expect(text(target)).toContain('start: /usr/bin/curl');
    expect(text(target)).toContain('accept what a service normally does');
    expect(target.querySelector('label.ui-dt-pick > input[type="checkbox"]')!.getAttribute('aria-label')).toBe('Select php8.3-fpm.service · Execution');
    expect(button('Mark as known program', target)).toBeUndefined();
    expect(button('Accept as normal', target)).toBeDefined();
    await press('Incidents of', target);
    expect(text(target)).not.toContain('is not available');
    expect(text(target)).not.toContain('Program path');
    expect(text(target)).toContain('Resolve only closes the incident');
    expect(text(target)).toContain('If not, find out who did before you resolve it.');
    expect(text(target)).toContain('Explore shows all high and critical events of this tactic on the host');
    expect(target.querySelector('ul.acts')!.getAttribute('tabindex')).toBe('0');
    expect(target.querySelector('a[href="/services"]')).not.toBeNull();
  });

  test('accepting for all hosts sends the choice, and focus goes to what happened', async () => {
    incidents = [one()];
    const target = await triage();
    await press('Accept as normal: php8.3-fpm.service', target);
    expect(text(dialog()!)).toContain('php8.3-fpm.service start: /usr/bin/curl');
    expect(text(dialog()!)).toContain('You can take it back');
    dialog()!.querySelectorAll<HTMLInputElement>('input[type="radio"]')[1].click();
    incidents = [];
    await press('Accept as normal', dialog()!);
    expect(posted()).toEqual([{ entry_ids: ['e1'], all_hosts: true }]);
    expect(dialog()).toBeNull();
    expect(document.activeElement?.id).toBe('triage-accepted');
    expect(text(target)).toContain('accepted for every host of this project. 1 incident resolved.');
  });

  test('single entries of a group can be left out', async () => {
    incidents = [
      incident('g', {
        behaviour: 'group',
        behaviour_entries: [
          { id: 'e1', question: 'start', target: 'curl', accepted: false },
          { id: 'e2', question: 'start', target: 'id', accepted: false },
          { id: 'e3', question: 'start', target: 'uname', accepted: true },
        ],
      }),
    ];
    const target = await triage();
    await press('Accept as normal: php8.3-fpm.service', target);
    expect(boxes().map((b) => b.checked)).toEqual([true, true]);
    boxes()[0].click();
    await settle();
    await press('Accept 1 thing', dialog()!);
    expect(posted()).toEqual([{ entry_ids: ['e2'], all_hosts: false }]);
  });

  test('a refused accept keeps the dialog and says why', async () => {
    incidents = [one()];
    refusal = { status: 404, body: { error: 'no such entry', code: 'NOT_FOUND' } };
    const target = await triage();
    refusal = null;
    await press('Accept as normal: php8.3-fpm.service', target);
    refusal = { status: 404, body: { error: 'no such entry', code: 'NOT_FOUND' } };
    await press('Accept as normal', dialog()!);
    expect(text(dialog()!)).toContain('no such entry');
    expect(document.querySelector('#triage-accepted')).toBeNull();
  });

  test('one with more new things than it can offer has no button and says what to do', async () => {
    incidents = [incident('o', { behaviour: 'overflow', behaviour_entries: [{ id: 'e1', question: 'start', target: 'curl', accepted: false }] })];
    let target = await triage();
    expect(button('Accept as normal', target)).toBeUndefined();
    await press('Incidents of', target);
    expect(button('Accept as normal', target)).toBeUndefined();
    expect(text(target)).toContain('Accept them under Policies, Services, then resolve this incident.');
    // One such incident can also count what a full list had no room for.
    expect(text(target)).toContain('What a full list had no room for is not there, and is reported again.');
    expect(text(target)).not.toContain('reported again the next time');
    expect(text(target)).not.toContain('“Accept as normal” tells WAFio');

    // A full list keeps no entries.
    incidents = [incident('o', { behaviour: 'overflow', last_seen_at: new Date().toISOString() })];
    target = await triage();
    await press('Incidents of', target);
    expect(text(target)).toContain('The same things are reported again the next time.');
    expect(text(target)).not.toContain('Accept them under');

    // An old one may have lost its entries with a service that is gone.
    incidents = [incident('o', { behaviour: 'overflow', last_seen_at: '2020-01-01T00:00:00Z' })];
    target = await triage();
    await press('Incidents of', target);
    expect(text(target)).toContain('what this incident named is no longer in the list of the service');
    expect(text(target)).not.toContain('The list of this service is full');
  });

  test('one whose entries are gone says why there is nothing to accept', async () => {
    incidents = [incident('i1', { behaviour: 'one' })];
    const target = await triage();
    await press('Incidents of', target);
    expect(button('Accept as normal', target)).toBeUndefined();
    expect(text(target)).toContain('what this incident named is no longer in the list of the service');
  });

  test('says what an accept covers, which is more than the one event', async () => {
    incidents = [
      incident('g', {
        behaviour: 'group',
        behaviour_entries: [
          { id: 'e1', question: 'start', target: 'temporary file', accepted: false },
          { id: 'e2', question: 'start', target: 'file in memory', accepted: false },
          { id: 'e3', question: 'start', target: 'curl', accepted: false },
          { id: 'e4', question: 'write', target: '/etc/cron.d/job-*', accepted: false },
          { id: 'e5', question: 'connect', target: 'sh :443', accepted: false },
        ],
      }),
    ];
    const target = await triage();
    await press('Accept as normal: php8.3-fpm.service', target);
    const said = text(dialog()!);
    for (const line of [
      'start: any file from a temporary folder',
      'start: any program held in memory',
      'start: any program named curl, with any arguments',
      'write: /etc/cron.d/job-*',
      'connect to: any public address on port 443, from sh',
      '* stands for any number or ID.',
      'A harmful file in a temporary folder would not be reported for this service either.',
      'A harmful program held in memory would not be reported for this service either.',
    ])
      expect(said).toContain(line);
    expect(said).not.toContain('exactly');
    expect(button('Accept 5 things', dialog()!)).toBeDefined();
    // What is left out of the accept is not warned about.
    boxes()[0].click();
    await settle();
    expect(text(dialog()!)).not.toContain('A harmful file in a temporary folder');
    expect(button('Accept 4 things', dialog()!)).toBeDefined();
  });

  test('a long name is cut in the middle, in the queue and in the dialog, and can be opened', async () => {
    const long = `/var/www/${'releases-and-more/'.repeat(5)}run.sh`;
    const full = `start: ${long}`;
    incidents = [one({ behaviour_entries: [{ id: 'e1', question: 'start', target: long, accepted: false }] })];
    let target = await triage();
    const cut = button(full, target)!;
    expect(text(cut)).toContain('…');
    expect(text(cut)).not.toContain(long);
    await activate(cut);
    expect(text(cut)).toContain(long);
    await press('Accept as normal: php8.3-fpm.service', target);
    expect(text(dialog()!)).not.toContain(long);
    await press(full, dialog()!);
    expect(text(dialog()!)).toContain(long);
    await press('Cancel', dialog()!);

    // In a list of several the button is beside the box, so a press on the name still ticks it.
    incidents = [incident('g', { behaviour: 'group', behaviour_entries: [{ id: 'e1', question: 'start', target: long, accepted: false }, { id: 'e2', question: 'start', target: 'id', accepted: false }] })];
    target = await triage();
    await press('Accept as normal: php8.3-fpm.service', target);
    expect(boxes()[0].getAttribute('aria-label')).toBe(full);
    expect(boxes()[1].getAttribute('aria-label')).toBeNull();
    expect(text(dialog()!)).not.toContain(long);
    await press(`Show all: ${full}`, dialog()!);
    expect(text(dialog()!)).toContain(long);
  });

  test('names the host, and "all hosts" does not stay chosen', async () => {
    incidents = [one()];
    const target = await triage();
    await press('Accept as normal: php8.3-fpm.service', target);
    expect(text(dialog()!)).toContain('web-01 only');
    radios()[1].click();
    await press('Cancel', dialog()!);
    await press('Accept as normal: php8.3-fpm.service', target);
    expect(radios()[0].checked).toBe(true);
    radios()[1].click();
    radios()[0].click();
    await press('Accept as normal', dialog()!);
    expect(posted()).toEqual([{ entry_ids: ['e1'], all_hosts: false }]);
    expect(text(target)).toContain('1 thing accepted for web-01.');
  });

  test('the row offers what every incident of its group names', async () => {
    incidents = [one(), incident('i2', { behaviour: 'one', behaviour_entries: [{ id: 'e2', question: 'start', target: 'id', accepted: false }] })];
    const target = await triage();
    await press('Accept as normal: php8.3-fpm.service', target);
    await press('Accept 2 things', dialog()!);
    expect((posted()[0].entry_ids as string[]).toSorted()).toEqual(['e1', 'e2']);
  });

  test('marks what is accepted already, in the row and in the incident', async () => {
    incidents = [incident('g', { behaviour: 'group', behaviour_entries: [{ id: 'e1', question: 'start', target: 'curl', accepted: true }, { id: 'e2', question: 'start', target: 'id', accepted: false }] })];
    const target = await triage();
    const lines = (selector: string) => [...target.querySelectorAll(selector)].map((n) => text(n).trim().replace(/\s*accepted$/, ' (marked)'));
    expect(lines('.act')).toEqual(['start: curl (marked)', 'start: id']);
    await press('Incidents of', target);
    expect(lines('.acts li')).toEqual(['start: curl (marked)', 'start: id']);
  });

  test('resolving says what follows, for a service and for a program', async () => {
    incidents = [one()];
    let target = await triage();
    await press('Incidents of', target);
    await press('Resolve: php8.3-fpm.service start: /usr/bin/curl', target);
    expect(text(dialog()!)).toContain('Nothing is accepted: the next time the service does this, it is reported again.');
    await press('Cancel', dialog()!);
    incidents = [incident('i2', { comm: 'curl' })];
    target = await triage();
    await press('Incidents of', target);
    await press('Resolve: curl T1059', target);
    expect(text(dialog()!)).toContain('A new incident opens if the activity is observed again.');
    expect(text(dialog()!)).not.toContain('Nothing is accepted');
  });

  test('focus stays with the row after a failed accept and after the notice is closed', async () => {
    incidents = [one()];
    const target = await triage();
    const opener = button('Accept as normal: php8.3-fpm.service', target)!;
    const row = opener.closest('tr');
    await activate(opener);
    refusal = { status: 500, body: { error: 'database is away' } };
    await press('Accept as normal', dialog()!);
    expect(dialog()!.contains(document.activeElement)).toBe(true);
    expect(text(document.activeElement!)).toContain('database is away');
    await press('Cancel', dialog()!);
    expect(document.activeElement).toBe(opener);

    refusal = null;
    await activate(opener);
    incidents = [one({ behaviour_entries: [{ id: 'e1', question: 'start', target: '/usr/bin/curl', accepted: true }] })];
    await press('Accept as normal', dialog()!);
    await press('Dismiss', target);
    // The button went with the accept: the first control of its row has the focus.
    expect(opener.isConnected).toBe(false);
    expect(document.activeElement?.closest('tr')).toBe(row);
  });

  test('a viewer reads it and cannot accept', async () => {
    incidents = [one()];
    const target = await triage({ canConfigure: false });
    expect(button('Accept as normal', target)!.disabled).toBe(true);
    await press('Incidents of', target);
    for (const b of [...target.querySelectorAll('button')].filter((b) => text(b).includes('Accept as normal'))) expect(b.disabled).toBe(true);
  });

  test('from a control plane without behaviour it is as before', async () => {
    incidents = [incident('i1', { comm: 'curl', sample_description: 'sample', exe_path: '/usr/bin/curl' })];
    const target = await triage();
    expect(text(target)).toContain('Tried to run commands');
    expect(text(target)).not.toContain('accept what a service');
    await press('Incidents of', target);
    expect(text(target)).not.toContain('Explore shows all');
    expect(button('Mark as known program', target)).toBeDefined();
    expect(button('Accept as normal', target)).toBeUndefined();
  });
});

describe('the Services list', () => {
  const accept = { id: 'a1', host_id: null, service: 'cron.service', question: 'start' as const, target: 'curl', accepted_by: 'u1', accepted_at: '2026-12-27T09:00:00Z' };

  test('says what each service does, in the order the server gives, with what to check first', async () => {
    behaviour = page({
      please_check: 1,
      total: 3,
      data: [entry('e1', { state: 'please_check' }), entry('e2', { question: 'connect', target: ':443', state: 'learned' }), entry('e3', { state: 'accepted', accept })],
    });
    const target = await services();
    expect(sent[0].search).toBe('?host_id=h1&limit=50');
    expect(text(target)).toContain('1 to check');
    const rows = [...target.querySelectorAll('tbody tr')].map((row) => [...row.querySelectorAll('th, td')].map((cell) => text(cell).trim()).join(' | '));
    expect(rows[0]).toContain('nginx.service | Starts sh without a command | Please check');
    expect(rows[1]).toContain('Connects to :443 | Learned');
    expect(rows[2]).toContain('Accepted on every host');
    // Only what would be reported can be accepted, and only what was accepted taken back.
    expect([...target.querySelectorAll('tbody tr')].map((row) => [...row.querySelectorAll('button')].map((b) => text(b).trim()))).toEqual([['Accept as normal…'], [], ['Take back…']]);
  });

  test('accepts an entry and takes an accept back, with focus on what happened', async () => {
    behaviour = page({ total: 1, data: [entry('e1')], project_accepts: [accept] });
    const target = await services();
    await press('Accept as normal: nginx.service', target);
    await press('Accept as normal', dialog()!);
    expect(posted()).toEqual([{ entry_ids: ['e1'], all_hosts: false }]);
    expect(document.activeElement?.id).toBe('services-notice');

    await press('Take back on every host: cron.service starts curl', target);
    expect(text(dialog()!)).toContain('on every host of this project');
    await press('Take back', dialog()!);
    expect(sent.find((r) => r.method === 'DELETE')!.path).toBe('/api/projects/p1/host/behaviour/accepts/a1');
    expect(document.activeElement?.id).toBe('services-notice');
    expect(text(target)).toContain('Taken back');
    expect(text(target)).toContain('cron.service starts curl is judged again.');
  });

  test('pages a long list, and narrows it by state from the first page', async () => {
    behaviour = page({ total: 200, data: Array.from({ length: 50 }, (_, i) => entry(`e${i}`)) });
    const target = await services();
    expect(target.querySelectorAll('tbody tr')).toHaveLength(50);
    await press('Next', target);
    expect(sent.at(-1)!.search).toBe('?host_id=h1&limit=50&offset=50');
    await chooseState('New');
    expect(sent.at(-1)!.search).toBe('?host_id=h1&state=new&limit=50');
  });

  test('a page that an accept emptied gives way to the one before', async () => {
    answer = (query) => (query.has('offset') ? page({ total: 50 }) : page({ total: 51, data: [entry('e1')] }));
    const target = await services();
    await press('Next', target);
    expect(sent.at(-1)!.search).toBe('?host_id=h1&limit=50');
    expect(text(target)).toContain('nginx.service');
  });

  test('a late answer for the old filter is left aside', async () => {
    let release = () => {};
    hold = new Promise<void>((done) => (release = done));
    behaviour = page({ total: 1, data: [entry('old', { service: 'old.service' })] });
    const target = await services();
    behaviour = page({ total: 1, data: [entry('new', { service: 'cron.service' })] });
    await chooseState('New');
    release();
    await settle();
    expect(text(target)).toContain('cron.service');
    expect(text(target)).not.toContain('old.service');
  });

  const mine = (id: string, service: string) => ({ ...accept, id, host_id: 'h1', service });
  const accepted = (a: typeof accept | ReturnType<typeof mine>) => entry(`of-${a.id}`, { service: a.service, target: 'curl', state: 'accepted', accept: a });

  test('take back in a row removes the accept of that row', async () => {
    behaviour = page({ total: 2, data: [accepted(mine('a2', 'cron.service')), accepted(mine('a3', 'nginx.service'))] });
    const target = await services();
    await press('Take back: nginx.service', target);
    await press('Take back', dialog()!);
    expect(sent.filter((r) => r.method === 'DELETE').map((r) => r.path)).toEqual(['/api/projects/p1/host/behaviour/accepts/a3']);
  });

  test('says when a thing stays accepted after a take back', async () => {
    const own = mine('a2', 'cron.service');
    behaviour = page({ total: 1, data: [accepted(own)], project_accepts: [accept] });
    let target = await services();
    await press('Take back: cron.service', target);
    expect(text(dialog()!)).toContain('stays accepted: it is also accepted on every host of this project');
    behaviour = page({ total: 1, data: [accepted(accept)], project_accepts: [accept] });
    await press('Take back', dialog()!);
    expect(text(target)).toContain('cron.service starts curl is still accepted on every host.');

    // The other way round: the accept of this host stays.
    behaviour = page({ total: 1, data: [accepted(own)], project_accepts: [accept] });
    target = await services({ hostLabel: 'web-01' });
    await press('Take back on every host: cron.service', target);
    behaviour = page({ total: 1, data: [accepted(own)] });
    await press('Take back', dialog()!);
    expect(text(target)).toContain('cron.service starts curl is still accepted on web-01.');
  });

  test('a refused take back is not shown as done, and one already gone says so', async () => {
    behaviour = page({ total: 1, data: [accepted(mine('a2', 'cron.service'))] });
    const target = await services();
    await press('Take back: cron.service', target);
    refusal = { status: 500, body: { error: 'database is away' }, method: 'DELETE' };
    await press('Take back', dialog()!);
    expect(text(target)).toContain('Not taken back');
    expect(text(target)).not.toContain('Taken back');
    expect(text(target)).not.toContain('judged again');
    refusal = { status: 404, body: { error: 'accept not found', code: 'NOT_FOUND' }, method: 'DELETE' };
    await press('Take back: cron.service', target);
    await press('Take back', dialog()!);
    expect(text(target)).toContain('Somebody else took it back already.');
    expect(text(target)).not.toContain('Not taken back');
  });

  test('a second press while the first is under way sends nothing more', async () => {
    behaviour = page({ total: 2, data: [entry('e1'), accepted(mine('a2', 'cron.service'))] });
    const target = await services();
    await press('Accept as normal: nginx.service', target);
    const accepting = button('Accept as normal', dialog()!)!;
    accepting.click();
    accepting.click();
    await settle();
    expect(posted()).toHaveLength(1);
    await press('Take back: cron.service', target);
    const taking = button('Take back', dialog()!)!;
    taking.click();
    taking.click();
    await settle();
    expect(sent.filter((r) => r.method === 'DELETE')).toHaveLength(1);
  });

  test('names the host it accepted for, and closing the notice returns to the row', async () => {
    behaviour = page({ total: 1, data: [entry('e1')] });
    const target = await show(ui.PoliciesView, { projectId: 'p1', scope, section: 'services', services: true, hostLabel: 'web-01', canConfigure: true, onsection: () => {}, oneditpolicy: () => {}, oneditrule: () => {}, onpoliciesimported: () => {}, onrulefilter: () => {} });
    const opener = button('Accept as normal: nginx.service', target)!;
    const row = opener.closest('tr');
    await activate(opener);
    expect(text(dialog()!)).toContain('web-01 only');
    behaviour = page({ total: 1, data: [accepted(mine('a2', 'nginx.service'))] });
    answer = () => page({ total: 1, data: [{ ...entry('e1'), state: 'accepted', accept: mine('a2', 'nginx.service') }] });
    await press('Accept as normal', dialog()!);
    expect(text(target)).toContain('Accepted for web-01.');
    await press('Dismiss', target);
    expect(document.activeElement?.closest('tr')).toBe(row);
  });

  test('shows the day something was last seen, and says which files are listed', async () => {
    behaviour = page({ total: 1, data: [entry('e1', { question: 'write', target: '/etc/cron.d/job' })] });
    const target = await services();
    expect(text(target)).toContain('a new file in the web folder is not one of them');
    const seen = text([...target.querySelectorAll('tbody tr td')].find((td) => text(td).includes('first'))!);
    expect(seen).not.toMatch(/\d:\d\d/);
    expect(target.querySelector('tbody code.literal')).not.toBeNull();
    expect(readFileSync(join(import.meta.dir, '../src/app.css'), 'utf8')).toContain('.literal { direction: ltr; unicode-bidi: bidi-override; }');
  });

  test('says when alerts are off and how many things would have been reported', async () => {
    behaviour = page({ alerts: false, would_report: 3 });
    const off = text(await services());
    expect(off).toContain('Alerts are off for this project');
    expect(off).toContain('3 things on this host that are not accepted have been reported, or would have been with alerts on.');
    expect(off).toContain('not a number of incidents');
    behaviour = page();
    expect(text(await services())).not.toContain('Alerts are off');
  });

  test('names services without a list and why', async () => {
    behaviour = page({ unlisted: [{ host_id: 'h1', service: 'jenkins.service' }] });
    const page_ = text(await services());
    expect(page_).toContain('Services without a list');
    expect(page_).toContain('jenkins.service');
    expect(page_).toContain('200 for a service, 2,000 for a host');
  });

  test('empty says what is needed, an error offers to retry, and a viewer changes nothing', async () => {
    expect(text(await services())).toContain('host agent 2.4.0 or later');
    refusal = { status: 500, body: { error: 'database is away' } };
    const failed = await services();
    expect(text(failed)).toContain('database is away');
    expect(button('Retry', failed)).toBeDefined();
    refusal = null;
    behaviour = page({ total: 2, data: [entry('e1'), entry('e2', { state: 'accepted', accept })], project_accepts: [accept] });
    const read = await services({ canConfigure: false });
    const actions = [...read.querySelectorAll('tbody button')];
    expect(actions.length).toBe(3);
    expect(actions.every((b) => (b as HTMLButtonElement).disabled)).toBe(true);
  });

  test('is a section of Policies only with a control plane that knows it', async () => {
    const props = { projectId: 'p1', scope, section: 'services', onsection: () => {}, oneditpolicy: () => {}, oneditrule: () => {}, onpoliciesimported: () => {}, onrulefilter: () => {} };
    const tabs = (target: Element) => [...target.querySelectorAll('[role="tab"]')].map((tab) => text(tab).trim());
    const known = await show(ui.PoliciesView, { ...props, services: true });
    expect(tabs(known)).toContain('Services');
    expect(text(known)).toContain('What each service on this host');
    sent = [];
    const older = await show(ui.PoliciesView, props);
    expect(tabs(older)).not.toContain('Services');
    expect(sent.some((r) => r.path.endsWith('/behaviour'))).toBe(false);
    expect(readRuntimeUrl('?tab=policies&section=services').section).toBe('services');
  });
});

describe('the project switch', () => {
  const stored = { id: 'p1', name: 'Shop', code: 'SHOP', description: '', created_at: '2026-01-01T00:00:00Z', effective_role: 'owner', permissions: { read: true, configure: true } };
  const switchOf = () => document.getElementById('project-behaviour-alerts');

  test('is off for an older project, says what it would have shown, and saving sends it', async () => {
    project = { ...stored, behaviour_alerts: false };
    behaviour = page({ alerts: false, would_report: 2 });
    const target = await show(ui.SettingsPage, {});
    expect(switchOf()!.getAttribute('aria-checked')).toBe('false');
    expect(text(target)).toContain('Nothing is stopped or blocked');
    expect(text(target)).toContain('2 things that services did and nobody accepted have been reported so far, or would have been with it on. One incident can hold several.');
    switchOf()!.click();
    await settle();
    await press('Save details', target);
    expect(sent.find((r) => r.method === 'PUT')!.body).toMatchObject({ behaviour_alerts: true });
  });

  test('is absent with a control plane that has no such setting, and nothing is sent', async () => {
    project = { ...stored };
    const target = await show(ui.SettingsPage, {});
    expect(switchOf()).toBeNull();
    expect(sent.some((r) => r.path.endsWith('/behaviour'))).toBe(false);
    const name = document.getElementById('project-name') as HTMLInputElement;
    name.value = 'Shop 2';
    name.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
    await press('Save details', target);
    expect(sent.find((r) => r.method === 'PUT')!.body).toEqual({ name: 'Shop 2', description: '' });
  });
});

test('the overview offers to accept only when a service is among what needs attention', async () => {
  const agents = [{ id: 'g1', name: 'host-1', kind: 'host' as const, host_id: 'h1' }] as never;
  const help = async (incidentsShown: HostIncident[]) => {
    const groups = groupAttention({ evidence: { actions: [], agents }, incidents: incidentsShown, projectRoot: '/projects/p1' });
    return text(await show(ui.OverviewEvidence, { groups, onrefresh: () => {} }));
  };
  expect(await help([one()])).toContain('accept what a service normally does, or resolve it.');
  expect(await help([incident('p', { comm: 'curl' })])).not.toContain('accept what a service');
});

test('several incidents that name one thing offer it once, and nothing accepted or from an overflow', () => {
  const act = { id: 'e1', question: 'start', target: '/usr/bin/curl', accepted: false } as const;
  const acts = acceptableActs([
    { comm: 'cron.service', behaviour: 'group', behaviour_entries: [act, { ...act, id: 'e2', accepted: true }] },
    { comm: 'cron.service', behaviour: 'one', behaviour_entries: [act] },
    { comm: 'cron.service', behaviour: 'overflow', behaviour_entries: [{ ...act, id: 'e3' }] },
  ]);
  expect(acts.map((a) => a.id)).toEqual(['e1']);
});

test('the built-in rules say in words what they look for, and a rule of the operator cannot ask for it', () => {
  expect(formatConditions([{ field: 'behaviour', op: 'eq', value: 'server_start' }])).toBe('A web server or database starts a program');
  expect(formatConditions([{ field: 'behaviour', op: 'eq', value: 'something_later' }])).toBe('something_later');
  expect(DETECTION_FIELDS.map((f) => f.value)).not.toContain('behaviour');
});

test('the audit log names the two actions and files them under Runtime security', () => {
  expect(auditActionLabel('behaviour.accepted')).toBe('Accepted as normal for a service');
  expect(auditActionLabel('behaviour.accept_removed')).toBe('Took back an accepted entry of a service');
  expect(PROJECT_AUDIT_CATEGORIES.find((c) => c.id === 'runtime')!.action.split(',')).toContain('behaviour.');
});
