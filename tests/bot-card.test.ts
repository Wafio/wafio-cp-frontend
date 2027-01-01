// The Bad bots card, the good bot it starts, and the decision view, running in a DOM.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/bot-card-entry');
let mounted: Record<string, unknown>[] = [];
let asked: { method: string; path: string; search: string; body: unknown }[] = [];
/** Answers by "METHOD /path"; anything else is 404. */
let answers: Record<string, { status?: number; body?: unknown }> = {};

const BOTS = '/api/projects/p1/apps/a1/bots';
const DECISIONS = '/api/projects/p1/apps/a1/waf/decisions';
const number = (total: number, signs: { sign: string; total: number; signed_in: number }[] = [], signed_in = 0) => ({ total, signed_in, signs });
const data = (over: Record<string, unknown> = {}) => ({
  bot_block: null,
  challenge: { enabled: true, trigger: 'on_bot_detect' },
  agent_bot_score: true,
  login_protection_paths: [],
  bot_exempt: [],
  new: 1,
  from: '2026-12-19T00:00:00Z',
  numbers: {
    blocked: number(12, [{ sign: 'tls.tool', total: 12, signed_in: 2 }], 2),
    checked: number(3),
    refused_by_check: number(0),
    not_shown: number(1),
  },
  programs: [
    { user_agent: 'curl/8.5', address: '203.0.113.9', tool: '', method: 'POST', path: '/api', signs: 'id.attack_tool:100', good_bot: '', search_engine: '', refused: true, new: true, last_seen: '2026-12-26T10:00:00Z' },
  ],
  ...over,
});
const row = (over: Record<string, unknown> = {}) => ({
  id: 7, agent_id: 'g1', app_id: 'a1', host: 'shop.example.com', method: 'GET', uri: '/', remote_addr: '203.0.113.9', country_code: '', user_agent: 'curl/8', content_type: '',
  action: 'block', score: 0, categories: null, cwe: '', match_detail: '', analyze_method: 'bot', body_size: 0, latency_us: 1, body_preview: '',
  event_time: '2026-12-26T10:00:00Z', recorded_at: '2026-12-26T10:00:01Z', match_source: '', coverage: '', ...over,
});

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string, init?: RequestInit) => {
    const url = new URL(input, 'http://localhost');
    const method = init?.method ?? 'GET';
    asked.push({ method, path: url.pathname, search: url.search, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    const answer = answers[`${method} ${url.pathname}`] ?? { status: 404, body: { error: 'Not found.' } };
    const status = answer.status ?? 200;
    return new Response(status === 204 ? null : JSON.stringify(answer.body ?? {}), { status, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/bot-card-entry.ts'));
});

afterAll(async () => {
  for (const component of mounted) await ui.unmount(component);
  await GlobalRegistrator.unregister();
});

const settle = () => new Promise((done) => setTimeout(done, 30));
const text = () => document.body.textContent!.replace(/\s+/g, ' ');
const button = (label: string) => [...document.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.textContent?.replace(/\s+/g, ' ').trim().startsWith(label));
const click = async (element: HTMLElement) => {
  element.click();
  await settle();
};

async function show(component: unknown, props: Record<string, unknown>) {
  for (const old of mounted) await ui.unmount(old);
  document.body.innerHTML = '';
  asked = [];
  const target = document.body.appendChild(document.createElement('div'));
  mounted = [ui.mount(component as never, { target, props: props as never })];
  await settle();
}

const added: unknown[] = [];
const card = (props: Record<string, unknown> = {}) =>
  show(ui.BotCard, {
    projectId: 'p1', appId: 'a1', canConfigure: true, mode: 'block', configHref: '/config', routingHref: '/routing',
    decisionsHref: (filter: Record<string, string>) => `/d?${new URLSearchParams(filter)}`,
    onaddgoodbot: (p: unknown) => added.push(p),
    ...props,
  });
const sent = (method: string) => asked.filter((a) => a.method === method);

describe('the card', () => {
  test('a stored application records only, and turning blocking on asks first', async () => {
    answers = { [`GET ${BOTS}`]: { body: data() }, [`PUT ${BOTS}`]: { body: { bot_block: true } }, [`POST ${BOTS}/seen`]: { status: 204 } };
    await card();
    expect(document.querySelector('.state')!.textContent).toContain('Records only');
    expect(text()).toContain('Would be blocked');
    expect(text()).toContain('No path has login protection');
    expect([...document.querySelectorAll('a')].map((a) => a.getAttribute('href'))).toContain('/d?bot=blocked&sign=tls.tool');
    expect(sent('POST').map((a) => a.path)).toEqual([`${BOTS}/seen`]);
    await click(button('Start blocking bots')!);
    expect(sent('PUT')).toEqual([]);
    expect(document.querySelector('dialog[open]')!.textContent).toContain('the browser check refuses a browser');
    expect(document.querySelector('dialog[open] input[type="checkbox"]')).toBeNull();
    await click([...document.querySelectorAll<HTMLButtonElement>('dialog button')].find((b) => b.textContent!.trim() === 'Start blocking')!);
    expect(sent('PUT').map((a) => a.body)).toEqual([{ block: true }]);
    expect(document.querySelector('[role="switch"]')!.getAttribute('aria-checked')).toBe('true');
    expect(document.activeElement).toBe(document.querySelector('.state'));
  });

  test('offers to let the missing search engines through, ticked, and sends the choice', async () => {
    const answer = { [`GET ${BOTS}`]: { body: data({ new: 0, search_engines_missing: ['duckduckgo', 'google'] }) } };
    const box = () => document.querySelector<HTMLInputElement>('dialog[open] input[type="checkbox"]')!;
    const start = () => click([...document.querySelectorAll<HTMLButtonElement>('dialog button')].find((b) => b.textContent!.trim() === 'Start blocking')!);
    answers = { ...answer, [`PUT ${BOTS}`]: { status: 409, body: { error: 'The good bots list is full.' } } };
    await card();
    await click(button('Start blocking bots')!);
    expect(text()).toContain('Let search engines through: Google, DuckDuckGo');
    expect(text()).toContain('recognised by their published addresses');
    expect(box().checked).toBe(true);
    await start();
    expect(sent('PUT').map((a) => a.body)).toEqual([{ block: true, add_search_engines: true }]);
    expect(text()).toContain('The good bots list is full.');
    expect(document.querySelector('.state')!.textContent).toContain('Records only');
    answers = { ...answer, [`PUT ${BOTS}`]: { body: { bot_block: true } } };
    await click(button('Start blocking bots')!);
    await click(box());
    expect(text()).toContain('can then be refused');
    await start();
    expect(sent('PUT').at(-1)!.body).toEqual({ block: true, add_search_engines: false });
    expect(document.querySelector('[role="switch"]')!.getAttribute('aria-checked')).toBe('true');
  });

  test('promises no browser check where Challenge visitors is off', async () => {
    answers = { [`GET ${BOTS}`]: { body: data({ challenge: { enabled: false, trigger: 'always' } }) } };
    await card();
    await click(button('Start blocking bots')!);
    const dialog = document.querySelector('dialog[open]')!.textContent!;
    expect(dialog).toContain('refused with status 403.');
    expect(dialog).not.toContain('browser check');
  });

  test('marks the programs as seen when the new ones are not on the list', async () => {
    answers = { [`GET ${BOTS}`]: { body: data({ new: 3, programs: [] }) }, [`POST ${BOTS}/seen`]: { status: 204 } };
    await card();
    expect(sent('POST').map((a) => a.path)).toEqual([`${BOTS}/seen`]);
    answers = { [`GET ${BOTS}`]: { body: data({ new: 0, programs: [] }) } };
    await card();
    expect(sent('POST')).toEqual([]);
  });

  test('the switch turns blocking off at once, and there is a way back to records only', async () => {
    answers = { [`GET ${BOTS}`]: { body: data({ bot_block: true, login_protection_paths: ['/login'] }) }, [`PUT ${BOTS}`]: { body: { bot_block: null } } };
    await card();
    expect(text()).toContain('Login protection is on for /login.');
    await click(document.querySelector<HTMLButtonElement>('[role="switch"]')!);
    await click(button('Go back to records only')!);
    expect(sent('PUT').map((a) => a.body)).toEqual([{ block: false }, { block: null }]);
    expect(document.querySelector('.state')!.textContent).toContain('Records only');
    expect(document.activeElement).toBe(document.querySelector('.state'));
  });

  test('ends an exemption after asking, and keeps one the server could not end', async () => {
    const entry = (network: string) => ({ network, until: '2026-12-28T10:00:00Z' });
    const END = `DELETE ${BOTS}/exempt`;
    answers = {
      [`GET ${BOTS}`]: { body: data({ new: 0, bot_exempt: [entry('203.0.113.9'), entry('2001:db8::/64'), entry('192.0.2.7')] }) },
      [END]: { status: 204 },
    };
    await card();
    const rows = () => [...document.querySelectorAll('.exempt li code')].map((code) => code.textContent);
    const end = async () => {
      await click(button('End now')!);
      await click([...document.querySelectorAll<HTMLButtonElement>('dialog[open] button')].find((b) => b.textContent!.trim() === 'End now')!);
    };
    await click(button('End now')!);
    expect(sent('DELETE')).toEqual([]);
    await end();
    expect(sent('DELETE').map((a) => a.path + a.search)).toEqual([`${BOTS}/exempt?network=203.0.113.9`]);
    expect(rows()).toEqual(['2001:db8::/64', '192.0.2.7']);
    expect(document.activeElement!.textContent).toBe('Let in for now');
    answers[END] = { status: 500, body: { error: 'failed to end the exemption' } };
    await end();
    expect(sent('DELETE').at(-1)!.search).toBe('?network=2001%3Adb8%3A%3A%2F64');
    expect(rows()).toEqual(['2001:db8::/64', '192.0.2.7']);
    expect(text()).toContain('failed to end the exemption');
    answers[END] = { status: 404, body: { error: 'not found' } };
    await end();
    await end();
    expect(document.querySelector('.exempt')).toBeNull();
    expect(document.activeElement).toBe(document.querySelector('.state'));
  });

  test('does not say that nothing reached the score while refusals are counted elsewhere', async () => {
    const numbers = { blocked: number(5), would_be_blocked: number(0), checked: number(0), refused_by_check: number(0), not_shown: number(0) };
    answers = { [`GET ${BOTS}`]: { body: data({ new: 0, bot_block: true, numbers, programs: [] }) } };
    await card({ mode: 'monitor' });
    expect(text()).toContain('Would be blocked');
    expect(text()).not.toContain('No request reached a score of 50');
  });

  test('a viewer sees the state and changes nothing', async () => {
    answers = { [`GET ${BOTS}`]: { body: data() } };
    await card({ canConfigure: false });
    expect(button('Start blocking bots')!.disabled).toBe(true);
    expect(button('Add as good bot')).toBeUndefined();
    expect(sent('POST')).toEqual([]);
  });

  test('gives both reasons for an agent without a bot score, and what to do', async () => {
    answers = { [`GET ${BOTS}`]: { body: data({ agent_bot_score: false }) } };
    await card();
    expect(text()).toContain('The agent is older, or its engine is not built into it: an engine loaded as a separate library gives no bot score.');
    expect(text()).toContain('Update the WAF agent of this application to the current official build');
  });

  test('hands a program over to the good bot editor', async () => {
    answers = { [`GET ${BOTS}`]: { body: data() }, [`POST ${BOTS}/seen`]: { status: 204 } };
    added.length = 0;
    await card();
    await click(button('Add as good bot')!);
    expect(added).toMatchObject([{ user_agent: 'curl/8.5' }]);
  });

  test('shows nothing for a control plane without the bot score, and an error otherwise', async () => {
    answers = {};
    await card();
    expect(text().trim()).toBe('');
    answers = { [`GET ${BOTS}`]: { status: 500, body: { error: 'database is down' } } };
    await card();
    expect(text()).toContain('database is down');
    expect(button('Try again') ?? button('Retry')).toBeDefined();
  });

  test('says when there is nothing to show', async () => {
    const zero = number(0);
    answers = { [`GET ${BOTS}`]: { body: data({ programs: [], numbers: { blocked: zero, checked: zero, refused_by_check: zero, not_shown: zero } }) } };
    await card();
    expect(text()).toContain('No request reached a score of 50');
    expect(text()).toContain('No program was seen');
  });
});

describe('the programs', () => {
  const program = (address: string, over: Record<string, unknown>) => ({ ...data().programs[0], address, new: false, ...over });
  const programs = [
    program('192.0.2.1', { refused: false, would_be_refused: true }),
    program('192.0.2.2', { refused: true }),
    program('192.0.2.3', { refused: false }),
  ];
  const labels = () => [...document.querySelectorAll('.programs li')].map((li) => li.querySelector('.program-head > :nth-child(2)')!.textContent!.trim());

  test('say of a sign without points that it does not count yet', async () => {
    answers = { [`GET ${BOTS}`]: { body: data({ new: 0, programs: [program('192.0.2.1', { signs: 'id.attack_tool:100,hdr.hints' })] }) } };
    await card();
    expect(text()).toContain('Names itself as an attack tool: 100. Says it is Chrome, but its other headers do not match (recorded, does not count yet)');
  });

  test('say what happened to each one, and the introduction follows the switch', async () => {
    answers = { [`GET ${BOTS}`]: { body: data({ programs }) } };
    await card();
    expect(labels()).toEqual(['Would be refused', 'Refused', 'Let through']);
    expect(text()).toContain('Clients that would be refused, and clients');
    answers = { [`GET ${BOTS}`]: { body: data({ programs, bot_block: true }) } };
    await card();
    expect(labels()).toEqual(['Would be refused', 'Refused', 'Let through']);
    expect(text()).toContain('Refused clients, and clients');
    await card({ mode: 'monitor' });
    expect(text()).toContain('Clients that would be refused, and clients');
  });
});

describe('add as good bot on the Config tab', () => {
  test('opens the editor filled in, once, and adds the entry to the policy', async () => {
    answers = {};
    let seeded = 0;
    await show(ui.ConfigWafForm, { initialRules: {}, projectId: 'p1', appId: 'a1', navigationGuard: false, goodBotSeed: data().programs[0], ongoodbotseeded: () => seeded++ });
    const dialog = document.querySelector('dialog[open]')!;
    expect([...dialog.querySelectorAll<HTMLInputElement>('input, textarea')].map((i) => i.value)).toEqual(expect.arrayContaining(['curl', '203.0.113.9']));
    expect(seeded).toBe(1);
    await click([...dialog.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.textContent!.trim() === 'Add good bot')!);
    expect([...document.querySelectorAll('.gb-table tbody th')].map((th) => th.textContent!.trim())).toEqual(['curl']);
  });
});

describe('a decision', () => {
  const drawer = (over: Record<string, unknown>, canConfigure = true) =>
    show(ui.DecisionDrawer, { decision: row(over), projectId: 'p1', appId: 'a1', canConfigure, onclose: () => {} });

  test('shows score, signs in words, good bot and request ID, and lets the visitor in after asking', async () => {
    answers = { [`POST ${DECISIONS}/7/let-in`]: { status: 201, body: { network: '203.0.113.9', until: '2026-12-27T10:00:00Z' } } };
    await drawer({ bot_score: 100, bot_signs: 'id.attack_tool:100,weird.sign', good_bot: 'Uptime monitor', request_id: 'Ab3dE6gH9k', signed_in: true });
    for (const shown of ['Names itself as an attack tool: 100', 'weird.sign', 'Uptime monitor', 'Ab3dE6gH9k']) expect(text()).toContain(shown);
    await click(button('This was a real visitor')!);
    expect(text()).toContain('everybody else behind this address');
    expect(sent('POST')).toEqual([]);
    await click(button('Let in for 24 hours')!);
    expect(sent('POST').map((a) => a.path + a.search)).toEqual([`${DECISIONS}/7/let-in?recorded_at=2026-12-26T10%3A00%3A01Z`]);
    expect(text()).toContain('is let in until');
  });

  test('shows the signs of the check that share a sentence once, and no name of them', async () => {
    answers = {};
    await drawer({ bot_score: 0, bot_signs: 'check.one,check.two,check.driven,check.three', user_agent: 'curl/8' });
    expect(text()).toContain('Browser check: noted 3 possible signs of a program');
    expect(text()).toContain('Browser check: the browser says a program drives it');
    expect(text()).not.toContain('check.');
  });

  test('says of a sign without points that it does not count yet', async () => {
    answers = {};
    await drawer({ bot_score: 0, bot_signs: 'tls.tool:0:curl:t13d1812h1,check.refused', user_agent: 'Mozilla/5.0 Chrome/140.0' });
    expect(text()).toContain('Says it is Chrome, but connects like curl (recorded, does not count yet)');
    expect(text()).toContain('Browser check: it refused the visitor, or would have where it only records');
    expect(text().match(/does not count yet/g)).toHaveLength(1);
  });

  test('says that an IPv6 address is let in with its network', async () => {
    answers = {};
    await drawer({ bot_score: 100, remote_addr: '2001:db8::7' });
    await click(button('This was a real visitor')!);
    expect(text()).toContain('its whole /64 network');
    await drawer({ bot_score: 100, remote_addr: '203.0.113.9' });
    await click(button('This was a real visitor')!);
    expect(text()).not.toContain('/64');
  });

  test('offers no let-in under 50 points, and only explains it to a viewer', async () => {
    answers = {};
    await drawer({ bot_score: 0, bot_signs: 'ok.challenge' });
    expect(button('This was a real visitor')).toBeUndefined();
    await drawer({ bot_score: 50 }, false);
    expect(button('This was a real visitor')!.disabled).toBe(true);
    expect(text()).toContain('Members and owners of the project can let the address in.');
  });
});

describe('search by request ID', () => {
  const feed = (requestId: string) =>
    show(ui.DecisionFeed, {
      projectId: 'p1', appId: 'a1', range: '1h', onrangechange: () => {}, onfilterchange: () => {},
      filter: { action: '', source: '', q: '', method: '', category: '', ip: '', requestId, bot: '', sign: '', signedIn: '' },
    });
  const reads = () => asked.filter((a) => a.path === DECISIONS);
  const page = (decisions: unknown[]) => ({ body: { decisions, total: decisions.length, total_capped: false, next_cursor: null, limit: 25, offset: 0, from_ts: '', to_ts: '' } });

  test('drops the other filters, and another filter ends it', async () => {
    answers = { [`GET ${DECISIONS}`]: page([]) };
    const changes: unknown[] = [];
    const none = { action: '', source: '', q: '', method: '', category: '', ip: '', requestId: '', bot: '', sign: '', signedIn: '' };
    const feedWith = (filter: Record<string, string>) =>
      show(ui.DecisionFeed, { projectId: 'p1', appId: 'a1', range: '1h', onrangechange: () => {}, onfilterchange: (f: unknown) => changes.push(f), filter: { ...none, ...filter } });
    await feedWith({ action: 'allow', ip: '192.0.2.1' });
    const input = document.querySelector<HTMLInputElement>('#decision-request-id')!;
    input.value = 'Ab3dE6gH9k';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    await settle();
    expect(changes).toEqual([{ ...none, requestId: 'Ab3dE6gH9k' }]);
    await feedWith({ requestId: 'Ab3dE6gH9k' });
    await click([...document.querySelectorAll<HTMLButtonElement>('.seg button')].find((b) => b.textContent!.trim() === 'Allowed')!);
    expect(changes.at(-1)).toEqual({ ...none, action: 'allow' });
  });

  test('asks without a time window, so the server looks back 30 days', async () => {
    answers = { [`GET ${DECISIONS}`]: page([row({ request_id: 'Ab3dE6gH9k', uri: '/found' })]) };
    await feed('Ab3dE6gH9k');
    expect(reads()[0].search).toBe('?request_id=Ab3dE6gH9k&limit=25');
    expect(text()).toContain('/found');
  });

  test('says an older control plane cannot search, instead of showing every decision', async () => {
    answers = { [`GET ${DECISIONS}`]: page([row({ uri: '/unrelated' })]) };
    await feed('Ab3dE6gH9k');
    expect(text()).toContain('This control plane cannot search by request ID.');
    expect(text()).not.toContain('/unrelated');
  });

  test('asks nothing for text that is not a request ID', async () => {
    answers = {};
    await feed('abc');
    expect(reads()).toEqual([]);
    expect(text()).toContain('A request ID is 10 letters and digits.');
    expect(text()).not.toContain('No decision with this request ID');
  });
});

describe('the notices on a list', () => {
  test('are asked for only by a list that shows them', async () => {
    answers = {};
    asked = [];
    await ui.listApps('p1', { limit: 25 }, true);
    await ui.listApps('p1', { limit: 1 });
    await ui.listAgentRoutes('p1', 'g1', { limit: 25 }, true);
    expect(asked.map((a) => a.search)).toEqual(['?bot_notices=true&limit=25', '?limit=1', '?bot_notices=true&limit=25']);
  });
});
