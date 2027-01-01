// The connection limit of a WAF agent: the checks and sentences, and what the control on the agent's page shows and
// sends for each kind of agent, user and answer.
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import { auditActionLabel } from '../src/lib/audit-labels';
import { automaticText, connectionLimitError, parseConnectionLimit, parseOwnNumber, reachedInLastDay } from '../src/lib/connection-limit';
import { bundleForBrowser } from './support/dom';

const report = { limit: 8000, automatic: 8000, memory_bytes: 2_077_000_000, closed_total: 0, full_at: 0 };

describe('checks and sentences', () => {
  test.each([
    ['1000', 1000], [' 12000 ', 12000], ['12,000', 12000], ['262144', 262_144],
    ['999', null], ['262145', null], ['12.000', null], ['1.5', null], ['1e4', null], ['-5000', null], ['12,00', null], ['', null], ['many', null],
  ] as const)('own number %p', (text, value) => {
    expect(parseOwnNumber(text)).toBe(value);
  });

  test('a report needs a limit and an automatic number', () => {
    expect(parseConnectionLimit(report)).toEqual(report);
    expect(parseConnectionLimit({ limit: 8000, automatic: 8000 })).toEqual({ ...report, memory_bytes: 0 });
    expect(parseConnectionLimit({ limit: 8000 })).toBeNull();
    expect(parseConnectionLimit({ limit: '8000', automatic: 8000 })).toBeNull();
    expect(parseConnectionLimit(undefined)).toBeNull();
  });

  test('the automatic number names its unit and the memory, rounded up to half a GB', () => {
    expect(automaticText(report)).toBe('Automatic: 8,000 connections, from 2 GB of memory');
    expect(automaticText({ ...report, automatic: 6000, memory_bytes: 1_500_000_000 })).toBe('Automatic: 6,000 connections, from 1.5 GB of memory');
    expect(automaticText({ ...report, memory_bytes: 0 })).toBe('Automatic: 8,000 connections. The memory size of this server is not known.');
  });

  test('the limit warning lasts a day', () => {
    const now = 2_000_000_000_000;
    expect(reachedInLastDay({ ...report, full_at: now / 1000 - 86_400 }, now)).toBe(true);
    expect(reachedInLastDay({ ...report, full_at: now / 1000 - 86_401 }, now)).toBe(false);
    expect(reachedInLastDay(report, 1000)).toBe(false);
  });

  test('each answer has its sentence', () => {
    expect(connectionLimitError({ error: 'x', code: 'INVALID_CONNECTION_LIMIT', status: 400, min: 2000, max: 9000 })).toBe('Enter a whole number from 2,000 to 9,000.');
    expect(connectionLimitError({ error: 'x', code: 'AGENT_TOO_OLD', status: 409 })).toContain('Update the agent, then try again.');
    expect(connectionLimitError({ error: 'x', status: 403 })).toContain('You do not have permission');
    expect(connectionLimitError({ error: 'x', status: 404 })).toContain('not found in this project');
    expect(connectionLimitError({ error: 'Unable to reach the server. Please retry.', kind: 'network' })).toBe('Unable to reach the server. Please retry.');
  });

  test('the audit action has a label', () => {
    expect(auditActionLabel('waf.connection_limit_updated')).toBe('Changed the connection limit of a WAF agent');
  });
});

let ui: typeof import('./support/connection-limit-entry');
let mounted: Record<string, unknown> | null = null;
let sent: { url: string; method?: string; body: unknown }[] = [];
let answer: () => Response = () => Response.json({ ok: true, max_connections: null, exceeds_memory: false, automatic: 8000 });
const okAnswer = answer;
let rereads = 0;

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/projects/p1/waf/a1' });
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    sent.push({ url: String(url), method: init?.method, body: init?.body ? JSON.parse(String(init.body)) : null });
    return answer();
  }) as unknown as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/connection-limit-entry.ts'));
}, 30_000);

afterEach(async () => {
  if (mounted) await ui.unmount(mounted);
  mounted = null;
  sent = [];
  answer = okAnswer;
  rereads = 0;
});

afterAll(async () => {
  await GlobalRegistrator.unregister();
});

const agentWith = (over: Record<string, unknown> = {}, hostInfo: unknown = { connection_limit: report }) => ({
  id: 'a1', name: 'web-1', kind: 'waf', is_online: true, created_at: '2026-10-01T00:00:00Z', host_info: hostInfo, ...over,
});

const settle = async () => {
  await new Promise((done) => setTimeout(done, 20));
  ui.flushSync();
};

async function show(agent: unknown, canConfigure = true) {
  document.body.innerHTML = '';
  const props = ui.reactive({ projectId: 'p1', agent: agent as never, canConfigure, onchanged: () => { rereads++; } });
  mounted = ui.mount(ui.AgentConnectionLimit, { target: document.body, props });
  await settle();
  return props;
}

const text = () => document.body.textContent!.replace(/\s+/g, ' ');
const radios = () => [...document.querySelectorAll<HTMLInputElement>('input[type="radio"]')];
const field = () => document.querySelector<HTMLInputElement>('input[inputmode="numeric"]')!;
const saveButton = () => document.querySelector<HTMLButtonElement>('button[type="submit"]');

async function chooseOwn(value: string) {
  radios()[1]!.click();
  ui.flushSync();
  field().value = value;
  field().dispatchEvent(new Event('input', { bubbles: true }));
  await settle();
}

async function save() {
  document.querySelector('form')!.requestSubmit();
  await settle();
}

const leavingAsks = () => {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
};

describe('the control', () => {
  test('automatic is chosen and there is nothing to save', async () => {
    await show(agentWith());
    expect(text()).toContain('Automatic: 8,000 connections, from 2 GB of memory');
    expect(text()).toContain('When the limit is reached, a waiting connection is closed to make room for a new visitor, first from the address that holds the most.');
    expect(radios().map((r) => r.checked)).toEqual([true, false]);
    expect(saveButton()).toBeNull();
    expect(leavingAsks()).toBe(false);
  });

  test('a number above automatic warns before and after saving, and is sent', async () => {
    await show(agentWith());
    await chooseOwn('40,000');
    expect(text()).toContain('The server can run out of memory.');
    const described = field().getAttribute('aria-describedby')!.split(' ');
    expect(described.map((id) => document.getElementById(id)?.textContent).join(' ')).toContain('run out of memory');
    expect(leavingAsks()).toBe(true);

    await save();
    expect(sent).toEqual([{ url: expect.stringContaining('/api/projects/p1/agents/a1/connection-limit'), method: 'PUT', body: { max_connections: 40000 } }] as never);
    expect(rereads).toBe(1);
    expect(saveButton()).toBeNull();
    expect(leavingAsks()).toBe(false);
    expect(text()).toContain('The server can run out of memory.');
    expect(text()).toContain('The server last reported a limit of 8,000.');
    expect(document.activeElement).toBe(radios()[1]!);
  });

  test('going back to automatic sends null', async () => {
    await show(agentWith({ max_connections: 12000 }));
    expect(field().value).toBe('12000');
    radios()[0]!.click();
    await settle();
    await save();
    expect(sent[0]!.body).toEqual({ max_connections: null });
  });

  test('a new reading of the agent does not replace what is being typed', async () => {
    const props = await show(agentWith());
    await chooseOwn('3000');
    props.agent = agentWith({ max_connections: 5000 }) as never;
    await settle();
    expect(field().value).toBe('3000');
  });

  test('an untouched control takes over a setting changed elsewhere', async () => {
    const props = await show(agentWith());
    props.agent = agentWith({ max_connections: 5000 }) as never;
    await settle();
    expect(field().value).toBe('5000');
    expect(saveButton()).toBeNull();
  });

  test('a number out of range is not sent, and the error belongs to the field', async () => {
    await show(agentWith());
    await chooseOwn('500');
    await save();
    expect(sent).toEqual([]);
    expect(field().getAttribute('aria-invalid')).toBe('true');
    const described = field().getAttribute('aria-describedby')!.split(' ');
    expect(described.map((id) => document.getElementById(id)?.textContent).join(' ')).toContain('Enter a whole number from 1,000 to 262,144.');
    expect(document.activeElement).toBe(field());
  });

  test.each([
    [400, { error: 'no', code: 'INVALID_CONNECTION_LIMIT', min: 2000, max: 9000 }, 'Enter a whole number from 2,000 to 9,000.', 0],
    [409, { error: 'no', code: 'AGENT_TOO_OLD' }, 'Update the agent, then try again.', 1],
    [403, { error: 'forbidden' }, 'You do not have permission to change this.', 0],
    [404, { error: 'not found' }, 'This agent was not found in this project.', 0],
  ])('answer %i is said and the typed number stays', async (status, body, sentence, reread) => {
    answer = () => Response.json(body, { status });
    await show(agentWith());
    await chooseOwn('12000');
    await save();
    expect(text()).toContain(sentence);
    expect(field().value).toBe('12000');
    expect(saveButton()).not.toBeNull();
    expect(rereads).toBe(reread);
  });

  test('a network failure is said', async () => {
    answer = () => { throw new TypeError('offline'); };
    await show(agentWith());
    await chooseOwn('12000');
    await save();
    expect(text()).toContain('Unable to reach the server.');
  });

  test('an agent without the report cannot be set', async () => {
    await show(agentWith({}, { siem_delivery: {} }));
    expect(text()).toContain('This version of the agent does not support this setting yet.');
    expect(document.querySelectorAll('input, button')).toHaveLength(0);
  });

  test('an agent that never reported says so', async () => {
    const agent = agentWith();
    delete (agent as { host_info?: unknown }).host_info;
    await show(agent);
    expect(text()).toContain('This agent has not reported yet.');
    expect(document.querySelectorAll('input, button')).toHaveLength(0);
  });

  test('a viewer reads the values and has no controls', async () => {
    await show(agentWith({ max_connections: 40000 }), false);
    expect(text()).toContain('Own number: 40,000 connections');
    expect(text()).toContain('Automatic: 8,000 connections, from 2 GB of memory');
    expect(text()).toContain('The server can run out of memory.');
    expect(text()).toContain('Only a project member or owner can change this.');
    expect(document.querySelectorAll('input, button')).toHaveLength(0);
  });

  test('a limit reached today is shown with its time and count; an older one is not', async () => {
    const now = Math.floor(Date.now() / 1000);
    await show(agentWith({}, { connection_limit: { ...report, closed_total: 1284, full_at: now - 3600 } }));
    expect(text()).toContain('The connection limit was reached');
    expect(text()).toContain('1,284 connections were closed or refused');
    expect(document.querySelector('time')!.getAttribute('datetime')).toBe(new Date((now - 3600) * 1000).toISOString());

    await ui.unmount(mounted!);
    await show(agentWith({}, { connection_limit: { ...report, closed_total: 1284, full_at: now - 2 * 86_400 } }));
    expect(text()).not.toContain('The connection limit was reached');
  });
});
