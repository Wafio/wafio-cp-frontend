// The Good bots section running in a DOM: what it shows of the ready list, and what adding, editing and removing
// write into the policy draft.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/good-bots-entry');
let form: import('./support/good-bots-entry').WafPolicyForm;
let mounted: Record<string, unknown>[] = [];
let asked: string[] = [];
let failing = false;

const ago = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString();
const info = {
  catalog: [
    { id: 'google', name: 'Googlebot', page: 'https://example.test/google', list_fetched_at: ago(24 * 8) },
    { id: 'bing', name: 'Bingbot', page: 'https://example.test/bing', list_fetched_at: ago(3) },
    { id: 'apple', name: 'Applebot', page: 'https://example.test/apple', list_fetched_at: null },
  ],
  last_seen: { Googlebot: ago(1) },
};
const rules = {
  bot_protection: {
    enabled: true,
    mode: 'score',
    ua_allowlist: ['OldBot'],
    good_bots: [
      { id: 'google', name: 'Googlebot', known: 'google', skip: ['score', 'challenge'] },
      { id: 'semrush', name: 'Semrush', user_agent: 'SemrushBot', skip: ['challenge'] },
    ],
  },
  l7_flood: { enabled: true, max_requests: 500, window_sec: 60, max_requests_per_address: 10000 },
  challenge: { enabled: true },
};

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string) => {
    asked.push(new URL(input, 'http://localhost').pathname);
    return new Response(JSON.stringify(failing ? { error: 'database is down.' } : info), { status: failing ? 500 : 200, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  ui = await bundleForBrowser(join(import.meta.dir, 'support/good-bots-entry.ts'));
});

afterAll(async () => {
  for (const component of mounted) await ui.unmount(component);
  await GlobalRegistrator.unregister();
});

const settle = () => new Promise((done) => setTimeout(done, 20));
const $ = <T extends Element = HTMLElement>(selector: string) => document.querySelector<T & HTMLElement>(selector)!;
const button = (text: string, root: ParentNode = document) =>
  [...root.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.textContent?.replace(/\s+/g, ' ').trim() === text)!;
const click = async (element: HTMLElement) => {
  element.click();
  await settle();
};
const dialog = () => [...document.querySelectorAll<HTMLDialogElement>('dialog[open]')].at(-1)!;
/** The control of the field with this label in the open dialog. */
const field = (label: string) => {
  const found = [...dialog().querySelectorAll('label')].find((l) => l.textContent!.replace(/\(optional\)|\*/g, '').trim() === label)!;
  return document.getElementById(found.htmlFor) as HTMLInputElement;
};
const type = async (element: HTMLInputElement, value: string) => {
  element.value = value;
  element.dispatchEvent(new Event('input', { bubbles: true }));
  await settle();
};
const rows = () => [...document.querySelectorAll('.gb-table tbody tr')].map((row) => [...row.querySelectorAll('th, td[data-label]')].map((cell) => cell.textContent!.replace(/\s+/g, ' ').trim()));
const draft = () => JSON.parse(JSON.stringify(form.draft.bot.goodBots)) as { id: string; name: string; known: string; headerName: string; headerSha256: string; skip: string[]; skipPageLimits: boolean }[];

async function open(props: { readonly?: boolean } = {}, document_: typeof rules | Record<string, unknown> = rules) {
  for (const component of mounted) await ui.unmount(component);
  document.body.innerHTML = '';
  asked = [];
  form = ui.WafPolicyForm.fromRules(document_);
  const target = document.body.appendChild(document.createElement('div'));
  mounted = [ui.mount(ui.GoodBotsSection, { target, props: { form, projectId: 'p1', ...props } as never })];
  await settle();
}

// A test that stops half way must not leave the next one with a failing server.
beforeEach(() => {
  failing = false;
});

describe('the list', () => {
  test('shows proof, strength, skips, when each was last seen and the age of the ready list', async () => {
    await open();
    expect(asked).toEqual(['/api/projects/p1/waf/good-bots']);
    expect(rows()).toEqual([
      ['Googlebot', "Published addresses Operator's page for Googlebot", 'Strong', 'Bot score, Challenge', '1 h ago', '8 d ago Over 7 days'],
      ['Semrush', 'Name only: User-Agent holds "SemrushBot"', 'Weak', 'Challenge', 'Not seen', 'n/a'],
    ]);
  });

  test('a failed load keeps the entries, says why and loads again on request', async () => {
    failing = true;
    await open();
    expect($('[role="alert"]').textContent).toContain('database is down.');
    expect($('[role="alert"]').textContent).not.toContain('..');
    expect(rows().map((row) => [row[0], row[4]])).toEqual([['Googlebot', 'Unknown'], ['Semrush', 'Unknown']]);
    failing = false;
    await click(button('Retry'));
    expect(rows()[1][4]).toBe('Not seen');
  });

  test('remove and undo, with the focus following', async () => {
    await open();
    await click(button('Remove Googlebot'));
    expect(draft().map((bot) => bot.name)).toEqual(['Semrush']);
    expect(document.activeElement).toBe(button('Undo'));
    await click(button('Undo'));
    expect(draft().map((bot) => bot.name)).toEqual(['Googlebot', 'Semrush']);
    expect(document.activeElement).toBe(button('Edit Googlebot'));
    expect(form.isDirty).toBe(false);
  });

  test.each<[string, () => void]>([
    ['Discard', () => form.discard()],
    ['a save', () => form.markSaved()],
    ['a reload', () => form.load(rules)],
  ])('%s ends the offer to undo a removal', async (_, act) => {
    await open();
    await click(button('Remove Googlebot'));
    act();
    await settle();
    expect(button('Undo')).toBeUndefined();
  });

  test('no undo while another entry holds the id of the removed one', async () => {
    await open();
    await click(button('Remove Googlebot'));
    await click(button('Add a known bot'));
    await click(button('Add Googlebot', dialog()));
    expect(button('Undo')).toBeUndefined();
  });

  test('a viewer can open an entry and change nothing', async () => {
    await open({ readonly: true });
    expect(button('Add your own')).toBeUndefined();
    expect(button('Remove Googlebot')).toBeUndefined();
    await click(button('View Semrush'));
    expect(field('Name').disabled).toBe(true);
    expect(button('Apply', dialog())).toBeUndefined();
  });
});

describe('adding', () => {
  test('a ready list entry, once', async () => {
    await open();
    await click(button('Add a known bot'));
    expect(button('Added Googlebot', dialog()).disabled).toBe(true);
    await click(button('Add Bingbot', dialog()));
    expect(draft().at(-1)).toMatchObject({ id: 'bing', known: 'bing', name: 'Bingbot', skip: ['score', 'challenge'] });
    expect(button('Added Bingbot', dialog()).disabled).toBe(true);
    expect(dialog().querySelector('a[href="https://example.test/bing"]')).not.toBeNull();
  });

  test('a name alone warns, and skips page limits only when ticked', async () => {
    await open();
    await click(button('Add your own'));
    await type(field('Name'), 'Crawler');
    await type(field('User-Agent text'), 'AgencySpider');
    expect(dialog().textContent).toContain('Anybody can send this User-Agent.');
    expect(dialog().textContent).not.toContain('then passes the page limits');
    expect(dialog().textContent).toContain('still counts logins, scans, scraping and request volume.');
    expect(dialog().textContent).toContain('Skips only the challenge for every visitor and the one for header signs.');
    const pages = field('Also skip the page limits');
    expect(pages.getAttribute('aria-checked')).toBe('false');
    await click(pages);
    expect(dialog().textContent).toContain('Every program that sends this User-Agent then passes the page limits');
    expect(dialog().textContent).toContain('still counts logins and scans.');
    await click(button('Add good bot', dialog()));
    expect(draft().at(-1)).toMatchObject({ name: 'Crawler', skip: ['score', 'challenge'], skipPageLimits: true, headerSha256: '' });
    expect(rows().at(-1)!.slice(2, 4)).toEqual(['Weak', 'Bot score (identity and headers only), Challenge, Page limits']);
  });

  test('a skip switched off and on again is no change', async () => {
    await open();
    await click(button('Edit Googlebot'));
    await click(field('Bot score'));
    await click(field('Bot score'));
    await click(button('Apply', dialog()));
    expect(draft()[0].skip).toEqual(['score', 'challenge']);
    expect(form.isDirty).toBe(false);
  });

  test('a stored header name is kept, and only a changed one has to be a name events hide', async () => {
    const stored = { id: 'api', name: 'Api', header: { name: 'X-Probe', sha256: 'a'.repeat(64) }, skip: ['score'] };
    await open({}, { ...rules, bot_protection: { ...rules.bot_protection, good_bots: [stored] } });
    await click(button('Edit Api'));
    await type(field('Name'), 'Api two');
    await click(button('Apply', dialog()));
    expect(draft()[0]).toMatchObject({ name: 'Api two', headerName: 'X-Probe' });
    await click(button('Edit Api two'));
    await type(field('Secret header name'), 'X-Other');
    await click(button('Apply', dialog()));
    expect(dialog().textContent).toContain('with "token" or "secret" in it');
    await type(field('Secret header name'), 'X-Api-Key');
    await click(button('Apply', dialog()));
    expect(draft()[0].headerName).toBe('X-Api-Key');
  });

  test('an entry that cannot be saved stays in the dialog with the message at the field', async () => {
    await open();
    await click(button('Add your own'));
    await type(field('Name'), 'Probe');
    await type(field('Secret header name'), 'X-Probe');
    await type(field('Secret'), 'short');
    await click(button('Add good bot', dialog()));
    expect(dialog().textContent).toContain('with "token" or "secret" in it');
    expect(dialog().textContent).toContain('at least 16 characters.');
    expect(draft()).toHaveLength(2);
  });

  test('a generated secret is saved as its hash and shown once', async () => {
    await open();
    await click(button('Add your own'));
    await type(field('Name'), 'Probe');
    await type(field('Secret header name'), 'X-Probe-Token');
    await click([...dialog().querySelectorAll('button')].find((b) => b.textContent!.trim().startsWith('Generate'))!);
    const secret = field('Secret').value;
    expect(secret).toMatch(/^[0-9a-f]{64}$/);
    await click(button('Add good bot', dialog()));
    expect(draft().at(-1)).toMatchObject({ headerName: 'X-Probe-Token', headerSha256: createHash('sha256').update(secret).digest('hex') });
    expect(JSON.stringify(form.toRules())).not.toContain(secret);
    expect(dialog().querySelector<HTMLInputElement>('input[readonly]')!.value).toBe(secret);
    expect(dialog().textContent).toContain('in the header X-Probe-Token.');
    await click(dialog().querySelector<HTMLInputElement>('input[type="checkbox"]')!);
    await click(button('Done', dialog()));
    expect(document.body.innerHTML).not.toContain(secret);
  });
});

test('a refusal of the server shows at the row and the field until the value changes', async () => {
  await open();
  const message = 'bot_protection.good_bots[1].user_agent must be 3 to 200 bytes of text';
  form.refuse(message);
  await settle();
  expect(rows()[1][0]).toBe(`Semrush ${message}`);
  await click(button('Edit Semrush'));
  expect(field('User-Agent text').getAttribute('aria-invalid')).toBe('true');
  expect(dialog().textContent).toContain(message);
  await type(field('User-Agent text'), 'SemrushBot-2');
  expect(dialog().textContent).not.toContain(message);
  await click(button('Apply', dialog()));
  expect(rows()[1][0]).toBe('Semrush');
});

test('the older allowlists are in this section and nowhere else, and the field for the address limit is bound', async () => {
  await open();
  for (const Section of [ui.BotSection, ui.ChallengeSection, ui.RateLimitSection]) {
    mounted.push(ui.mount(Section, { target: document.body.appendChild(document.createElement('div')), props: { form } as never }));
  }
  await settle();
  for (const id of ['wp-challenge-goodBotAllowlist', 'wp-bot-uaAllowlist', 'wp-bot-ja4Allowlist']) {
    expect(document.querySelectorAll(`#${id}`)).toHaveLength(1);
    expect($(`#${id}`).closest('#policy-good-bots, [id$="good-bots"]')).not.toBeNull();
  }
  expect($<HTMLTextAreaElement>('#wp-bot-uaAllowlist').value).toBe('OldBot');
  expect(document.body.textContent).toContain('Bot protection does not count a matching User-Agent as a sign of a bot. What the client does still counts.');
  expect(document.body.textContent).toContain('TLS fingerprints that Bot protection does not count as a sign of a bot');
  const limit = $<HTMLInputElement>('#wp-flood-maxPerAddress');
  expect(limit.value).toBe('10000');
  await type(limit, '');
  expect((form.toRules() as { l7_flood: Record<string, unknown> }).l7_flood.max_requests_per_address).toBe(0);
});

describe('beside the section', () => {
  const show = async (Section: unknown) => {
    for (const component of mounted) await ui.unmount(component);
    document.body.innerHTML = '';
    const target = document.body.appendChild(document.createElement('div'));
    mounted = [ui.mount(Section as typeof ui.RateLimitSection, { target, props: { form } })];
    await settle();
  };

  test('0 in an empty address limit is no change', () => {
    form = ui.WafPolicyForm.fromRules({ l7_flood: { enabled: true, max_requests: 500, window_sec: 60 } });
    form.draft.flood.maxPerAddress = 0;
    expect(form.isDirty).toBe(false);
  });

  test('the address limit can be corrected while the flood limit is off', async () => {
    form = ui.WafPolicyForm.fromRules({ l7_flood: { enabled: false, max_requests_per_address: 2_000_000 } });
    const input = () => document.querySelector<HTMLInputElement>('input[max="1000000"]')!;
    await show(ui.RateLimitSection);
    expect(input().disabled).toBe(true);
    form.submitted = true;
    await settle();
    expect(input().disabled).toBe(false);
    await type(input(), '200000');
    expect(input().disabled).toBe(false);
  });

  test('a removed rule path is no longer offered back after Discard', async () => {
    form = ui.WafPolicyForm.fromRules({ path_exceptions: [{ path: '/editor', match: 'prefix' }] });
    await show(ui.PathRulesSection);
    await click([...document.querySelectorAll<HTMLButtonElement>('button')].find((b) => /^(Remove|Delete)/.test(b.textContent!.trim()) || /^(Remove|Delete)/.test(b.getAttribute('aria-label') ?? ''))!);
    expect(button('Undo')).not.toBeUndefined();
    form.discard();
    await settle();
    expect(button('Undo')).toBeUndefined();
  });
});
