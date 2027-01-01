// What the dashboard says about bad bot protection: the signs in words, the three states of the card, the good bot a
// program starts from, the decision filters and the notice on the application list.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import type { AppBots, BotProgram } from '../src/lib/api';
import { appWAFDecisionsQueryString } from '../src/lib/api/app-waf';
import { botChallengeText, botNumberRows, botStateText, goodBotFor, isBotWarning, programName, sightWarnings } from '../src/lib/components/apps/bot-card';
import { botSignLines, botSignPoints, botSignRows, botSignText, canLetIn, headerSignsNote, LABELED_BOT_SIGNS, parseBotSigns, actionLabel } from '../src/lib/components/apps/decision-format';
import { appTabSearch } from '../src/lib/components/apps/app-page';
import { proxyConfigFrom, routeFormFromApp } from '../src/lib/components/apps/route-model';
import { goodBotIssues } from '../src/lib/components/waf-policy/good-bots';
import { EMPTY_FEED_FILTER, feedFilterActive, readFeedFilter, writeFeedFilter } from '../src/lib/waf-live';
import { renderComponent } from './support/ssr';

// The UI barrel pulls in PageHeader, which reads `dev` from SvelteKit.
Bun.plugin({
  name: 'app-environment-stub',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { default: ProxyWarningBadge } = await import('../src/lib/components/apps/ProxyWarningBadge.svelte');

const card = (bot_block: boolean | null, enabled = true, trigger = 'on_bot_detect', agent_bot_score: boolean | null = true) =>
  ({ bot_block, challenge: { enabled, trigger }, agent_bot_score }) as Pick<AppBots, 'bot_block' | 'challenge' | 'agent_bot_score'>;

describe('signs', () => {
  test('every sign name of the agent protocol has words, and an unknown one is shown as it is', () => {
    const protocol = ['id.own_list', 'id.attack_tool', 'id.false_bot', 'id.headless', 'hdr.no_metadata', 'hdr.hints', 'tls.tool', 'logins', 'scan', 'scrape', 'volume', 'ok.challenge', 'check.refused', 'check.not_shown'];
    for (const name of protocol) expect(LABELED_BOT_SIGNS).toContain(name);
    expect(botSignText('something_new')).toBe('something_new');
    expect(botSignText('constructor')).toBe('constructor');
  });

  const shared = 'Browser check: noted a possible sign of a program (not every such sign refuses a visitor)';
  const driven = 'Browser check: the browser says a program drives it';
  const lines = (signs: string) => botSignLines(parseBotSigns(signs));

  test('every other sign of the check has one sentence, and no name reaches the screen', () => {
    expect(botSignText('check.something_new')).toBe(shared);
    expect(botSignText('check.constructor')).toBe(shared);
    expect(lines('check.something_new,check.refused')).toEqual([shared, 'Browser check: it refused the visitor, or would have where it only records']);
  });

  test('several such signs on one request are one line with their number', () => {
    expect(lines('check.one,check.two,check.three')).toEqual(['Browser check: noted 3 possible signs of a program (not every such sign refuses a visitor)']);
    expect(lines('scan:50,check.one,check.driven,check.two,check.not_shown')).toEqual([
      'Asked for many pages and files that do not exist: 50',
      'Browser check: noted 2 possible signs of a program (not every such sign refuses a visitor)',
      driven,
      'Was due the browser check, but the request could not show it, so it passed',
    ]);
    expect(lines('check.driven,check.one')).toEqual([driven, shared]);
  });

  test('the card splits them into one row and claims no more requests than it can tell', () => {
    const row = (sign: string, total: number, signed_in = 0) => ({ sign, total, signed_in });
    expect(botSignRows([row('check.one', 9, 1), row('check.driven', 5), row('check.two', 4, 2)])).toEqual([
      { ...row('check.one', 9, 2), atLeast: true },
      { ...row('check.driven', 5), atLeast: false },
    ]);
    expect(botSignRows([row('check.one', 3)])).toEqual([{ ...row('check.one', 3), atLeast: false }]);
  });

  test('a sign of any such name offers to let the visitor in', () => {
    expect(canLetIn({ id: 3, remote_addr: '203.0.113.9', bot_signs: 'check.something_new' })).toBe(true);
  });

  test('a sign of the score without points is recorded and does not count yet', () => {
    const after = (signs: string) => parseBotSigns(signs).map(botSignPoints);
    const recorded = ' (recorded, does not count yet)';
    expect(after('hdr.hints,tls.tool:0:curl:t13d1812h1,scan:50')).toEqual([recorded, recorded, ': 50']);
    expect(after('ok.challenge,check.refused,check.driven,check.not_shown,weird.sign')).toEqual(['', '', '', '', '']);
    expect(parseBotSigns('tls.tool:0:curl:t13d1812h1')).toEqual([{ name: 'tls.tool', points: 0, tool: 'curl' }]);
  });

  test('reads names, points and the tool of a TLS sign', () => {
    const signs = parseBotSigns('id.headless:50,tls.tool:50:curl:t13d1812h1,check.not_shown');
    expect(signs).toEqual([
      { name: 'id.headless', points: 50, tool: '' },
      { name: 'tls.tool', points: 50, tool: 'curl' },
      { name: 'check.not_shown', points: null, tool: '' },
    ]);
    expect(botSignText('tls.tool', 'curl', 'Mozilla/5.0 (X11) AppleWebKit/537.36 Chrome/140.0 Safari/537.36')).toBe('Says it is Chrome, but connects like curl');
    expect(botSignText('tls.tool', 'python-requests', 'Mozilla/5.0 Gecko/20100101 Firefox/140.0')).toBe('Says it is Firefox, but connects like python-requests');
    expect(headerSignsNote(parseBotSigns('hdr.no_metadata:50,hdr.hints:50'))).toContain('count 50 together');
    expect(headerSignsNote(parseBotSigns('hdr.hints:50'))).toBe('');
    expect(headerSignsNote(parseBotSigns('hdr.no_metadata:50,hdr.hints'))).toBe('');
    expect(parseBotSigns(undefined)).toEqual([]);
  });

  test('letting in is offered where the score or the check counted against the request', () => {
    const d = { id: 3, remote_addr: '203.0.113.9' };
    expect(canLetIn({ ...d, bot_score: 50 })).toBe(true);
    expect(canLetIn({ ...d, bot_score: 0, bot_signs: 'check.driven' })).toBe(true);
    expect(canLetIn({ ...d, bot_score: 0, bot_signs: 'check.not_shown' })).toBe(false);
    expect(canLetIn({ ...d, bot_score: 49 })).toBe(false);
    expect(canLetIn({ ...d, remote_addr: '', bot_score: 100 })).toBe(false);
    expect(canLetIn({ ...d, id: 0, bot_score: 100 })).toBe(false);
  });

  test('a challenge is a named action', () => {
    expect(actionLabel('challenge')).toBe('Challenge');
  });
});

describe('the three states', () => {
  test('nothing is called blocked while nobody is refused', () => {
    const titles = (c: ReturnType<typeof card>, mode = 'block') => botNumberRows(c, mode).map((row) => row.title);
    expect(titles(card(true))).toEqual(['Blocked', 'Challenged', 'Refused by the browser check', 'Not shown']);
    expect(titles(card(false))).toEqual(['Would be blocked', 'Challenged', 'Refused by the browser check', 'Not shown']);
    expect(titles(card(null))).toEqual(['Would be blocked', 'Challenged', 'Would be refused by the browser check', 'Not shown']);
    // Blocking is on, so the first number is of requests that were refused, also where nothing is refused now.
    for (const quiet of [titles(card(true), 'monitor'), titles(card(true, true, 'always', false))]) {
      expect(quiet).toEqual(['Blocked', 'Challenged', 'Would be refused by the browser check', 'Not shown']);
    }
  });

  test('requests due but not refused are counted apart from refused ones', () => {
    const due = (total: number) => ({ would_be_blocked: { total, signed_in: 0, signs: [] } }) as unknown as AppBots['numbers'];
    const first = (bot_block: boolean | null, total: number, mode = 'block') =>
      botNumberRows({ ...card(bot_block), numbers: due(total) }, mode).slice(0, -3).map((row) => `${row.title}: ${row.kind}`);
    for (const nothing of [first(null, 4), first(false, 4), first(true, 4, 'monitor')]) expect(nothing).toEqual(['Would be blocked: would_be_blocked']);
    expect(first(true, 0)).toEqual(['Blocked: blocked']);
    expect(first(true, 4)).toEqual(['Blocked: blocked', 'Not refused although due: would_be_blocked']);
    expect(readFeedFilter('?bot=would_be_blocked').bot).toBe('would_be_blocked');
  });

  test('each state says what it does with the challenge on and off', () => {
    expect(botStateText(card(null))).toContain('records whom it would have refused');
    const skippable = 'Until the score is used, a program can skip the check by the Accept header or the path ending it sends.';
    expect(botStateText(card(null))).toContain(skippable);
    expect(botStateText(card(true))).not.toContain(skippable);
    expect(botStateText(card(null, false))).not.toContain(skippable);
    expect(botStateText(card(null, false))).not.toContain('browser check');
    expect(botStateText(card(false))).toContain('refuses nobody by itself');
    expect(botStateText(card(false, false))).toContain('only recorded');
    expect(botStateText(card(true))).toContain('100 or more are refused');
    expect(botStateText(card(true, false))).toContain('from 50 to 99 is only recorded');
    expect(botChallengeText(card(true, false))).toContain('nobody gets the browser check');
    expect(botChallengeText(card(true, true, 'always'))).toContain('every visitor');
    expect(botChallengeText(card(true))).toContain('50 or more');
    expect(botChallengeText(card(null))).toContain('as before');
  });
});

const program = (over: Partial<BotProgram> = {}): BotProgram => ({
  user_agent: 'python-requests/2.32', address: '203.0.113.9', tool: '', method: 'GET', path: '/', signs: '', good_bot: '',
  search_engine: '', refused: true, new: false, last_seen: '2026-12-26T10:00:00Z', ...over,
});
const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36';

describe('add as good bot', () => {
  test('a program starts with its own name and address, and the entry passes the editor checks', () => {
    const bot = goodBotFor(program(), []);
    expect(bot).toMatchObject({ name: 'python-requests', userAgent: 'python-requests', cidrs: '203.0.113.9', known: '', skip: ['score', 'challenge'] });
    expect(goodBotIssues(bot)).toEqual([]);
  });

  test('a browser name is not taken over, only the address', () => {
    const bot = goodBotFor(program({ user_agent: BROWSER_UA, tool: 'curl' }), []);
    expect(bot).toMatchObject({ name: 'curl', userAgent: '', cidrs: '203.0.113.9' });
    expect(goodBotIssues(bot)).toEqual([]);
    expect(programName(program({ user_agent: BROWSER_UA }))).toBe('Program with a browser name');
    expect(programName(program({ user_agent: '' }))).toBe('Program without a name');
  });

  test('a search engine starts from the ready list, once', () => {
    const engine = program({ user_agent: 'Mozilla/5.0 (compatible; bingbot/2.0)', search_engine: 'bingbot' });
    const first = goodBotFor(engine, []);
    expect(first).toMatchObject({ known: 'bing', name: 'Bing', cidrs: '' });
    expect(goodBotFor(engine, [first]).known).toBe('');
  });
});

describe('the decision filters', () => {
  test('travel in the URL and in the request to the server', () => {
    const filter = { ...EMPTY_FEED_FILTER, bot: 'blocked' as const, sign: 'tls.tool', signedIn: 'false' as const };
    const search = writeFeedFilter('?tab=decisions', filter);
    expect(search).toBe('?tab=decisions&bot=blocked&sign=tls.tool&signed_in=false');
    // A request ID names one request: no other filter may hide it.
    expect(readFeedFilter(`${search}&action=allow&q=x&request_id=Ab3dE6gH9k`)).toEqual({ ...EMPTY_FEED_FILTER, requestId: 'Ab3dE6gH9k' });
    expect(readFeedFilter(search)).toEqual(filter);
    expect(feedFilterActive({ ...EMPTY_FEED_FILTER, signedIn: 'true' })).toBe(true);
    expect(readFeedFilter('?bot=all&sign=a%20b&signed_in=1')).toEqual({ ...EMPTY_FEED_FILTER });
    expect(appWAFDecisionsQueryString({ request_id: 'Ab3dE6gH9k', bot: 'checked', sign: 'scan', signed_in: 'true' })).toBe(
      'request_id=Ab3dE6gH9k&bot=checked&sign=scan&signed_in=true',
    );
    expect(appTabSearch(search, 'config')).toBe('?tab=config');
    expect(appTabSearch('?tab=decisions&request_id=Ab3dE6gH9k', 'config')).toBe('?tab=config');
    expect(appTabSearch('?tab=decisions&ip=203.0.113.9', 'config')).toBe('?tab=config');
  });
});

describe('the routing form', () => {
  test('writes neither bot_block nor bot_exempt, so an old form cannot undo the card', () => {
    const app = {
      id: 'a1', project_id: 'p1', name: 'shop', upstream_url: 'http://127.0.0.1:8080',
      proxy_config: { bot_block: false, bot_exempt: [{ network: '203.0.113.9', until: '2026-12-27T10:00:00Z' }], custom_key: 1 },
    };
    const saved = proxyConfigFrom(routeFormFromApp(app as never).proxy);
    expect(saved).not.toHaveProperty('bot_block');
    expect(saved).not.toHaveProperty('bot_exempt');
    expect(saved).toHaveProperty('custom_key', 1);
  });
});

describe('the application list', () => {
  const badge = (warnings: { code: string; message: string }[]) => renderComponent(ProxyWarningBadge, { warnings });

  test('shows refused programs in red, apart from the proxy trust settings', async () => {
    const html = await badge([{ code: 'BOT_PROGRAMS_REFUSED', message: 'Bad bot protection refused a program.' }]);
    expect(html).toContain('Bots refused');
    expect(html).toContain('tone-danger');
    expect(html).not.toContain('Review proxy trust');
    const engine = await badge([
      { code: 'TRUSTED_PROXIES_UNSET', message: 'Set the trusted proxies.' },
      { code: 'BOT_SEARCH_ENGINE_REFUSED', message: 'A request that says it is Googlebot was refused.' },
    ]);
    expect(engine).toContain('Review proxy trust');
    expect(engine).toContain('Search engine refused');
  });

  test('settings the agent did not take are named as such', async () => {
    const refused = await badge([{ code: 'SETTINGS_REFUSED', message: 'listener 0.0.0.0:80: address already in use.' }]);
    expect(refused).toContain('Settings refused');
    expect(refused).toContain('address already in use');
    expect(refused).not.toContain('Review proxy trust');
    expect(await badge([{ code: 'APP_NOT_SERVED', message: 'm' }])).toContain('Not served');
  });

  test('only address warnings reach the card, and bot notices stay off the trust settings', () => {
    const list = [
      { code: 'TRUSTED_PROXIES_UNSET', message: 'a' },
      { code: 'CRAWLERS_FROM_OTHER_ADDRESSES', message: 'b' },
      { code: 'BOT_PROGRAMS_REFUSED', message: 'c' },
    ];
    expect(sightWarnings(list).map((w) => w.message)).toEqual(['a']);
    expect(list.filter((w) => !isBotWarning(w)).map((w) => w.message)).toEqual(['a', 'b']);
  });
});
