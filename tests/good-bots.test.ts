// Good bots of the policy: the saved form, the checks of the save and the review of a change.
import { describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  BROWSER_USER_AGENTS, draftFromRules, goodBotFromRaw, isSecretFieldName, goodBotIssues, goodBotSkips, goodBotToJson, knownGoodBot, newGoodBot, rulesFromDraft, secretProblem,
  sha256Hex, type GoodBotDraft, type Json, type PolicyDraft,
} from '../src/lib/components/waf-policy/model';
import { diffPolicy } from '../src/lib/components/waf-policy/review';
import { refusedIssue, validatePolicy } from '../src/lib/components/waf-policy/validate';
import { goDefaultRules } from './support/waf-policy-fixtures';

const HASH = 'a'.repeat(64);
const entry = (over: Partial<GoodBotDraft> = {}): GoodBotDraft => ({ ...newGoodBot(), name: 'Monitor', cidrs: '203.0.113.7', ...over });
const fields = (over: Partial<GoodBotDraft>) => goodBotIssues(entry(over)).map((issue) => issue.field);
const withStored = (bots: unknown[] | undefined, perAddress?: number): Json => {
  const rules = goDefaultRules();
  return {
    ...rules,
    bot_protection: { ...(rules.bot_protection as Json), ...(bots && { good_bots: bots }) },
    l7_flood: { ...(rules.l7_flood as Json), ...(perAddress !== undefined && { max_requests_per_address: perAddress }) },
  };
};
const save = (rules: Json, edit: (draft: PolicyDraft) => void = () => {}) => {
  const draft = draftFromRules(rules);
  edit(draft);
  const out = JSON.parse(JSON.stringify(rulesFromDraft(draft, rules))) as Record<'bot_protection' | 'l7_flood', Json>;
  return { bots: out.bot_protection.good_bots, perAddress: out.l7_flood.max_requests_per_address };
};
const stored = {
  id: 'uptime', name: 'Uptime', user_agent: 'Probe/1', header: { name: 'X-Probe-Token', sha256: HASH, future: 2 },
  skip: ['score', 'a_later_value'], future: 1,
};

describe('saved form', () => {
  test('an entry keeps the keys and skip values this dashboard does not know', () => {
    expect(save(withStored([stored])).bots).toEqual([stored]);
    expect(goodBotToJson(goodBotFromRaw({ id: 'g', name: 'Googlebot', known: 'google', skip: ['score'] }))).toMatchObject({ known: 'google', header: undefined });
  });

  // The control plane keeps a key a save leaves out, so emptying has to be said.
  test('emptied values are written as [] and 0, and a policy without the keys stays without them', () => {
    expect(save(withStored([stored], 10_000), (d) => { d.bot.goodBots = []; d.flood.maxPerAddress = null; })).toEqual({ bots: [], perAddress: 0 });
    expect(save(withStored(undefined))).toEqual({ bots: undefined, perAddress: undefined });
    expect(save(withStored([], 0))).toEqual({ bots: [], perAddress: 0 });
    expect(save(withStored(undefined), (d) => { d.flood.maxPerAddress = 5000; }).perAddress).toBe(5000);
  });
});

describe('checks of an entry', () => {
  test('a complete entry has no issue', () => {
    expect(fields({})).toEqual([]);
    expect(fields({ headerName: 'X-Bot-Token', headerSha256: HASH, cidrs: '' })).toEqual([]);
    expect(fields({ known: 'google', cidrs: '' })).toEqual([]);
  });

  test.each<[string, Partial<GoodBotDraft>, string[]]>([
    ['no name', { name: ' ' }, ['name']],
    ['100 characters', { name: 'x'.repeat(100) }, []],
    ['101 characters', { name: 'x'.repeat(101) }, ['name']],
    ['control character in the name', { name: 'a\u0001' }, ['name']],
    ['User-Agent of 2 bytes', { userAgent: 'ab' }, ['userAgent']],
    ['User-Agent of 200 bytes', { userAgent: 'é'.repeat(100) }, []],
    ['User-Agent of 202 bytes', { userAgent: 'é'.repeat(101) }, ['userAgent']],
    ['100 ranges', { cidrs: Array.from({ length: 100 }, (_, i) => `10.0.0.${i}`).join('\n') }, []],
    ['101 ranges', { cidrs: Array.from({ length: 101 }, (_, i) => `10.0.0.${i}`).join('\n') }, ['cidrs']],
    ['every IPv4 address', { cidrs: '0.0.0.0/0' }, ['cidrs']],
    ['every IPv6 address', { cidrs: '::/0' }, ['cidrs']],
    ['IPv4 /8 and IPv6 /16', { cidrs: '10.0.0.0/8\n2001::/16' }, []],
    ['IPv4 /7', { cidrs: '10.0.0.0/7' }, ['cidrs']],
    ['IPv6 /15', { cidrs: '2000::/15' }, ['cidrs']],
    ['IPv4 /8 written as IPv6', { cidrs: '::ffff:10.0.0.0/104' }, []],
    ['IPv4 /7 written as IPv6', { cidrs: '::ffff:10.0.0.0/103' }, ['cidrs']],
    ['a short prefix on IPv4 written as IPv6', { cidrs: '::ffff:a00:0/24' }, ['cidrs']],
    ['a host name', { cidrs: 'bot.example.com' }, ['cidrs']],
    // A stored name never blocks a save of the policy: the control plane checks it, and the editor a new one.
    ['a header name stored through the API', { headerName: 'Authorization', headerSha256: HASH }, []],
    ['a header name with a space', { headerName: 'X Bot Token', headerSha256: HASH }, ['headerName']],
    ['a header name of 65 characters', { headerName: `token-${'x'.repeat(59)}`, headerSha256: HASH }, ['headerName']],
    ['a header without a secret', { headerName: 'X-Bot-Token' }, ['secret']],
    ['nothing to recognise it by', { cidrs: '' }, ['entry']],
    ['a ready list entry with ranges', { known: 'google' }, ['entry']],
    ['nothing skipped', { skip: [] }, ['skip']],
    ['a name alone that skips rate limits', { cidrs: '', userAgent: 'SemrushBot', skip: ['rate_limits'] }, ['skip']],
    ['ranges that skip rate limits', { skip: ['rate_limits'] }, []],
    ['a name alone that every browser sends', { cidrs: '', userAgent: 'Mozilla/5.0' }, ['userAgent']],
    ['a name alone that Chrome sends', { cidrs: '', userAgent: 'chrome' }, ['userAgent']],
    ['a name alone that a system name is', { cidrs: '', userAgent: 'Windows' }, ['userAgent']],
    ['browser text beside ranges', { userAgent: 'Chrome' }, []],
    ['spaces at the ends', { userAgent: ' SemrushBot' }, ['userAgent']],
    ['page limits of a name alone that skips the score', { cidrs: '', userAgent: 'SemrushBot', skip: ['score'], skipPageLimits: true }, []],
    ['page limits without the score', { cidrs: '', userAgent: 'SemrushBot', skip: ['challenge'], skipPageLimits: true }, ['skip']],
    ['page limits beside ranges', { skipPageLimits: true }, ['skip']],
  ])('%s', (_, over, expected) => {
    expect(fields(over)).toEqual(expected);
  });

  test('a secret needs 16 ASCII characters', () => {
    expect(secretProblem('a'.repeat(15))).toContain('at least 16');
    expect(secretProblem(` ${'a'.repeat(16)} `)).toBeNull();
    expect(secretProblem('é'.repeat(16))).toContain('ASCII');
  });

  test('the policy reports the first problem of each entry and the limit of entries', () => {
    const draft = draftFromRules(goDefaultRules());
    draft.bot.goodBots = Array.from({ length: 101 }, () => entry());
    draft.bot.goodBots[1].cidrs = 'nope';
    const issues = validatePolicy(draft).filter((issue) => issue.section === 'good-bots');
    expect(issues.map((issue) => issue.path)).toEqual(['bot.goodBots', 'bot.goodBots.1']);
    expect(issues[1].message).toStartWith('Good bot Monitor: "nope"');
    draft.bot.goodBots = draft.bot.goodBots.slice(0, 100);
    expect(validatePolicy(draft).filter((issue) => issue.path === 'bot.goodBots')).toEqual([]);
  });

  test.each([[0, 0], [1_000_000, 0], [1_000_001, 1], [-1, 1], [1.5, 1]])('a flood limit per address of %d', (value, count) => {
    const draft = draftFromRules(goDefaultRules());
    draft.flood.enabled = false;
    draft.flood.maxPerAddress = value;
    expect(validatePolicy(draft).filter((issue) => issue.path === 'flood.maxPerAddress')).toHaveLength(count);
  });
});

test('the header names whose values events hide are those of the control plane', () => {
  for (const name of ['X-Bot-Token', 'X-Bot-Secret', 'X-Api-Key', 'XApiKey', 'Authorization', 'X-Signature', 'X-Auth', 'X-Password', 'x-pass2', 'newPass', 'PHPSESSID', 'key']) {
    expect([name, isSecretFieldName(name)]).toEqual([name, true]);
  }
  for (const name of ['X-Bot', 'X-Probe', 'X-Author', 'Monkey', 'X-Passenger', 'User-Agent', '']) {
    expect([name, isSecretFieldName(name)]).toEqual([name, false]);
  }
});

test('the browser texts refused for a name alone are those of the control plane', () => {
  expect(BROWSER_USER_AGENTS).toEqual(JSON.parse(readFileSync(new URL('./fixtures/backend/browser-user-agents.json', import.meta.url), 'utf8')));
});

test('the skips of an entry have one order', () => {
  expect(goodBotFromRaw({ id: 'a', name: 'A', skip: ['a_later_value', 'rate_limits', 'challenge', 'score'] }).skip).toEqual(['score', 'challenge', 'rate_limits', 'a_later_value']);
});

test('two entries with one id are reported at the second', () => {
  const draft = draftFromRules(goDefaultRules());
  draft.bot.goodBots = [entry({ id: 'twice' }), entry({ id: 'twice' })];
  const issues = validatePolicy(draft).filter((issue) => issue.section === 'good-bots');
  expect(issues.map((issue) => [issue.path, issue.message])).toEqual([['bot.goodBots.1', 'Good bot Monitor: Another entry has the same id. Remove one of the two.']]);
});

test('what a name alone skips, and a ready list id that is taken', () => {
  const name = entry({ cidrs: '', userAgent: 'SemrushBot', skip: ['score', 'challenge'], skipPageLimits: true });
  expect(goodBotSkips(name)).toEqual(['Bot score (identity and headers only)', 'Challenge', 'Page limits']);
  const first = knownGoodBot({ id: 'bing', name: 'Bingbot' }, []);
  expect(first).toMatchObject({ id: 'bing', known: 'bing', skip: ['score', 'challenge'] });
  expect(knownGoodBot({ id: 'bing', name: 'Bingbot' }, [first]).id).not.toBe('bing');
});

test('the review names what changed and never shows a secret hash', () => {
  const before = draftFromRules(withStored([stored, { id: 'gone', name: 'Old', cidrs: ['10.0.0.1'], skip: ['score'] }]));
  const after = draftFromRules(withStored([{ ...stored, header: { name: 'X-Probe-Token', sha256: 'b'.repeat(64) } }, { id: 'bing', name: 'Bingbot', known: 'bing', skip: ['challenge'] }]));
  after.flood.maxPerAddress = 0;
  const changes = diffPolicy(before, after);
  expect(changes.map((change) => [change.label, change.note])).toEqual([
    ['Good bot Uptime', 'changed: secret header (now Secret header X-Probe-Token, User-Agent holds "Probe/1"; skips Bot score, a_later_value)'],
    ['Good bot Bingbot', 'added (Published addresses; skips Challenge)'],
    ['Good bot Old', 'removed'],
  ]);
  expect(JSON.stringify(changes)).not.toContain('bbbb');
  expect(new Set(changes.map((change) => change.path)).size).toBe(changes.length);
});

// The dashboard may be served over plain HTTP, where the browser has no crypto.subtle.
test('sha256Hex matches SHA-256 around the block boundaries', () => {
  for (const text of ['', 'a', 'x'.repeat(55), 'x'.repeat(56), 'x'.repeat(63), 'x'.repeat(64), 'x'.repeat(65), 'x'.repeat(1000), 'clé secrète €']) {
    expect(sha256Hex(text)).toBe(createHash('sha256').update(text).digest('hex'));
  }
});

test('a refusal of a save is placed at the field its message names', () => {
  const at = (message: string) => {
    const issue = refusedIssue(message);
    return issue && [issue.path, issue.section, issue.field];
  };
  expect(at('bot_protection.good_bots[1].header.name must be a header name that events hide')).toEqual(['bot.goodBots.1', 'good-bots', 'headerName']);
  expect(at('bot_protection.good_bots[0].header.sha256 must be 64 hex digits')).toEqual(['bot.goodBots.0', 'good-bots', 'secret']);
  expect(at('bot_protection.good_bots[2].cidrs[3] must be an IP')).toEqual(['bot.goodBots.2', 'good-bots', 'cidrs']);
  expect(at('bot_protection.good_bots[0].skip: "rate_limits" needs known')).toEqual(['bot.goodBots.0', 'good-bots', 'skip']);
  expect(at('bot_protection.good_bots[0] needs known, user_agent, cidrs or header')).toEqual(['bot.goodBots.0', 'good-bots', 'entry']);
  expect(at('bot_protection.good_bots: max 100 entries allowed (got 101)')).toEqual(['bot.goodBots', 'good-bots', undefined]);
  expect(at('l7_flood.max_requests_per_address must be a whole number')).toEqual(['flood.maxPerAddress', 'rate-limits', undefined]);
  expect(at('challenge.page_status must be 200 or 403, got 500')).toEqual(['challenge.pageStatus', 'challenge', undefined]);
});
