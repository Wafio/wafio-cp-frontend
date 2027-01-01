/**
 * Texts and rules of the Bad bots card (BotCard.svelte): what the three states of proxy_config.bot_block mean
 * with the challenge in force, what each number is called, and the good bot entry a program starts from.
 */
import type { AppBots, BotKind, BotProgram, ProxyWarning } from '#lib/api.js';
import type { GoodBotDraft } from '../waf-policy/draft';
import { knownGoodBot, newGoodBot } from '../waf-policy/good-bots';

/** records: proxy_config.bot_block absent. */
export type BotState = 'records' | 'off' | 'on';

export function botState(block: boolean | null | undefined): BotState {
  return block === true ? 'on' : block === false ? 'off' : 'records';
}

export function botStateText(card: Pick<AppBots, 'bot_block' | 'challenge'>): string {
  const check = card.challenge.enabled;
  switch (botState(card.bot_block)) {
    case 'records':
      return `The score is written to the decisions. Nobody is refused for it.${check ? ' The browser check records whom it would have refused and lets them through. Until the score is used, a program can skip the check by the Accept header or the path ending it sends.' : ''}`;
    case 'off':
      return check
        ? 'The score decides who gets the browser check and refuses nobody by itself. The browser check still refuses a browser that says a program drives it.'
        : 'The browser check is off and blocking is off, so the score is only recorded.';
    case 'on':
      return check
        ? 'Requests with a score of 100 or more are refused. The browser check refuses a browser that says a program drives it.'
        : 'Requests with a score of 100 or more are refused. The browser check is off, so a score from 50 to 99 is only recorded. Failed logins, scans and page copying from one address are still refused.';
  }
}

export function botChallengeText(card: Pick<AppBots, 'bot_block' | 'challenge'>): string {
  if (!card.challenge.enabled) return 'Challenge visitors is off, so nobody gets the browser check.';
  if (card.challenge.trigger !== 'on_bot_detect') return 'Challenge visitors is on for every visitor.';
  return botState(card.bot_block) === 'records'
    ? 'Challenge visitors is on for visitors that bot detection picks. While the score only records, it picks them as before.'
    : 'Challenge visitors is on for visitors with a score of 50 or more.';
}

/** Whether the score itself refuses today: blocking is on, the route is not in Monitor mode and the agent scores. */
export const scoreBlocks = (card: Pick<AppBots, 'bot_block' | 'agent_bot_score'>, mode: string | null | undefined): boolean =>
  card.bot_block === true && card.agent_bot_score !== false && mode !== 'monitor';

/** What happened to a program's requests, whatever the switch says today. */
export function programVerdict(p: Pick<BotProgram, 'refused' | 'would_be_refused'>): { label: string; tone: 'block' | 'warning' | 'neutral' } {
  if (p.refused) return { label: 'Refused', tone: 'block' };
  if (p.would_be_refused) return { label: 'Would be refused', tone: 'warning' };
  return { label: 'Let through', tone: 'neutral' };
}

/** The title and the explanation of each number, which say "would be" where nothing was done to the client. */
export function botNumberRows(card: Pick<AppBots, 'bot_block' | 'agent_bot_score'> & { numbers?: AppBots['numbers'] }, mode: string | null | undefined): { kind: BotKind; title: string; note: string }[] {
  const quiet = card.agent_bot_score === false || mode === 'monitor';
  // With blocking on, the server counts what the score or the check did refuse, whatever holds now.
  const refused = card.bot_block === true;
  const checking = botState(card.bot_block) !== 'records' && !quiet;
  const blocked = { kind: 'blocked' as const, title: 'Blocked', note: 'Refused with status 403 by the score or the browser check.' };
  const wouldBe = { title: 'Would be blocked', note: 'Score of 100 or more.' };
  const due = card.numbers?.would_be_blocked;
  let first: { kind: BotKind; title: string; note: string }[];
  if (!due) {
    // An older control plane counts both under `blocked`.
    first = [refused ? blocked : { kind: 'blocked', ...wouldBe }];
  } else if (!scoreBlocks(card, mode)) {
    first = [{ kind: 'would_be_blocked', ...wouldBe }];
  } else {
    first = [blocked];
    if (due.total) {
      first.push({ kind: 'would_be_blocked', title: 'Not refused although due', note: 'Score of 100 or more, and the bot protection did not refuse them, as in monitor mode or before blocking was on.' });
    }
  }
  return [
    ...first,
    { kind: 'checked', title: 'Challenged', note: 'Got the browser check for a score of 50 or more.' },
    {
      kind: 'refused_by_check',
      title: checking ? 'Refused by the browser check' : 'Would be refused by the browser check',
      note: checking ? 'The browser check said no.' : 'The browser check said no, but nobody was stopped.',
    },
    { kind: 'not_shown', title: 'Not shown', note: 'Due the check, but the request could not show it (a post, an API call, a file). These passed.' },
  ];
}

/** Warnings of the application that mean the agent may see a proxy where it should see the visitor. */
const SIGHT_WARNINGS: readonly string[] = ['TRUSTED_PROXIES_UNSET', 'TRUSTED_PROXIES_IGNORED', 'CHALLENGE_SKIPPED_BEHIND_PROXY', 'CLIENTS_SHARE_ONE_ADDRESS'];
export const sightWarnings = (list: readonly ProxyWarning[]): ProxyWarning[] => list.filter((w) => SIGHT_WARNINGS.includes(w.code));

/** The notices of refused programs; they belong to the card, not to the proxy trust settings. */
export const isBotWarning = (w: ProxyWarning): boolean => String(w.code).startsWith('BOT_');

/** The agent did not take the newest settings: it runs the ones before (SETTINGS_REFUSED) or does not serve the application (APP_NOT_SERVED). */
export const isRefusedWarning = (w: ProxyWarning): boolean => w.code === 'SETTINGS_REFUSED' || w.code === 'APP_NOT_SERVED';

/** The first product of a User-Agent ("curl"); '' for "Mozilla", which browsers and many programs send. */
export function productToken(userAgent: string): string {
  const token = userAgent.trim().split(/[/\s(;]/)[0];
  return token.toLowerCase() === 'mozilla' ? '' : token;
}

export function programName(p: Pick<BotProgram, 'user_agent' | 'tool'>): string {
  return productToken(p.user_agent) || p.tool || (p.user_agent ? 'Program with a browser name' : 'Program without a name');
}

/** Search engines the control plane's ready list has, by the name it finds in a User-Agent. */
const READY_ENGINES: Record<string, { id: string; name: string }> = {
  Googlebot: { id: 'google', name: 'Google' },
  bingbot: { id: 'bing', name: 'Bing' },
  Applebot: { id: 'apple', name: 'Apple' },
  DuckDuckBot: { id: 'duckduckgo', name: 'DuckDuckGo' },
};

/** The names of these ready list ids, in the list's order. */
export const searchEngineNames = (ids: readonly string[] = []): string[] =>
  Object.values(READY_ENGINES).filter((engine) => ids.includes(engine.id)).map((engine) => engine.name);

/**
 * The good bot the editor starts from: the ready list entry of a search engine, else the program's address with
 * its own name. A browser name is not taken over, since any visitor sends it.
 */
export function goodBotFor(p: BotProgram, existing: readonly GoodBotDraft[]): GoodBotDraft {
  const ready = READY_ENGINES[p.search_engine];
  if (ready && !existing.some((bot) => bot.known === ready.id)) return knownGoodBot(ready, existing);
  const token = productToken(p.user_agent);
  return {
    ...newGoodBot(),
    name: (token || p.tool || p.address).slice(0, 100),
    userAgent: token.length >= 3 ? token.slice(0, 200) : '',
    cidrs: p.address,
  };
}
