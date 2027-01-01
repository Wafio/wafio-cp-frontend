/**
 * All-field validation of a policy draft. Mirrors the server checks in
 * internal/engine/config.go (validateLoadResult, validateSemanticPolicies)
 * and adds a few the server cannot report precisely (regex patterns that
 * would silently disable the User-Agent list, SHA-256 hash format).
 *
 * Every issue names the draft path it belongs to, the DOM id of the control
 * (for the error summary links) and the form section.
 */
import { fieldError, MAX_FIELDS } from '../../tuning-target';
import { validateWebSocketConfig } from '../../waf-config';
import { isIPOrCIDR, isKeyField, KEY_FIELDS, isURL, isAES256Key } from '../../validation';
import {
  SENSITIVITY_ENGINES,
  semanticMeta,
  splitLines,
  type PathRuleDraft,
  type PolicyDraft,
  type SemanticKey,
  MAX_GOOD_BOTS,
  goodBotIssues,
  type GoodBotField
} from './model';
import { SEMANTIC_ENGINES as TUNING_ENGINES } from '../rules/registry';

export type SectionId =
  | 'protection'
  | 'access'
  | 'ssrf'
  | 'rate-limits'
  | 'bots'
  | 'good-bots'
  | 'ip-reputation'
  | 'challenge'
  | 'uploads'
  | 'websocket'
  | 'path-rules'
  | 'custom-rules'
  | 'responses'
  | 'integrations';

export interface PolicyIssue {
  /** Draft path, e.g. "semantic.sql.block" or "pathRules.2". */
  path: string;
  /** DOM id of the control to focus. */
  id: string;
  section: SectionId;
  /** Sub-group that may be collapsed (e.g. "sensitivity"). */
  group?: 'sensitivity' | 'legacy-ja3';
  message: string;
  /** About a value the policy holds already: shown, and it holds up no save. */
  note?: true;
}

export interface ValidationContext {
  /** The draft as it is stored. */
  stored?: PolicyDraft;
  /** ISO 3166-1 alpha-2 codes known to the server (upper case); empty = not loaded yet. */
  countryCodes?: ReadonlySet<string>;
  includeWebSocket?: boolean;
}

/** DOM id of the control for a draft path ("geo.allowIps" → "wp-geo-allowIps"). */
export function fieldId(path: string): string {
  return `wp-${path.replace(/[^A-Za-z0-9_-]+/g, '-')}`;
}

const GOOD_BOT_KEYS: Record<string, GoodBotField> = {
  name: 'name', user_agent: 'userAgent', cidrs: 'cidrs', 'header.name': 'headerName', 'header.sha256': 'secret', skip: 'skip', skip_page_limits: 'skip'
};

/** A refusal of a save at the field its message names by its rules_json key, or null. */
export function refusedIssue(message: string): (PolicyIssue & { field?: GoodBotField }) | null {
  const entry = /bot_protection\.good_bots\[(\d+)\](?:\.([a-z0-9_]+(?:\.[a-z0-9_]+)?))?/.exec(message);
  if (entry) {
    const path = `bot.goodBots.${entry[1]}`;
    return { path, id: fieldId(`${path}.edit`), section: 'good-bots', message, field: GOOD_BOT_KEYS[entry[2]] ?? 'entry' };
  }
  if (message.includes('bot_protection.good_bots')) return { path: 'bot.goodBots', id: fieldId('bot.goodBots'), section: 'good-bots', message };
  if (message.includes('l7_flood.max_requests_per_address')) {
    return { path: 'flood.maxPerAddress', id: fieldId('flood.maxPerAddress'), section: 'rate-limits', message };
  }
  if (message.includes('challenge.page_status')) return { path: 'challenge.pageStatus', id: fieldId('challenge.pageStatus'), section: 'challenge', message };
  return null;
}

const MAX_BODY_BYTES = 1024 ** 3;
const MAX_CONTENT_SCAN_BYTES = 100 * 1024 * 1024;
const SHA256 = /^[0-9a-f]{64}$/i;
const COUNTRY = /^[A-Za-z]{2}$/;
const JA4 = /^[a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}$/;
const JA3 = /^[0-9a-f]{32}$/;
const REGEX_META = /[.*+?[\]()|^$\\]/;

const utf8Length = (text: string): number => new TextEncoder().encode(text).length;

function isInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value);
}

function isNum(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

/** Integer in [min, max]; null message when valid. */
function intRange(value: unknown, min: number, max: number, label: string): string | null {
  if (value === null || value === undefined || (value as unknown) === '') return `${label} is required.`;
  if (!isInt(value)) return `${label} must be a whole number.`;
  // No setting has this maximum, so it is not named.
  if (value < min && max === Number.MAX_SAFE_INTEGER) return `${label} must be ${min.toLocaleString('en-US')} or more.`;
  if (value < min || value > max) return `${label} must be between ${min.toLocaleString('en-US')} and ${max.toLocaleString('en-US')}.`;
  return null;
}

/** Number in [min, max]; an empty value is fine, it means the engine default. */
function optionalNumRange(value: unknown, min: number, max: number, label: string): string | null {
  if (value === null || value === undefined) return null;
  if (!isNum(value)) return `${label} must be a number such as 2.5.`;
  if (value < min || value > max) return `${label} must be between ${min} and ${max}.`;
  return null;
}

function keyFieldError(text: string, label: string): string | null {
  for (const entry of splitLines(text, { commas: true })) {
    if (isKeyField(entry)) continue;
    if (entry.startsWith('header:')) return `${label}: "${entry}" is not a valid header key. Use header:Header-Name, e.g. header:X-Request-ID.`;
    return `${label}: "${entry}" is not supported. Use ${KEY_FIELDS.join(', ')} or header:Header-Name.`;
  }
  return null;
}

function firstInvalid(entries: string[], valid: (entry: string) => boolean): string | undefined {
  return entries.find((entry) => !valid(entry));
}

/** The entry to name: a new one that fails before one the policy holds already, which is only a note. */
function listProblem(entries: string[], stored: string[], valid: (entry: string) => boolean): { entry: string; note: boolean } | undefined {
  const bad = entries.filter((entry) => !valid(entry));
  const entry = bad.find((e) => !stored.includes(e)) ?? bad[0];
  return entry === undefined ? undefined : { entry, note: stored.includes(entry) };
}

/**
 * The first pattern (a User-Agent list, or a path) the agent cannot compile; it then uses no entry of the list. An entry without
 * regex metacharacters is literal text. The agent reads RE2 syntax: inline flags and `(?P<name>` are fine where
 * JavaScript refuses them; lookarounds, backreferences and most letter escapes fail where JavaScript takes them.
 */
function badPattern(entries: string[]): string | undefined {
  return entries.find((entry) => {
    if (!REGEX_META.test(entry)) return false;
    // An escaped punctuation mark is written as \xHH, so that `\(` or `\\` does not start anything below.
    const plain = entry
      .replace(/\\([^0-9A-Za-z])/g, (_, mark: string) => `\\x${mark.charCodeAt(0).toString(16).padStart(2, '0')}`)
      .replace(/\\Q[\s\S]*?(\\E|$)/g, 'q');
    if (/\(\?<?[=!]|\\(?:[ceghijklmoquyCEFGHIJKLMNORTUVXYZ89]|[1-7](?![0-7]))/.test(plain)) return true;
    try {
      new RegExp(plain.replace(/\(\?P</g, '(?<').replace(/\(\?[imsU-]+\)/g, '').replace(/\(\?[imsU-]+:/g, '(?:'), 'i');
      return false;
    } catch {
      return true;
    }
  });
}

type AddIssue = (path: string, section: SectionId, message: string | null | undefined, group?: PolicyIssue['group'], note?: boolean) => void;

/** Engine sensitivity: an empty threshold is the engine's own. */
function sensitivityIssues(draft: PolicyDraft, add: AddIssue) {
  for (const meta of SENSITIVITY_ENGINES) {
    const s = draft.semantic[meta.key];
    const blockError = optionalNumRange(s.block, 0, 100, `${meta.label}: block threshold`);
    const softError = optionalNumRange(s.soft, 0, 100, `${meta.label}: soft threshold`);
    add(`semantic.${meta.key}.block`, 'protection', blockError, 'sensitivity');
    add(`semantic.${meta.key}.soft`, 'protection', softError, 'sensitivity');
    const block = s.block ?? 0;
    const soft = s.soft ?? 0;
    if (!blockError && !softError && s.enabled && soft > 0 && block > 0 && soft > block) {
      add(`semantic.${meta.key}.soft`, 'protection', `${meta.label}: soft threshold must not exceed the block threshold.`, 'sensitivity');
    }
  }
}

function accessIssues(draft: PolicyDraft, ctx: ValidationContext, add: AddIssue) {
  const ipList = (path: 'allowIps' | 'blockIps', label: string) => {
    const bad = firstInvalid(splitLines(draft.geo[path], { commas: true }), (entry) => isIPOrCIDR(entry));
    add(`geo.${path}`, 'access', bad !== undefined ? `${label}: "${bad}" is not an IP address or CIDR range (e.g. 203.0.113.7, 10.0.0.0/8, 2001:db8::/32).` : null);
  };
  ipList('allowIps', 'Allowed IPs');
  ipList('blockIps', 'Blocked IPs');
  const countries = (path: 'allowCountries' | 'blockCountries', label: string) => {
    const codes = ctx.countryCodes;
    const bad = firstInvalid(splitLines(draft.geo[path], { commas: true }), (entry) =>
      COUNTRY.test(entry) && (!codes || codes.size === 0 || codes.has(entry.toUpperCase()))
    );
    add(`geo.${path}`, 'access', bad !== undefined ? `${label}: "${bad}" is not an ISO 3166-1 alpha-2 country code (e.g. ID, US, SG).` : null);
  };
  countries('allowCountries', 'Allowed countries');
  countries('blockCountries', 'Blocked countries');
}

function ssrfIssues(draft: PolicyDraft, stored: PolicyDraft | undefined, add: AddIssue) {
  const lines = (text: string) => splitLines(text, { comments: true });
  // An address stays allowed: stored lists have some, and the engine judges addresses by its own ranges.
  const host = (entry: string) => /^\.?[^\s/.*:@]+(\.[^\s/.*:@]+)*\.?$/.test(entry) && !/(^|\.)\d+$/.test(entry) || isIPOrCIDR(entry) && !entry.includes('/');
  const bad = listProblem(lines(draft.ssrf.list), lines(stored?.ssrf.list ?? ''), host);
  if (!bad) return;
  const why = bad.entry.startsWith('*.')
    ? `matches nothing here: write ${bad.entry.slice(1)} instead.`
    : 'is not a host name or .suffix. Ranges, paths, ports, user names and * match nothing here.';
  add('ssrf.list', 'ssrf', `SSRF blocklist: "${bad.entry}" ${why}`, undefined, bad.note);
}

/** block_policy is validated by the server even when disabled. */
function rateLimitIssues(draft: PolicyDraft, add: AddIssue) {
  add('blockPolicy.afterN', 'rate-limits', intRange(draft.blockPolicy.afterN, 1, 999, 'Block after'));
  const period = draft.blockPolicy.countWindowSec;
  add('blockPolicy.countWindowSec', 'rate-limits', period === 0 || (Number.isInteger(period) && period >= 3600 && period <= 2592000) ? null : 'Start the count again after: enter 1 hour to 30 days, or leave it empty for never.');
  add('blockPolicy.durationSec', 'rate-limits', intRange(draft.blockPolicy.durationSec, 1, 604800, 'Block duration'));
  add('blockPolicy.keyFields', 'rate-limits', keyFieldError(draft.blockPolicy.keyFields, 'Client key'));
  const target = draft.blockPolicy.target;
  add('blockPolicy.target', 'rate-limits', target === 'waf' || target === 'kernel' ? null : `Where the block applies: "${target}" is not a choice. Use WAFio only or WAFio and the server firewall.`);
  if (draft.flood.enabled) {
    add('flood.maxRequests', 'rate-limits', intRange(draft.flood.maxRequests, 1, 100000, 'Maximum requests'));
    add('flood.windowSec', 'rate-limits', intRange(draft.flood.windowSec, 1, 86400, 'Period'));
    add('flood.keyFields', 'rate-limits', keyFieldError(draft.flood.keyFields, 'Client key'));
  }
  // The server checks flood allow_ips even when the flood limit is off.
  const badExempt = firstInvalid(splitLines(draft.flood.allowIps, { commas: true }), (entry) => isIPOrCIDR(entry));
  // Empty is no second limit. The server checks it whether the flood limit is on or off.
  if (draft.flood.maxPerAddress !== null) add('flood.maxPerAddress', 'rate-limits', intRange(draft.flood.maxPerAddress, 0, 1_000_000, 'Requests per address'));
  add('flood.allowIps', 'rate-limits', badExempt !== undefined ? `Exempt clients: "${badExempt}" is not an IP address or CIDR range (e.g. 203.0.113.7, 10.0.0.0/8, 2001:db8::/32).` : null);
}

/** bot_protection is validated by the server whenever present. */
function botIssues(draft: PolicyDraft, stored: PolicyDraft | undefined, add: AddIssue) {
  // Both numbers are only shown in Score mode, so only that mode checks them.
  if (draft.bot.mode === 'score') {
    add('bot.baseScore', 'bots', intRange(draft.bot.baseScore, 1, 999, 'Old bot score'), undefined, draft.bot.baseScore === stored?.bot.baseScore);
    add('bot.scoreThreshold', 'bots', intRange(draft.bot.scoreThreshold, 1, 9999, 'Score threshold'), undefined, draft.bot.scoreThreshold === stored?.bot.scoreThreshold);
  }
  for (const [path, section, label] of [['ja4Blocklist', 'bots', 'JA4 blocklist'], ['ja4Allowlist', 'good-bots', 'JA4 allowlist']] as const) {
    const bad = listProblem(splitLines(draft.bot[path], { lower: true }), splitLines(stored?.bot[path] ?? '', { lower: true }), (entry) => JA4.test(entry));
    add(`bot.${path}`, section, bad ? `${label}: "${bad.entry}" is not a JA4 fingerprint (e.g. t13d1516h2_8daaf6152771_e562703ab859).` : null, undefined, bad?.note);
  }
  for (const [path, section, label] of [['ja3Blocklist', 'bots', 'JA3 blocklist'], ['ja3Allowlist', 'good-bots', 'JA3 allowlist']] as const) {
    const bad = listProblem(splitLines(draft.bot[path], { lower: true }), splitLines(stored?.bot[path] ?? '', { lower: true }), (entry) => JA3.test(entry));
    add(`bot.${path}`, section, bad ? `${label}: "${bad.entry}" is not a JA3 hash (32 characters, 0-9 and a-f).` : null, path === 'ja3Blocklist' ? 'legacy-ja3' : undefined, bad?.note);
  }
  // The agent adds the built-in entries to the block list, so one wrong pattern takes those out as well.
  const lists = [['uaBlocklist', 'bots', 'User-Agent blocklist', ', the built-in list included'], ['uaAllowlist', 'good-bots', 'User-Agent allowlist', '']] as const;
  for (const [path, section, label, more] of lists) {
    const bad = badPattern(splitLines(draft.bot[path]));
    add(`bot.${path}`, section, bad !== undefined ? `${label}: "${bad}" is not a valid regular expression. No entry of this list works until it is corrected or removed${more}.` : null);
  }
}

/** One issue per entry, like the rule paths: its row and its Edit button. */
function goodBotListIssues(draft: PolicyDraft, issues: PolicyIssue[], add: AddIssue) {
  const bots = draft.bot.goodBots;
  if (bots.length > MAX_GOOD_BOTS) add('bot.goodBots', 'good-bots', `At most ${MAX_GOOD_BOTS} good bots are allowed (${bots.length} configured).`);
  const ids = new Set<string>();
  bots.forEach((bot, index) => {
    const message = goodBotIssues(bot)[0]?.message ?? (ids.has(bot.id) ? 'Another entry has the same id. Remove one of the two.' : undefined);
    ids.add(bot.id);
    if (message) {
      issues.push({
        path: `bot.goodBots.${index}`,
        id: fieldId(`bot.goodBots.${index}.edit`),
        section: 'good-bots',
        message: `Good bot ${bot.name.trim() || `#${index + 1}`}: ${message}`
      });
    }
  });
}

function challengeIssues(draft: PolicyDraft, add: AddIssue) {
  const c = draft.challenge;
  if (c.enabled) {
    if (c.type === 'turnstile' || c.type === 'hcaptcha') {
      const provider = c.type === 'turnstile' ? 'Turnstile' : 'hCaptcha';
      add('challenge.siteKey', 'challenge', c.siteKey.trim() ? null : `${provider} site key is required.`);
      add('challenge.secretKey', 'challenge', c.secretKey.trim() ? null : `${provider} secret key is required.`);
    }
    add('challenge.cookieTTL', 'challenge', intRange(c.cookieTTL, 60, 86400, 'Cookie lifetime'));
  }
}

function uploadIssues(draft: PolicyDraft, add: AddIssue) {
  if (draft.bodyLimit !== null) {
    add('bodyLimit', 'uploads', intRange(draft.bodyLimit, 1, MAX_BODY_BYTES, 'Request body limit') ? 'Request body limit must be between 1 byte and 1 GiB, or empty for the limit of the application alone.' : null);
  }
  if (draft.contentScan.enabled) {
    add('contentScan.maxBytes', 'uploads', intRange(draft.contentScan.maxBytes, 0, MAX_CONTENT_SCAN_BYTES, 'Scan budget') ? 'Scan budget must be between 0 and 100 MiB.' : null);
    for (const [path, label] of [['blocklist', 'Blocked hashes'], ['allowlist', 'Allowed hashes']] as const) {
      const bad = firstInvalid(splitLines(draft.contentScan[path], { comments: true }), (entry) => SHA256.test(entry));
      add(`contentScan.${path}`, 'uploads', bad !== undefined ? `${label}: "${bad}" is not a SHA-256 hash (64 hexadecimal characters).` : null);
    }
  }
}

/** App override only. */
function webSocketIssues(draft: PolicyDraft, stored: PolicyDraft | undefined, add: AddIssue) {
  const w = draft.websocket;
  const origins = splitLines(w.origins);
  const originError = validateWebSocketConfig({
    enabled: w.enabled,
    origin_check: { enabled: w.originCheck, allowed_origins: origins },
    limits: { max_text_bytes: 0, max_binary_bytes: 0, max_messages_per_min: 0 },
    scan_server_frames: w.scanServerFrames,
    scan_binary_hashes: w.scanBinaryHashes
  });
  add('websocket.origins', 'websocket', originError);
  // Empty = 0 = agent default.
  for (const [key, label] of [['maxTextBytes', 'Maximum text message'], ['maxBinaryBytes', 'Maximum binary message'], ['maxMessagesPerMin', 'Messages per minute'], ['maxConnections', 'Open connections']] as const) {
    if (w[key] === null) continue;
    const kept = w[key] === stored?.websocket[key];
    if (key.endsWith('Bytes')) add(`websocket.${key}`, 'websocket', intRange(w[key], 0, MAX_BODY_BYTES, label) ? `${label} must be a size from 0 to 1 GiB.` : null, undefined, kept);
    else add(`websocket.${key}`, 'websocket', intRange(w[key], 0, 10_000_000, label), undefined, kept);
  }
}

/** The server checks a non-empty URL even when SIEM is off. */
function integrationIssues(draft: PolicyDraft, add: AddIssue) {
  const url = draft.siem.webhookUrl.trim();
  if (draft.siem.enabled && !url) add('siem.webhookUrl', 'integrations', 'Webhook URL is required while SIEM delivery is on.');
  else if (url && !isURL(url)) add('siem.webhookUrl', 'integrations', 'Webhook URL must be an http or https address without credentials.');
}

function pathRulesIssues(draft: PolicyDraft, issues: PolicyIssue[], add: AddIssue) {
  if (draft.pathRules.length > 50) add('pathRules', 'path-rules', `At most 50 rule paths are allowed (${draft.pathRules.length} configured).`);
  draft.pathRules.forEach((rule, index) => {
    const problems = validatePathRule(rule);
    if (problems.length) {
      issues.push({
        path: `pathRules.${index}`,
        id: fieldId(`pathRules.${index}.edit`),
        section: 'path-rules',
        message: `Rule path ${rule.path.trim() || `#${index + 1}`}: ${problems[0].message}`
      });
    }
  });
}

export function validatePolicy(draft: PolicyDraft, ctx: ValidationContext = {}): PolicyIssue[] {
  const issues: PolicyIssue[] = [];
  const add: AddIssue = (path, section, message, group, note) => {
    if (message) issues.push({ path, id: fieldId(path), section, message, ...(group ? { group } : {}), ...(note ? { note: true as const } : {}) });
  };
  sensitivityIssues(draft, add);
  accessIssues(draft, ctx, add);
  ssrfIssues(draft, ctx.stored, add);
  rateLimitIssues(draft, add);
  botIssues(draft, ctx.stored, add);
  goodBotListIssues(draft, issues, add);
  challengeIssues(draft, add);
  uploadIssues(draft, add);
  if (ctx.includeWebSocket) webSocketIssues(draft, ctx.stored, add);
  integrationIssues(draft, add);
  pathRulesIssues(draft, issues, add);
  return issues;
}

export interface PathRuleIssue {
  /** Path inside the rule, e.g. "path", "fieldRules.0.aesKey". */
  path: string;
  /** Editor tab that holds the control. */
  tab: 'path' | 'inspection' | 'access' | 'limits' | 'login' | 'fields' | 'sensitivity';
  message: string;
}

type AddPathIssue = (path: string, tab: PathRuleIssue['tab'], message: string | null | undefined) => void;

function pathTextIssues(rule: PathRuleDraft, add: AddPathIssue) {
  const path = rule.path.trim();
  if (!path) add('path', 'path', 'Path is required.');
  else if (utf8Length(path) > 500) add('path', 'path', 'Path must be at most 500 bytes. A letter outside A to Z takes two or more.');
  else if (rule.match !== 'regex' && !path.startsWith('/')) add('path', 'path', 'Prefix and exact paths start with "/".');
  else if (rule.match === 'regex' && badPattern([path]) !== undefined) {
    add('path', 'path', 'This is not a valid RE2 regular expression. Lookarounds and backreferences do not work.');
  }
  if (rule.comment.trim().length > 200) add('comment', 'path', 'Comment must be at most 200 characters.');
}

function pathInspectionIssues(rule: PathRuleDraft, add: AddPathIssue) {
  const badEngine = rule.tuning.effect.skip_semantic.find((engine) => engine !== '*' && !TUNING_ENGINES.includes(engine));
  const fields = rule.tuning.fields ?? [];
  let problem = badEngine !== undefined ? `Skip semantic entry "${badEngine}" is not a known engine.` : null;
  if (!problem && rule.tuning.target === 'fields') {
    if (!fields.length) problem = 'Detection tuning: name at least one field, or choose the whole request.';
    else if (fields.length > MAX_FIELDS) problem = `Detection tuning: at most ${MAX_FIELDS} fields.`;
    else if (!rule.tuning.effect.skip_semantic.some((e) => e !== '*')) problem = 'Detection tuning: pick at least one engine that skips the fields.';
    else problem = fields.map(fieldError).find(Boolean) ?? null;
  }
  add('tuning', 'inspection', problem);
}

/** Only the thresholds of a threshold engine are edited on a path. */
function pathSensitivityIssues(rule: PathRuleDraft, add: AddPathIssue) {
  for (const [key, ov] of Object.entries(rule.semanticOverride) as [SemanticKey, NonNullable<PathRuleDraft['semanticOverride'][SemanticKey]>][]) {
    const meta = semanticMeta(key);
    if (meta.switchOnly) continue;
    const blockError = optionalNumRange(ov.block, 0, 100, `${meta.label}: block threshold`);
    const softError = optionalNumRange(ov.soft, 0, 100, `${meta.label}: soft threshold`);
    add(`semanticOverride.${key}.block`, 'sensitivity', blockError);
    add(`semanticOverride.${key}.soft`, 'sensitivity', softError);
    const block = ov.block ?? 0;
    const soft = ov.soft ?? 0;
    if (!blockError && !softError && soft > 0 && block > 0 && soft > block) {
      add(`semanticOverride.${key}.soft`, 'sensitivity', `${meta.label}: soft threshold must not exceed the block threshold.`);
    }
  }
}

function pathAccessIssues(rule: PathRuleDraft, add: AddPathIssue) {
  if (rule.ipRules) {
    const ips = splitLines(rule.ipRules.ips, { commas: true });
    if (!ips.length) add('ipRules.ips', 'access', 'Add at least one IP address or CIDR range, or turn IP access control off.');
    const bad = firstInvalid(ips, (entry) => isIPOrCIDR(entry));
    if (bad !== undefined) add('ipRules.ips', 'access', `"${bad}" is not an IP address or CIDR range (e.g. 203.0.113.7, 10.0.0.0/24).`);
  }
  if (rule.block) {
    add('block.status', 'access', intRange(rule.block.status, 400, 599, 'Status code'));
    if (utf8Length(rule.block.message.trim()) > 200) add('block.message', 'access', 'Reason must be at most 200 bytes. A letter outside A to Z takes two or more.');
  }
}

function pathLimitIssues(rule: PathRuleDraft, add: AddPathIssue) {
  if (rule.rateLimit) {
    add('rateLimit.maxRequests', 'limits', intRange(rule.rateLimit.maxRequests, 1, 1_000_000, 'Maximum requests'));
    add('rateLimit.windowSec', 'limits', intRange(rule.rateLimit.windowSec, 1, 86400, 'Window'));
  }
  if (rule.bodySizeLimit !== null && !(isInt(rule.bodySizeLimit) && rule.bodySizeLimit >= 0)) {
    add('bodySizeLimit', 'limits', 'Body size limit must be a whole number of bytes.');
  }
}

function pathLoginIssues(rule: PathRuleDraft, add: AddPathIssue) {
  const lp = rule.loginProtection;
  if (!lp) return;
  add('loginProtection.maxAttempts', 'login', intRange(lp.maxAttempts, 1, 1_000_000, 'Maximum attempts'));
  add('loginProtection.windowSec', 'login', intRange(lp.windowSec, 1, 86400 * 7, 'Window'));
  add('loginProtection.lockoutSec', 'login', intRange(lp.lockoutSec, 0, 86400 * 30, 'Lockout'));
  if (!lp.byIp && !lp.byUserAgent && !lp.identifierField.trim()) {
    add('loginProtection.byIp', 'login', 'Track attempts by client IP, User-Agent or a body field.');
  }
}

function pathFieldIssues(rule: PathRuleDraft, add: AddPathIssue) {
  rule.fieldRules.forEach((fr, index) => {
    const label = `Field rule ${fr.field.trim() || index + 1}`;
    if (!fr.field.trim()) add(`fieldRules.${index}.field`, 'fields', `Field rule ${index + 1}: field name is required.`);
    if (fr.action === 'encrypt_aes' || fr.action === 'decrypt_aes') {
      if (!fr.aesKey.trim()) add(`fieldRules.${index}.aesKey`, 'fields', `${label}: an AES-256 key is required (64 hexadecimal characters).`);
      else if (!isAES256Key(fr.aesKey)) add(`fieldRules.${index}.aesKey`, 'fields', `${label}: the AES-256 key must be exactly 64 hexadecimal characters.`);
    } else if (fr.aesKey.trim() && !isAES256Key(fr.aesKey)) {
      add(`fieldRules.${index}.aesKey`, 'fields', `${label}: the AES-256 key must be exactly 64 hexadecimal characters.`);
    }
  });
  if (rule.responseDecryptAes.trim() && !isAES256Key(rule.responseDecryptAes)) {
    add('responseDecryptAes', 'fields', 'Response decryption key must be exactly 64 hexadecimal characters.');
  }
  rule.responseFieldRules.forEach((rfr, index) => {
    if (!rfr.field.trim()) add(`responseFieldRules.${index}.field`, 'fields', `Response field ${index + 1}: field path is required.`);
    if (!isAES256Key(rfr.aesKey)) add(`responseFieldRules.${index}.aesKey`, 'fields', `Response field ${rfr.field.trim() || index + 1}: the AES-256 key must be exactly 64 hexadecimal characters.`);
  });
}

/** Validation of one rule path (editor dialog and save). */
export function validatePathRule(rule: PathRuleDraft): PathRuleIssue[] {
  const issues: PathRuleIssue[] = [];
  const add: AddPathIssue = (path, tab, message) => {
    if (message) issues.push({ path, tab, message });
  };
  pathTextIssues(rule, add);
  pathInspectionIssues(rule, add);
  pathSensitivityIssues(rule, add);
  pathAccessIssues(rule, add);
  pathLimitIssues(rule, add);
  pathLoginIssues(rule, add);
  pathFieldIssues(rule, add);
  return issues;
}
