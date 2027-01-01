/**
 * Good bots (bot_protection.good_bots): the programs a policy lets through the bot score, the challenge and, where
 * chosen, the rate limits. The checks follow the save check of the control plane, whose answer is final.
 */
import { ipToBytes, isIP, parseCIDR } from '../../validation';
import type { GoodBotDraft, Json } from './draft';
import { joinLines, obj, splitLines, str, stringList } from './helpers';

export const MAX_GOOD_BOTS = 100;
export const MAX_GOOD_BOT_CIDRS = 100;
/** A shorter header value never matches. */
export const MIN_SECRET_CHARS = 16;

const SKIP_LABELS: Record<string, string> = { score: 'Bot score', challenge: 'Challenge', rate_limits: 'Rate limits' };
const KNOWN_SKIPS = Object.keys(SKIP_LABELS);

/** The skips in one order, so switching one off and on is no change; values this editor does not know stay at the end. */
export function orderSkips(skip: readonly string[]): string[] {
  return [...KNOWN_SKIPS.filter((value) => skip.includes(value)), ...skip.filter((value) => !KNOWN_SKIPS.includes(value))];
}

export function goodBotFromRaw(raw: Json): GoodBotDraft {
  const header = obj(raw.header);
  return {
    raw,
    id: str(raw.id),
    name: str(raw.name),
    known: str(raw.known),
    userAgent: str(raw.user_agent),
    cidrs: joinLines(raw.cidrs),
    headerName: str(header.name),
    headerSha256: str(header.sha256),
    skip: orderSkips(stringList(raw.skip)),
    skipPageLimits: raw.skip_page_limits === true
  };
}

export function goodBotToJson(bot: GoodBotDraft): Json {
  const raw = bot.raw ?? {};
  const cidrs = splitLines(bot.cidrs);
  return {
    ...raw,
    id: bot.id,
    name: bot.name,
    known: bot.known || undefined,
    user_agent: bot.userAgent || undefined,
    cidrs: cidrs.length ? cidrs : undefined,
    header: bot.headerName || bot.headerSha256 ? { ...obj(raw.header), name: bot.headerName, sha256: bot.headerSha256 } : undefined,
    skip: bot.skip,
    skip_page_limits: bot.skipPageLimits || undefined
  };
}

function newEntry(id: string): GoodBotDraft {
  return { raw: null, id, name: '', known: '', userAgent: '', cidrs: '', headerName: '', headerSha256: '', skip: ['score', 'challenge'], skipPageLimits: false };
}

/** crypto.randomUUID is missing on a dashboard served over plain HTTP; getRandomValues is not. */
export function randomHex(bytes: number): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function newGoodBot(): GoodBotDraft {
  return newEntry(randomHex(8));
}

/** An entry of the ready list, under its own id unless another entry holds it. */
export function knownGoodBot(known: { id: string; name: string }, existing: readonly GoodBotDraft[]): GoodBotDraft {
  const id = existing.some((bot) => bot.id === known.id) ? randomHex(8) : known.id;
  return { ...newEntry(id), name: known.name, known: known.id };
}

/** An entry anybody can be: no published list, address range or secret. */
export function isNameOnly(bot: GoodBotDraft): boolean {
  return !bot.known && splitLines(bot.cidrs).length === 0 && !bot.headerName && !bot.headerSha256;
}

export function goodBotProof(bot: GoodBotDraft): string {
  if (bot.known) return 'Published addresses';
  const parts: string[] = [];
  const ranges = splitLines(bot.cidrs).length;
  if (ranges) parts.push(`${ranges} address ${ranges === 1 ? 'range' : 'ranges'}`);
  if (bot.headerName) parts.push(`secret header ${bot.headerName}`);
  if (bot.userAgent) parts.push(`User-Agent holds "${bot.userAgent}"`);
  const text = parts.join(', ');
  return isNameOnly(bot) ? `Name only: ${text}` : text.charAt(0).toUpperCase() + text.slice(1);
}

export function goodBotSkips(bot: GoodBotDraft): string[] {
  const list = bot.skip.map((value) => SKIP_LABELS[value] ?? value);
  if (isNameOnly(bot) && bot.skip.includes('score')) list[list.indexOf(SKIP_LABELS.score)] = 'Bot score (identity and headers only)';
  if (bot.skipPageLimits) list.push('Page limits');
  return list;
}

/** Why a secret cannot be used, or null. It is sent as a header value, so it is visible ASCII. */
export function secretProblem(secret: string): string | null {
  const value = secret.trim();
  if (value.length < MIN_SECRET_CHARS) return `The secret needs at least ${MIN_SECRET_CHARS} characters.`;
  return /^[\x20-\x7e]+$/.test(value) ? null : 'The secret may only hold letters, digits, punctuation and spaces (ASCII).';
}

export type GoodBotField = 'name' | 'userAgent' | 'cidrs' | 'headerName' | 'secret' | 'skip' | 'entry';
export interface GoodBotIssue { field: GoodBotField; message: string }

const HEADER_NAME = /^[A-Za-z0-9_-]{1,64}$/;
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const bytes = (text: string) => new TextEncoder().encode(text).length;
/** An address, or a range no wider than /8 of IPv4 or /16 of IPv6. IPv4 written as ::ffff: is IPv4. */
function isRange(entry: string): boolean {
  if (isIP(entry)) return true;
  const range = parseCIDR(entry);
  if (!range) return false;
  if (range.version === 4) return range.prefix >= 8;
  const bytes = ipToBytes(range.address) ?? [];
  const mapped = bytes.slice(0, 10).every((byte) => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  return range.prefix >= (mapped ? 96 + 8 : 16);
}

/** What current browsers send, as the control plane lists it: a name alone that is part of one would be every visitor. */
export const BROWSER_USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0',
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36 EdgA/143.0.0.0',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0',
  'Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0',
  'Mozilla/5.0 (Android 16; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Safari/605.1.15',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0.0.0 Mobile/15E148 Safari/604.1'
];

// The control plane's IsSecretFieldName: the names whose values stored decisions hide.
const SECRET_NAMES = new Set(['key', 'x-key', 'sig', 'x-sig', 'auth', 'x-auth', 'ticket', 'code']);
const SECRET_WORDS = new Set(['pass', 'newpass', 'oldpass', 'loginpass', 'sandi', 'pwd', 'pw', 'sid', 'otp', 'totp', 'pin', 'cvv', 'cvc', 'ssn']);
const SECRET_PARTS = (
  'token secret password passwd passphrase passwort passkey userpass motdepasse katasandi apikey accesskey privatekey clientkey ' +
  'licensekey masterkey signingkey encryptionkey subscriptionkey functionskey authkey signature hmac credential session sessid csrf ' +
  'xsrf authorization jwt bearer passcode authcode samlresponse samlrequest cardnumber creditcard ccnum'
).split(' ');

export function isSecretFieldName(name: string): boolean {
  // A capital after a small letter or a digit starts a word ("newPass").
  const words = name.trim().replace(/([a-z0-9])(?=[A-Z])/g, '$1-').toLowerCase().replace(/[_. [\]]/g, '-').replace(/^-+|-+$/g, '');
  const compact = words.replaceAll('-', '');
  return (
    SECRET_NAMES.has(words) ||
    words.split('-').some((word) => SECRET_WORDS.has(word.replace(/\d+$/, ''))) ||
    SECRET_PARTS.some((part) => compact.includes(part))
  );
}

export function goodBotIssues(bot: GoodBotDraft): GoodBotIssue[] {
  const issues: GoodBotIssue[] = [];
  const add = (field: GoodBotField, message: string) => issues.push({ field, message });
  if (!bot.name.trim() || [...bot.name].length > 100 || CONTROL.test(bot.name)) add('name', 'The name needs 1 to 100 characters.');
  const ranges = splitLines(bot.cidrs);
  const header = Boolean(bot.headerName || bot.headerSha256);
  if (bot.known) {
    if (bot.userAgent || ranges.length || header) add('entry', 'A ready list entry takes no User-Agent, address ranges or secret header.');
  } else if (!bot.userAgent && !ranges.length && !header) {
    add('entry', 'Add address ranges, a secret header or User-Agent text.');
  }
  if (bot.userAgent) {
    if (bytes(bot.userAgent.trim()) < 3 || bytes(bot.userAgent) > 200 || CONTROL.test(bot.userAgent)) {
      add('userAgent', 'The User-Agent text needs 3 to 200 bytes.');
    } else if (bot.userAgent !== bot.userAgent.trim()) {
      add('userAgent', 'Remove the spaces at the start or end of the text.');
    } else if (isNameOnly(bot) && BROWSER_USER_AGENTS.some((browser) => browser.toLowerCase().includes(bot.userAgent.toLowerCase()))) {
      add('userAgent', "Ordinary browsers send this text, so it would switch the protection off for everybody. Use the program's own name.");
    }
  }
  if (ranges.length > MAX_GOOD_BOT_CIDRS) add('cidrs', `At most ${MAX_GOOD_BOT_CIDRS} address ranges are allowed (${ranges.length} entered).`);
  const bad = ranges.find((entry) => !isRange(entry));
  if (bad !== undefined) add('cidrs', `"${bad}" is not an IP address or a CIDR range of at most /8 (IPv4) or /16 (IPv6) width, such as 198.51.100.0/24.`);
  if (header) {
    // Whether events hide the name is the editor's check, of a new or changed name only.
    if (!HEADER_NAME.test(bot.headerName)) add('headerName', 'Use 1 to 64 letters, digits, - and _.');
    if (!/^[0-9a-f]{64}$/.test(bot.headerSha256)) add('secret', 'Set a secret for the header.');
  }
  if (!bot.skip.length) add('skip', 'Choose at least one thing it skips.');
  if (bot.skip.includes('rate_limits') && isNameOnly(bot)) add('skip', 'Anybody can send a name, so a name alone cannot skip the rate limits.');
  if (bot.skipPageLimits && !(isNameOnly(bot) && bot.skip.includes('score'))) {
    add('skip', 'Page limits can be skipped only by a name alone that also skips the bot score.');
  }
  return issues;
}

// SHA-256 (FIPS 180-4). crypto.subtle is missing on a dashboard served over plain HTTP.
const K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
  0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
  0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
  0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
  0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

export function sha256Hex(text: string): string {
  const data = new TextEncoder().encode(text);
  const block = new Uint8Array(Math.ceil((data.length + 9) / 64) * 64);
  block.set(data);
  block[data.length] = 0x80;
  const view = new DataView(block.buffer);
  view.setUint32(block.length - 8, Math.floor(data.length / 0x20000000));
  view.setUint32(block.length - 4, (data.length * 8) >>> 0);
  const h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let start = 0; start < block.length; start += 64) {
    for (let i = 0; i < 64; i++) {
      if (i < 16) w[i] = view.getUint32(start + i * 4);
      else {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
      }
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      [hh, g, f, e, d, c, b, a] = [g, f, e, (d + t1) | 0, c, b, a, (t1 + t2) | 0];
    }
    [a, b, c, d, e, f, g, hh].forEach((value, i) => (h[i] = (h[i] + value) | 0));
  }
  return h.map((value) => (value >>> 0).toString(16).padStart(8, '0')).join('');
}
