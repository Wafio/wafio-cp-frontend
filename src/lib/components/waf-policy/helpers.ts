import type { Json, NumInput } from './draft';
import type { SemanticKey, StoredEngineAction } from './engines';

export const storedAction = (value: unknown): StoredEngineAction | undefined => (value === 'block' || value === 'log' ? value : undefined);

export function obj(value: unknown): Json {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : {};
}

export function str(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

export function num(value: unknown, fallback: NumInput): NumInput {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

/** A number above 0, else null: the agent reads an absent value and a 0 of these fields the same way. */
export const positive = (value: unknown): number | null => (typeof value === 'number' && value > 0 ? value : null);

export function oneOf<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
}

/** The engines that never read a base score: a stored 0 under them means nothing. */
export const UNSCORED_ENGINES: readonly SemanticKey[] = ['header_injection', 'open_redirect', 'prompt_injection', 'anomaly'];

/**
 * Whether a stored engine entry is off: `disabled`, or a base score of 0 from a document of version 1 (the control
 * plane rewrites it to `disabled` the same way). Any other base score means nothing now.
 */
export function entryIsOff(entry: Json, key: SemanticKey): boolean {
  return entry.disabled === true || (entry.base_score === 0 && !UNSCORED_ENGINES.includes(key));
}

export function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

/** One entry per line for a textarea. */
export function joinLines(value: unknown): string {
  return stringList(value).join('\n');
}

/**
 * Textarea → list. Newline separated; `commas` also splits on commas (IP and
 * country lists), `comments` drops lines starting with "#", `lower`
 * lowercases (fingerprints, hashes). Duplicates are kept: the form writes
 * back exactly what the operator entered.
 */
export function splitLines(text: string, opts: { commas?: boolean; comments?: boolean; lower?: boolean } = {}): string[] {
  const out: string[] = [];
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || (opts.comments && trimmed.startsWith('#'))) continue;
    for (const part of opts.commas ? trimmed.split(',') : [trimmed]) {
      const entry = part.trim();
      if (entry) out.push(opts.lower ? entry.toLowerCase() : entry);
    }
  }
  return out;
}

export function listOrUndefined(values: string[]): string[] | undefined {
  return values.length ? values : undefined;
}

/** Number to write for a numeric input (empty inputs fall back). */
export function n(value: NumInput, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

// request_body_limit uses the agent's K/M/G strings.
/** Parses request_body_limit the way the engine does ("5M", "512K", 1048576). */
export function parseEngineByteSize(value: unknown): number | null {
  if (typeof value === 'number') return Number.isSafeInteger(value) && value > 0 ? value : null;
  if (typeof value !== 'string') return null;
  const match = /^\s*(\d+)\s*([KMG])?\s*$/i.exec(value);
  if (!match) return null;
  const units: Record<string, number> = { '': 1, K: 1024, M: 1024 ** 2, G: 1024 ** 3 };
  const bytes = Number(match[1]) * units[(match[2] ?? '').toUpperCase()];
  return Number.isSafeInteger(bytes) && bytes > 0 ? bytes : null;
}

/** Bytes → the shortest exact engine string ("5M", "512K", "1000"). */
export function formatEngineByteSize(bytes: number): string {
  for (const [unit, size] of [['G', 1024 ** 3], ['M', 1024 ** 2], ['K', 1024]] as const) {
    if (bytes >= size && bytes % size === 0) return `${bytes / size}${unit}`;
  }
  return String(bytes);
}

export function withoutKeys(source: Json, keys: readonly string[]): Json {
  const out: Json = {};
  for (const [key, value] of Object.entries(source)) if (!keys.includes(key)) out[key] = value;
  return out;
}

/**
 * The policy with its `action` set, or without the key when there is none. A policy that is merged over a stored one
 * (`replaces`) gets `undefined` where the stored one had an action, so that mergeWafRules clears it; JSON serialization
 * then omits it.
 */
export function withEngineAction<T extends Record<string, unknown>>(policy: T, action: StoredEngineAction | undefined, replaces = false): T & { action?: StoredEngineAction } {
  const out: T & { action?: StoredEngineAction } = { ...policy };
  if (action) out.action = action;
  else if (replaces) out.action = undefined;
  else delete out.action;
  return out;
}
