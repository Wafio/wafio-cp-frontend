// The policy editor shows for a key the stored policy lacks what the WAF agent does without it, and has no field that the
// table of these keys leaves out. The table is shared: tests/fixtures/backend/SOURCE.
import './support/runes';
import { describe, expect, test } from 'bun:test';
import table from './fixtures/backend/policy-absent-keys.json';
import { SEMANTIC_ENGINES, draftFromRules, rulesFromDraft, toJsonValue, type Json, type PolicyDraft } from '../src/lib/components/waf-policy/model';
import { fullRules } from './support/waf-policy-fixtures';

const absentMeans = table.absent_means as Record<string, unknown>;

function documentWith(path: string, value?: unknown): Json {
  const keys = path.split('.');
  const doc: Json = {};
  let at = doc;
  for (const key of keys.slice(0, -1)) at = (at[key] = {}) as Json;
  if (value !== undefined) at[keys[keys.length - 1]] = value;
  return doc;
}

/** Every path of a value that is not an object. */
function leaves(value: unknown, prefix = ''): Map<string, string> {
  const out = new Map<string, string>();
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    for (const [key, member] of Object.entries(value)) for (const [path, leaf] of leaves(member, prefix ? `${prefix}.${key}` : key)) out.set(path, leaf);
  } else if (value !== undefined) out.set(prefix, JSON.stringify(value));
  return out;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

describe('a key the stored policy lacks', () => {
  for (const [key, value] of Object.entries(absentMeans)) {
    test(`${key} shows as ${JSON.stringify(value)}`, () => {
      const absent = toJsonValue(draftFromRules(documentWith(key)));
      const named = toJsonValue(draftFromRules(documentWith(key, value)));
      expect(withoutSpelling(absent)).toEqual(withoutSpelling(named));
      expect(withoutSpelling(toJsonValue(draftFromRules({})))).toEqual(withoutSpelling(absent));
    });
  }
});

/** A named `action: "block"` is kept as written and shows as the absent one does; no limit per address is null or 0. */
function withoutSpelling(draft: PolicyDraft): PolicyDraft {
  for (const engine of Object.values(draft.semantic)) if (engine.action === 'block') delete engine.action;
  draft.flood.maxPerAddress ||= null;
  return draft;
}

/** Every value of the draft that is not a list of entries of its own, changed one by one. */
function changes(draft: PolicyDraft): [string, PolicyDraft][] {
  const out: [string, PolicyDraft][] = [];
  const walk = (value: unknown, path: string[]) => {
    if (Array.isArray(value)) return;
    if (value && typeof value === 'object') return Object.entries(value).forEach(([key, member]) => walk(member, [...path, key]));
    const next = structuredClone(draft);
    let at = next as unknown as Json;
    for (const key of path.slice(0, -1)) at = at[key] as Json;
    const other = { mode: 'log', type: 'turnstile', trigger: 'on_bot_detect', onIncomplete: 'allow', target: 'waf', action: 'block', pageStatus: 200 } as Json;
    const name = path[path.length - 1];
    at[name] = typeof value === 'boolean' ? !value : name in other && at[name] !== other[name] ? other[name]
      : path[1] === 'formats' ? (value === 'xml' ? 'json' : 'xml') : typeof value === 'number' || value === null ? (value ?? 6) + 1 : 'changed.example';
    out.push([path.join('.'), next]);
  };
  walk(draft, []);
  return out;
}

describe('the table of absent keys', () => {
  const stored = fullRules();
  const draft = draftFromRules(stored);
  const before = leaves(toJsonValue(rulesFromDraft(draft, stored, { includeWebSocket: true })));
  // These engines have a switch and no evidence values, so the editor shows none to change.
  const switches = new Set(SEMANTIC_ENGINES.filter((meta) => meta.switchOnly).flatMap((meta) => [`semantic.${meta.key}.block`, `semantic.${meta.key}.soft`]));

  for (const [path, next] of changes(draft)) {
    if (switches.has(path)) continue;
    test(`names the key that ${path} is saved as`, () => {
      const after = leaves(toJsonValue(rulesFromDraft(next, stored, { includeWebSocket: true })));
      const changed = [...new Set([...before.keys(), ...after.keys()])].filter((key) => !same(before.get(key), after.get(key)));
      expect(changed.length).toBeGreaterThan(0);
      for (const key of changed) expect(key in absentMeans || key in table.no_default ? key : `${key} is not in the table`).toBe(key);
    });
  }
});
