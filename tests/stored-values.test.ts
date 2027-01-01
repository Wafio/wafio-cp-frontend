// A value the policy holds already is a note and holds up no save; the same value typed now is an error.
import './support/runes';
import { describe, expect, test } from 'bun:test';
import { WafPolicyForm } from '../src/lib/components/waf-policy/waf-policy-form.svelte';

const load = (rules: Record<string, unknown> = {}) => WafPolicyForm.fromRules(rules, { includeWebSocket: true });

describe('stored values the form would refuse today', () => {
  const stored = {
    ssrf: { ssrf_blocklist: ['10.0.0.0/8'] },
    bot_protection: { enabled: true, ja4_blocklist: ['not-a-fingerprint'], mode: 'score', base_score: 0, score_threshold: 100 },
    websocket: { enabled: true, limits: { max_messages_per_min: 20_000_000 } }
  };

  test('are noted, and another change can be saved', () => {
    const form = load(stored);
    expect(form.issues).toEqual([]);
    expect(form.note('ssrf.list')).toContain('Note: SSRF blocklist: "10.0.0.0/8"');
    expect(form.note('bot.ja4Blocklist')).toContain('not-a-fingerprint');
    expect(form.note('bot.baseScore')).toContain('Old bot score');
    expect(form.note('websocket.maxMessagesPerMin')).toContain('Messages per minute');
    form.draft.ssrf.list += '\nvault.internal';
    expect(form.issues).toEqual([]);
  });

  test('typed now, each one is an error', () => {
    const form = load(stored);
    form.draft.ssrf.list += '\n192.168.0.0/16';
    form.draft.bot.ja4Blocklist += '\nalso-wrong';
    form.draft.websocket.maxMessagesPerMin = 30_000_000;
    expect(form.issues.map((issue) => issue.path).sort()).toEqual(['bot.ja4Blocklist', 'ssrf.list', 'websocket.maxMessagesPerMin']);
    expect(form.error('ssrf.list')).toContain('192.168.0.0/16');
  });
});

describe('SSRF entries that match nothing', () => {
  const typed = (entry: string) => {
    const form = load();
    form.draft.ssrf.list = entry;
    return form.error('ssrf.list');
  };

  test('a wildcard, a port and a user name are refused', () => {
    expect(typed('*.example.com')).toContain('write .example.com instead');
    for (const entry of ['vault.example.com:8200', 'user@host.example', 'api-*.example.com']) expect(typed(entry)).toContain(entry);
  });

  test('names, suffixes and addresses pass', () => {
    for (const entry of ['vault.example.com', '.internal.example', '10.0.0.1', 'fd00::1']) expect(typed(entry)).toBeUndefined();
  });
});
