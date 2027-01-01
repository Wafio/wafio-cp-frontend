// What the bot Score mode text says it does.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import { renderComponent } from './support/ssr';

// The UI barrel pulls in PageHeader, which reads `dev` from SvelteKit.
Bun.plugin({
  name: 'app-environment-stub',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { WafPolicyForm } = await import('../src/lib/components/waf-policy/waf-policy-form.svelte');
const { default: BotSection } = await import('../src/lib/components/waf-policy/BotSection.svelte');

const text = (html: string) => html.replace(/<!--.*?-->/g, '').replace(/<[^>]+>/g, ' ').replace(/&#39;|&apos;/g, "'").replace(/\s+/g, ' ');

describe('bot protection score mode', () => {
  test('the Score mode text says what a bot score does', async () => {
    const t = text(await renderComponent(BotSection, { form: WafPolicyForm.fromRules({ bot_protection: { enabled: true, mode: 'score' } }) } as never));
    expect(t).not.toContain('Add to score');
    expect(t).toContain('A detected bot whose old score reaches the threshold is refused when its request has a weak detection, was not fully scanned or is a multipart upload.');
    expect(t).toContain('It is not the score of the Bad bots card.');
    expect(t).not.toContain('block score');
    expect(t).not.toContain('changes only the score recorded');
  });

  test('Score mode shows its own threshold field with a hint, the other modes do not', async () => {
    const shown = text(await renderComponent(BotSection, { form: WafPolicyForm.fromRules({ bot_protection: { enabled: true, mode: 'score', score_threshold: 180 } }) } as never));
    expect(shown).toContain('Score threshold');
    expect(shown).toContain('The old bot score that refuses such a request.');
    const html = await renderComponent(BotSection, { form: WafPolicyForm.fromRules({ bot_protection: { enabled: true, mode: 'score', score_threshold: 180 } }) } as never);
    expect(html).toMatch(/<input[^>]*value="180"/);
    for (const mode of ['log', 'block']) {
      const other = text(await renderComponent(BotSection, { form: WafPolicyForm.fromRules({ bot_protection: { enabled: true, mode } }) } as never));
      expect(other).not.toContain('Score threshold');
      // Offered only to a policy that has it.
      expect(other).not.toContain('Score (old)');
    }
  });
});

describe('Fingerprint lists', () => {
  test('say beside them which application setting lets a client name its own fingerprint', async () => {
    const shown = text(await renderComponent(BotSection, { form: WafPolicyForm.fromRules({ bot_protection: { enabled: true } }) } as never));
    expect(shown).toContain('While an application has Read JA4 and JA3 headers from any client on');
  });
});

describe('Checks a stored policy has no value for', () => {
  const NOTE = 'this policy was saved without a value for them';
  const checks = ['header_checks', 'client_hints_check', 'browser_impersonation_check'];

  test('show as off, as the agent reads them, and a save leaves them out', async () => {
    const stored = { bot_protection: { enabled: true, mode: 'block' } };
    const form = WafPolicyForm.fromRules(stored);
    expect([form.draft.bot.headerChecks, form.draft.bot.clientHints, form.draft.bot.browserImpersonation]).toEqual([false, false, false]);
    expect(text(await renderComponent(BotSection, { form } as never))).toContain(NOTE);
    for (const key of checks) expect((form.toRules() as Record<string, any>).bot_protection).not.toHaveProperty(key);
  });

  test('are written when they are turned on, and the note goes', async () => {
    const form = WafPolicyForm.fromRules({ bot_protection: { enabled: true, mode: 'block' } });
    form.draft.bot.headerChecks = true;
    form.draft.bot.clientHints = true;
    form.draft.bot.browserImpersonation = true;
    expect((form.toRules() as Record<string, any>).bot_protection).toMatchObject({ header_checks: true, client_hints_check: true, browser_impersonation_check: true });
    expect(text(await renderComponent(BotSection, { form } as never))).not.toContain(NOTE);
  });

  test('a value of the policy is shown without the note', async () => {
    const on = { header_checks: true, client_hints_check: true, browser_impersonation_check: true };
    const form = WafPolicyForm.fromRules({ bot_protection: { enabled: true, mode: 'block', ...on } });
    expect(form.draft.bot.headerChecks && form.draft.bot.clientHints && form.draft.bot.browserImpersonation).toBe(true);
    expect(text(await renderComponent(BotSection, { form } as never))).not.toContain(NOTE);
    expect((form.toRules() as Record<string, any>).bot_protection).toMatchObject(on);
  });
});
