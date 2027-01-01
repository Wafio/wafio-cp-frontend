// What the policy editor shows: the engine table, the inspection switches, and no scores and no wording of the removed
// rule engine, detection level or confidence, also for a v1 document.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import { v1Rules } from './support/waf-policy-fixtures';
import { renderComponent } from './support/ssr';
import { newPathRule } from '../src/lib/components/waf-policy/model';

// The UI barrel pulls in PageHeader, which reads `dev` from SvelteKit.
Bun.plugin({
  name: 'app-environment-stub',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { WafPolicyForm } = await import('../src/lib/components/waf-policy/waf-policy-form.svelte');
const { default: InspectionOptions } = await import('../src/lib/components/waf-policy/InspectionOptions.svelte');
const { default: EngineTable } = await import('../src/lib/components/waf-policy/EngineTable.svelte');
const { default: ProtectionSection } = await import('../src/lib/components/waf-policy/ProtectionSection.svelte');
const { default: RateLimitSection } = await import('../src/lib/components/waf-policy/RateLimitSection.svelte');
const { default: PathRuleEditor } = await import('../src/lib/components/waf-policy/PathRuleEditor.svelte');

const OLD_WORDS = /crs|coraza|rule.?set|rule-based|detection level|confidence|paranoia|semantic.only/i;

describe('inspection options', () => {
  test('a v1 document shows the two inspection switches, and no score, engine or category table', async () => {
    const form = WafPolicyForm.fromRules(v1Rules());
    const html = await renderComponent(InspectionOptions, { form } as never);
    expect(html).toContain('Inspection off');
    expect(html).toContain('Scan all request headers');
    expect(html).toContain('role="switch"');
    expect(html).not.toContain('Decision score');
    expect(html).not.toContain('Category scores');
    expect(html).not.toContain('Detection engines');
    expect(html).not.toMatch(OLD_WORDS);
  });

  test('the switch follows the stored flags', async () => {
    const off = await renderComponent(EngineTable, { form: WafPolicyForm.fromRules({ semantic_policies: { inspection_off: true } }) } as never);
    expect(off).toContain('Inspection is off, so these choices have no effect until it is on again.');
    // A version 1 document: disable_semantic alone, or the pair, is off too.
    for (const flags of [{ disable_semantic: true }, { disable_semantic: true, disable_rule_based: true }]) {
      const v1 = await renderComponent(EngineTable, { form: WafPolicyForm.fromRules({ semantic_policies: flags }) } as never);
      expect(v1).toContain('Inspection is off, so these choices have no effect');
    }
    const loneRuleFlag = await renderComponent(EngineTable, { form: WafPolicyForm.fromRules({ semantic_policies: { disable_rule_based: true } }) } as never);
    expect(loneRuleFlag).not.toContain('Inspection is off');
    const scan = await renderComponent(InspectionOptions, { form: WafPolicyForm.fromRules({ semantic_policies: { inspection_off: true } }) } as never);
    expect(scan).toMatch(/<button[^>]*id="wp-engines-scanAllHeaders"[^>]*disabled/);
  });
});

describe('protection section', () => {
  test('inspection off shows a warning that requests are not checked, and the section has no detection level', async () => {
    const off = WafPolicyForm.fromRules({ semantic_policies: { inspection_off: true } });
    const html = await renderComponent(ProtectionSection, { form: off } as never);
    expect(html).toContain('Inspection is off: requests to this project are not checked for attacks.');
    expect(html).not.toMatch(OLD_WORDS);
    const on = await renderComponent(ProtectionSection, { form: WafPolicyForm.fromRules(v1Rules()) } as never);
    expect(on).not.toContain('Inspection is off');
    expect(on).not.toMatch(OLD_WORDS);
    expect(on).toContain('Enforcement');
  });

  test('the warning names the application on an application policy', async () => {
    const form = WafPolicyForm.fromRules({ semantic_policies: { inspection_off: true } });
    form.engineScope = 'app';
    expect(await renderComponent(ProtectionSection, { form } as never)).toContain('requests to this application are not checked');
  });
});

describe('path rule editor', () => {
  const render = (rule = newPathRule()) =>
    renderComponent(PathRuleEditor, { open: true, rule: { ...rule, path: '/api/editor' }, policy: WafPolicyForm.fromRules({}).draft, onapply: () => {}, onclose: () => {} } as never);

  // Only the first tab renders on the server; the Inspection and Engine sensitivity tabs open on the client.
  test('the editor opens on the path tab without wording of the removed rule engine', async () => {
    const html = await render();
    expect(html).toContain('Rule path settings');
    expect(html).toContain('Inspection');
    expect(html).not.toMatch(OLD_WORDS);
  });
});

describe('block policy target', () => {
  const WARNING = 'Test attacks from an address you do not use to manage the server: a blocked address loses SSH until the block ends.';
  const render = (blockPolicy: Record<string, unknown>) =>
    renderComponent(RateLimitSection, { form: WafPolicyForm.fromRules({ block_policy: blockPolicy }) } as never);

  test('both choices are shown, waf is picked for a policy without a target, and there is no warning', async () => {
    const html = await render({ enabled: true });
    expect(html).toContain('Where the block applies');
    expect(html).toContain('WAFio only');
    expect(html).toContain('WAFio and the server firewall');
    expect(html).toContain('The client gets 403 from WAFio on this application until the block ends.');
    expect(html).toContain('SSH included, is untouched.');
    expect(html).toContain('Needs the host agent on the same server, and acts only for applications in Block mode.');
    expect(html).toContain('only the WAFio block applies.');
    expect(html.match(/type="radio" name="wp-block-target"/g)).toHaveLength(2);
    expect(html).toMatch(/<input type="radio" name="wp-block-target" value="waf" checked/);
    expect(html).not.toContain(WARNING);
  });

  test('kernel shows the warning', async () => {
    const html = await render({ enabled: true, target: 'kernel' });
    expect(html).toMatch(/<input type="radio" name="wp-block-target" value="kernel" checked/);
    expect(html).toContain(WARNING);
  });

  test('the choice is disabled while repeat-offender blocking is off', async () => {
    expect(await render({ enabled: false })).toMatch(/<fieldset[^>]*disabled[^>]*>\s*<legend[^>]*>Where the block applies/);
    expect(await render({ enabled: true })).not.toMatch(/<fieldset[^>]*disabled[^>]*>\s*<legend[^>]*>Where the block applies/);
  });
});

describe('counting on rate limits', () => {
  const IPV6 = 'An IPv6 client can change its address inside its /64 network and start a new count.';
  const NEVER = 'Without a counting period, an address that is refused now and then is blocked in the end.';
  const render = (rules: Record<string, unknown>) => renderComponent(RateLimitSection, { form: WafPolicyForm.fromRules(rules) } as never);
  const count = (html: string, part: string) => html.split(part).length - 1;

  test('each enabled limit that counts IPv6 addresses one by one warns', async () => {
    expect(count(await render({ block_policy: { enabled: true }, l7_flood: { enabled: true } }), IPV6)).toBe(2);
    expect(count(await render({ block_policy: { enabled: true, ipv6_network: true }, l7_flood: { enabled: true, ipv6_network: true } }), IPV6)).toBe(0);
    expect(count(await render({ block_policy: { enabled: false }, l7_flood: { enabled: false } }), IPV6)).toBe(0);
  });

  test('a block without a counting period shows Never and warns', async () => {
    const html = await render({ block_policy: { enabled: true } });
    expect(html).toContain('Start the count again after');
    expect(html).toContain('placeholder="Never"');
    expect(html).toContain(NEVER);
    expect(await render({ block_policy: { enabled: true, count_window_sec: 86400 } })).not.toContain(NEVER);
    expect(await render({ block_policy: { enabled: false } })).not.toContain(NEVER);
  });
});

describe('client key', () => {
  const FALLBACK = 'When no part of the key has a value, WAF agent 2.4.0 and later uses the client address.';
  const NOTE = 'request_id is never filled.';
  const render = (rules: Record<string, unknown>) => renderComponent(RateLimitSection, { form: WafPolicyForm.fromRules(rules) } as never);

  test('each key field says what counts when the key has no value', async () => {
    const html = await render({ block_policy: { key_fields: ['header:X-Api-Key'] } });
    expect(html.split(FALLBACK)).toHaveLength(3);
  });

  test('request_id is not offered', async () => {
    const html = await render({});
    expect(html).toContain('Comma-separated: remote_addr, user_agent, host, or header:Header-Name.');
    expect(html).not.toContain('request_id');
  });

  test('a stored request_id is shown, with what counts instead under its own field only', async () => {
    const html = await render({ block_policy: { key_fields: ['request_id'] } });
    expect(html).toContain('value="request_id"');
    expect(html.split(NOTE)).toHaveLength(2);
    const both = await render({ block_policy: { key_fields: ['request_id'] }, l7_flood: { enabled: true, key_fields: ['user_agent', 'request_id'] } });
    expect(both.split(NOTE)).toHaveLength(3);
  });
});
