// What the settings say about their own limits, as the server renders them.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import { emptyRouteForm } from '../src/lib/components/apps/route-model';
import { emptyConditionRow } from '../src/lib/components/rules/registry';
import { renderComponent } from './support/ssr';

// The UI barrel pulls in PageHeader, which reads `dev` from SvelteKit.
Bun.plugin({
  name: 'app-environment-stub',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { WafPolicyForm } = await import('../src/lib/components/waf-policy/waf-policy-form.svelte');
const { default: AppRouteForm } = await import('../src/lib/components/apps/AppRouteForm.svelte');
const { default: ConditionRow } = await import('../src/lib/components/rules/ConditionRow.svelte');
const { default: RateLimitSection } = await import('../src/lib/components/waf-policy/RateLimitSection.svelte');
const { default: WebSocketSection } = await import('../src/lib/components/waf-policy/WebSocketSection.svelte');
const { default: AccessSection } = await import('../src/lib/components/waf-policy/AccessSection.svelte');

test('the application form names the header that counts, the block page choice and what max connections leaves out', async () => {
  const html = await renderComponent(AppRouteForm, { initial: emptyRouteForm(), onsubmit: async () => null } as never);
  expect(html).toContain('When both headers arrive, X-Forwarded-For counts');
  expect(html).toContain('WebSocket connections are not counted');
  expect(html).toMatch(/Show detection details<\/label>/);
  expect(html).toContain('still says Potential Threat Detected');
});

test('access control says which address the lists and countries are read from', async () => {
  const html = await renderComponent(AccessSection, { form: WafPolicyForm.fromRules({}) } as never);
  expect(html).toContain('the one a trusted proxy names');
  expect(html).not.toContain('never from X-Forwarded-For');
});

test('rate limits say which blocks count and what a new User-Agent does', async () => {
  const html = await renderComponent(RateLimitSection, { form: WafPolicyForm.fromRules({}) } as never);
  expect(html).toContain('blocked by a detection engine, a script rule or bot protection set to Block');
  expect(html).toContain('a client that changes its User-Agent counts as a new client');
});

test('the WebSocket limits have a field for open connections', async () => {
  const html = await renderComponent(WebSocketSection, { form: WafPolicyForm.fromRules({}) } as never);
  expect(html).toContain('A new handshake over the limit gets 503.');
});

describe('wildcard condition', () => {
  const draw = (operator: string) =>
    renderComponent(ConditionRow, { cond: { ...emptyConditionRow(), operator }, rowId: '1', onremove: () => {} } as never);

  test('says that * stops at /', async () => {
    expect(await draw('wildcard')).toContain('/admin/* does not cover /admin/x/y');
    expect(await draw('contains')).not.toContain('/admin/x/y');
  });
});

describe('a setting that does nothing says so', () => {
  test('a regex condition is case-sensitive, and the button cannot say otherwise', async () => {
    const draw = (operator: string) => renderComponent(ConditionRow, { cond: { ...emptyConditionRow(), operator }, rowId: '1', onremove: () => {} } as never);
    const regex = await draw('matches');
    expect(regex).toContain('Start it with (?i) to ignore case.');
    expect(regex).toMatch(/<button[^>]*disabled[^>]*aria-pressed="true"[^>]*case-sensitive/);
    expect(await draw('equals')).not.toContain('(?i)');
  });

  test('the fields under a WebSocket that is off cannot be edited', async () => {
    const off = await renderComponent(WebSocketSection, { form: WafPolicyForm.fromRules({ websocket: { enabled: false } }) } as never);
    expect(off).toContain('Off, WebSocket does not work for this application');
    expect(off.match(/<(input|textarea)[^>]*disabled/g)?.length).toBeGreaterThanOrEqual(5);
    expect(await renderComponent(WebSocketSection, { form: WafPolicyForm.fromRules({}) } as never)).not.toMatch(/<(input|textarea)[^>]*disabled/);
  });

  test('an upload scan without a kind of body to scan', async () => {
    const { default: ContentScanSection } = await import('../src/lib/components/waf-policy/ContentScanSection.svelte');
    const draw = (multipart: boolean) => renderComponent(ContentScanSection, { form: WafPolicyForm.fromRules({ content_scan: { enabled: true, scan_multipart: multipart } }) } as never);
    expect(await draw(false)).toContain('Both are off, so nothing is scanned.');
    expect(await draw(true)).not.toContain('nothing is scanned');
  });

  test('a stored choice that only the API can make is named', async () => {
    const { default: InspectionOptions } = await import('../src/lib/components/waf-policy/InspectionOptions.svelte');
    expect(await renderComponent(InspectionOptions, { form: WafPolicyForm.fromRules({ semantic_policies: { on_uninspected: 'block' } }) } as never)).toContain('could not be inspected is refused (on_uninspected). Long honest requests can be refused too.');
    expect(await renderComponent(InspectionOptions, { form: WafPolicyForm.fromRules({}) } as never)).not.toContain('Set through the API');
  });
});

test('lists refuse an entry that can match nothing', () => {
  // Typed into a new policy: what a policy holds already is only noted.
  const problems = (rules: Record<string, unknown>) => {
    const form = WafPolicyForm.fromRules({});
    form.draft = WafPolicyForm.fromRules(rules).draft;
    return form.issues.map((issue) => issue.path);
  };
  for (const entry of ['300.1.1.1', '10.0.0.0/99', '203.0.113.0/24', 'host/path']) expect(problems({ ssrf: { ssrf_blocklist: [entry] } })).toEqual(['ssrf.list']);
  expect(problems({ ssrf: { ssrf_blocklist: ['.internal.example', 'vault', '2001:db8::1', '198.51.100.7'] } })).toEqual([]);
  expect(problems({ bot_protection: { ja4_blocklist: ['<b>'] } })).toEqual(['bot.ja4Blocklist']);
  expect(problems({ bot_protection: { ja4_blocklist: ['t13d1516h2_8daaf6152771_e562703ab859'] } })).toEqual([]);
});

test('an agent too old for the policy is not badged as a proxy trust problem', async () => {
  const { default: Badge } = await import('../src/lib/components/apps/ProxyWarningBadge.svelte');
  const html = await renderComponent(Badge, { warnings: [{ code: 'POLICY_NEEDS_NEWER_AGENT', message: 'The agent is too old for this policy.' }] } as never);
  expect(html).toContain('Update agent');
  expect(html).toContain('The agent is too old for this policy.');
  expect(html).not.toContain('Review proxy trust');
});
