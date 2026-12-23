import './support/ssr';
import { describe, expect, test } from 'bun:test';
import type { EBPFStatus } from '../src/lib/api/firewall';
import { coverageNotes, nextTryText } from '../src/lib/components/firewall/guard-codes';
import { degradedReasonText } from '../src/lib/host-fleet';
import { renderComponent } from './support/ssr';

const { default: Banner } = await import('../src/lib/components/firewall/FirewallStatusBanner.svelte');

const TODAY = 'The agent reports that XDP/TC programs are not attached.';
const inFiveMinutes = () => new Date(Date.now() + 5 * 60_000 + 5_000).toISOString();

function stopped(more: Partial<EBPFStatus> = {}): EBPFStatus {
  return { running: false, agent_online: true, xdp_attached: false, tc_ingress_attached: false, tc_egress_attached: false, ...more };
}
const banner = (status: EBPFStatus) => renderComponent(Banner, { status, setupHref: '/hosts/1' });

describe('a stopped firewall', () => {
  test('says why, and when the agent tries again', async () => {
    const html = await banner(stopped({ down_reason: 'attach XDP: device busy', next_retry_at: inFiveMinutes() }));
    expect(html).toContain('Firewall stopped');
    expect(html).toContain('attach XDP: device busy');
    expect(html).toContain('Next try in 5 min.');
    expect(html).not.toContain(TODAY);
  });

  test('keeps the old text for an agent that sends no reason', async () => {
    const html = await banner(stopped());
    expect(html).toContain(TODAY);
    expect(html).not.toContain('Next try');
  });

  test('promises no next try for an offline agent', async () => {
    const html = await banner(stopped({ agent_online: false, down_reason: 'attach XDP: device busy', next_retry_at: inFiveMinutes() }));
    expect(html).toContain('attach XDP: device busy');
    expect(html).not.toContain('Next try');
  });

  test('warns when a connected agent gives a reason, and is otherwise as before', async () => {
    expect(await banner(stopped({ down_reason: 'attach XDP: device busy' }))).toContain('status-degraded');
    for (const status of [stopped(), stopped({ agent_online: false, down_reason: 'attach XDP: device busy' })]) {
      expect(await banner(status)).toContain('status-disabled');
    }
  });

  test('shows the reason as text, not markup', async () => {
    const html = await banner(stopped({ down_reason: '<img src=x onerror=alert(1)>' }));
    expect(html).not.toContain('<img');
    expect(html).toContain('&lt;img');
  });

  test('words the next try for a time that is near, past or missing', () => {
    const now = Date.parse('2026-10-19T08:00:00Z');
    expect(nextTryText('2026-10-19T08:00:45.123456789Z', now)).toBe('Next try in 45 s.');
    expect(nextTryText('2026-10-19T07:59:00Z', now)).toBe('Next try is due now.');
    expect(nextTryText(undefined, now)).toBe('');
    expect(nextTryText('soon', now)).toBe('');
  });

  test('does not repeat its reason under the coverage notes', () => {
    const line = 'kernel firewall is not running: busy; next try at 2026-10-19T08:00:45Z';
    const status = { running: false, down_reason: 'busy', coverage_warnings: [line, 'other note'] };
    expect(coverageNotes(status)).toEqual(['other note']);
    // Without the reason the banner does not say it, so the note stays.
    expect(coverageNotes({ running: false, coverage_warnings: [line] })).toEqual([line]);
    const partly = 'kernel firewall is incomplete: busy; next try at 2026-10-19T08:00:45Z';
    expect(coverageNotes({ running: true, down_reason: 'busy', coverage_warnings: [partly] })).toEqual([partly]);
  });

  test('is named with its reason in the fleet view', () => {
    expect(degradedReasonText('firewall_not_running:attach XDP: device busy')).toBe('Firewall not running: attach XDP: device busy');
  });
});
