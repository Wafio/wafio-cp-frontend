// Touch targets on a phone. app.css gives every control 44px with no specificity, so a component that sets its own
// size has to take the token into it. No DOM here applies a media query to component styles: the sources are read.
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const src = (file: string) => readFileSync(join(import.meta.dir, '../src', file), 'utf8');

describe('touch targets', () => {
  test('one rule under the phone breakpoint sizes controls and boxes, and desktop sizes are untouched', () => {
    const css = src('app.css');
    expect(css).toContain('--tap-min: 0px;');
    expect(css).toContain('--tap-box: 0px;');
    const phone = css.slice(css.lastIndexOf('@media (max-width: 640px)'));
    expect(phone).toContain(':root { --tap-min: 2.75rem; --tap-box: 1.5rem; }');
    expect(phone).toMatch(/:where\(button, summary, select, a\.btn,[^{]*label:has\([^{]*\{ min-height: var\(--tap-min\); align-content: center; \}/);
  });

  test.each([
    ['lib/components/ui/Modal.svelte', '.modal-x {', 2],
    ['lib/components/ui/Alert.svelte', '.ui-alert-dismiss {', 2],
    ['lib/components/ui/DataTable.svelte', '.ui-dt-toggle {', 2],
    ['lib/components/ui/DataTable.svelte', '.ui-dt-sort {', 1],
    ['lib/components/ui/DataTable.svelte', '.ui-dt-check {', 0],
    ['lib/components/ui/Select.svelte', '.sel-trigger {', 1],
    ['lib/components/ui/Select.svelte', '.sel-sm .sel-trigger {', 1],
    ['lib/components/waf-policy/SecretInput.svelte', '.wp-secret-btn {', 1],
    ['lib/components/rules/SegmentedRadio.svelte', '.seg-opt {', 1],
    ['lib/components/rules/SegmentedRadio.svelte', '.seg-sm .seg-opt {', 1],
    ['lib/components/HostSwitcher.svelte', '.trigger {', 1],
    ['lib/components/ActionMenu.svelte', '.am-trigger {', 2],
    ['lib/components/GlobalSearch.svelte', '.gs-clear {', 2],
    ['routes/+layout.svelte', '.theme-toggle {', 2],
    ['lib/components/ui/ToastContainer.svelte', '.toast-close {', 1],
    ['lib/components/rules/DryRunPanel.svelte', '.drp-kv-x {', 2],
    ['lib/components/ui/KpiStrip.svelte', '.kpi-link {', 1],
    ['lib/components/MalwareProviderSettings.svelte', 'button {', 1],
    ['lib/components/hosts/HostLabelsModal.svelte', '.hl-chip {', 1],
    ['lib/components/hosts/HostLabelsModal.svelte', '.hl-input {', 1],
    ['lib/components/hosts/HostManualInstall.svelte', '.hmi-input {', 1],
    ['lib/components/hosts/ApplyToHostsFlow.svelte', '.rm-field input, .rm-field textarea, .typed {', 1],
    ['lib/components/hosts/FleetFilters.svelte', '.ff-field input {', 1],
    ['lib/components/hosts/FleetFilters.svelte', '.ff-check {', 1],
    ['lib/components/hosts/CopyRuntimeFlow.svelte', '.typed {', 1],
    ['lib/components/hosts/HostEnrollInstall.svelte', '.hei-input {', 1],
    ['lib/components/hosts/HostConnectGuide.svelte', '.hcg-input {', 1],
    ['lib/components/hosts/HostTargetsPicker.svelte', '.tp-field input {', 1],
    ['routes/projects/[id]/hosts/+page.svelte', '.input {', 1],
    ['lib/components/firewall/controls.css', '.fw-textarea {', 1],
    ['lib/components/firewall/controls.css', '.fw-segmented label {', 1],
    ['lib/components/firewall/AllowPortsField.svelte', '.apf-chip {', 1],
    ['lib/components/firewall/AccessRulesPanel.svelte', '.rules-actions :global(.btn) {', 1],
    ['lib/components/ui/DataTable.svelte', ':global(.ui-dt-pick) {', 2],
  ])('%s %s grows to the touch size', (file, selector, uses) => {
    const css = src(file);
    const at = css.search(new RegExp(`^[ \\t]*${selector.replace(/[.()[\]{}]/g, '\\$&')}`, 'm'));
    expect(at).toBeGreaterThan(-1);
    const rule = css.slice(at, css.indexOf('}', at));
    expect(rule.split('var(--tap-min)').length - 1).toBe(uses);
    if (uses === 0) expect(rule.split('var(--tap-box)').length - 1).toBe(2);
  });
});

test("every row checkbox of a table sits in the label that is its touch target", () => {
  const table = src('lib/components/ui/DataTable.svelte');
  const boxes = table.match(/type="checkbox"/g) ?? [];
  expect(boxes).toHaveLength(2);
  expect(table.match(/<label class="ui-dt-pick">\s*<input\s[^<]*?type="checkbox"/g)).toHaveLength(boxes.length);
});
