// A stored rule can spell an operator or a transform in other case or with spaces around it. Agents then skip it, so
// the list and the editor say so, and the editor says what a save changes.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import type { CreateCustomRuleBody, CustomRule } from '../src/lib/api';
import { bundleForBrowser } from './support/dom';

let ui: typeof import('./support/rule-spelling-entry');
let mounted: Record<string, unknown> | null = null;
let stored: CustomRule;
let role = 'owner';
const CORRECTED = 'operator "CONTAINS" is now "contains"';

const PROBLEM = 'condition 1 has no effect: operator spelled "CONTAINS", write "contains"';
const SENTENCE = 'Condition 1 has no effect: operator spelled "CONTAINS", write "contains".';
const SKIPS = 'Requests that match it will skip the checks.';

const rule = (over: Partial<CustomRule> = {}): CustomRule => ({
  id: 'r1', app_id: 'a1', name: 'office', description: '', enabled: true, priority: 1, mode: 'gui', action: 'allow', condition_logic: 'and', script: '',
  conditions: [{ field: 'path', operator: 'CONTAINS', value: '/report', negate: false, case_sensitive: false, transforms: [' URL_decode'] }],
  created_at: '2026-09-27T09:00:00Z', updated_at: '2026-09-27T09:00:00Z', spelling_error: PROBLEM, ...over,
});

beforeAll(async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  globalThis.fetch = (async (input: string, init: RequestInit = {}) => {
    const path = new URL(input, 'http://localhost').pathname;
    const answer = init.method === 'PUT'
      ? { ...stored, spelling_corrected: CORRECTED }
      : path.endsWith('/custom-rules')
      ? { rules: [stored], total: 1 }
      : path === '/api/projects/p1'
      ? { id: 'p1', name: 'Shop', effective_role: role, permissions: { read: true, configure: role !== 'viewer' } }
      : path.endsWith('/apps')
        ? { apps: [{ id: 'a1', name: 'shop' }], total: 1 }
        : null;
    return new Response(JSON.stringify(answer ?? {}), { status: answer ? 200 : 404, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  stored = rule();
  ui = await bundleForBrowser(join(import.meta.dir, 'support/rule-spelling-entry.ts'));
});

afterAll(async () => {
  if (mounted) await ui.unmount(mounted);
  await GlobalRegistrator.unregister();
});

const settle = () => new Promise((done) => setTimeout(done, 30));

async function show(component: unknown, props: Record<string, unknown> = {}) {
  if (mounted) await ui.unmount(mounted);
  document.body.innerHTML = '';
  const target = document.body.appendChild(document.createElement('div'));
  mounted = ui.mount(component as never, { target, props: props as never });
  ui.flushSync();
  await settle();
  ui.flushSync();
  return target;
}

const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');

async function click(label: string) {
  [...document.body.querySelectorAll('button')].find((b) => b.textContent?.trim() === label)!.click();
  ui.flushSync();
  await settle();
  ui.flushSync();
}

async function edit(editingRule: CustomRule) {
  // As the server gets it: a body that went through the confirmation is a reactive proxy.
  const saved: CreateCustomRuleBody[] = [];
  await show(ui.CustomRuleModal, { open: true, editingRule, onSave: async (body: CreateCustomRuleBody) => { saved.push(JSON.parse(JSON.stringify(body))); } });
  return saved;
}

describe('a stored rule with a misspelled name', () => {
  test('the list says that it has no effect and which word is wrong', async () => {
    await show(ui.RulesPage);
    expect(text()).toContain(`Misspelled ${SENTENCE}`);
  });

  test('the editor of an allow rule says what a save changes, and asks before it', async () => {
    const saved = await edit(rule());
    expect(text()).toContain(SENTENCE);
    expect(text()).toContain(`Saving corrects the spelling, so the rule works from then on. ${SKIPS}`);
    await click('Save changes');
    expect(text()).toContain('Requests that match "office" skip every detection engine and script rule.');
    expect(saved).toHaveLength(0);
    await click('Enable Allow rule');
    expect(saved[0].conditions![0]).toMatchObject({ operator: 'contains', transforms: ['url_decode'] });
  });

  test('the editor of a block rule does not speak of skipped checks', async () => {
    const saved = await edit(rule({ action: 'block' }));
    expect(text()).toContain('so the rule works from then on.');
    expect(text()).not.toContain(SKIPS);
    await click('Save changes');
    expect(saved[0].conditions![0].operator).toBe('contains');
  });

  test('an unknown name is not said to be corrected by a save', async () => {
    const problem = 'condition 1 has no effect: operator "startswith" is unknown and saving does not correct it';
    const unknown = rule({ action: 'block', spelling_error: problem, conditions: [{ field: 'path', operator: 'startswith', value: '/a', negate: false, case_sensitive: false, transforms: [] }] });
    stored = unknown;
    await show(ui.RulesPage);
    expect(text()).toContain('Unknown name Condition 1 has no effect: operator "startswith" is unknown');
    await edit(unknown);
    expect(text()).toContain('Check the fields, operators and transforms below.');
    expect(text()).not.toContain('Saving corrects');
    stored = rule();
  });

  test('a rule spelled right has neither note nor question', async () => {
    const right = [{ field: 'path', operator: 'contains', value: '/report', negate: false, case_sensitive: false, transforms: [] }];
    const saved = await edit(rule({ conditions: right, spelling_error: '' }));
    expect(text()).not.toContain('Saving corrects');
    await click('Save changes');
    expect(saved).toHaveLength(1);
  });
});

describe('custom rules', () => {
  test('a condition on the raw body says how much of it is read', async () => {
    const note = 'Reads the first 4 KB of the body only.';
    const on = (field: string) => rule({ spelling_error: undefined, conditions: [{ field, operator: 'contains', value: 'x', negate: false, case_sensitive: false, transforms: [] }] });
    await edit(on('body'));
    expect(text()).toContain(note);
    expect(text()).toContain('Raw body (first 4 KB)');
    await edit(on('path'));
    expect(text()).not.toContain(note);
  });

  test('a reader is told why the controls are off', async () => {
    const why = 'Read-only access: your role can view the configuration but not change it.';
    await show(ui.RulesPage);
    expect(text()).not.toContain(why);
    role = 'viewer';
    await show(ui.RulesPage);
    expect(text()).toContain(why);
    role = 'owner';
  });

  test('a save says what it corrected', async () => {
    stored = rule({ action: 'block', enabled: false });
    ui.toast.clear();
    await show(ui.RulesPage);
    document.querySelector<HTMLButtonElement>('button[aria-label="Edit office"]')!.click();
    ui.flushSync();
    await settle();
    await click('Save changes');
    let toasts: { title: string; message: string }[] = [];
    ui.toast.subscribe((items: typeof toasts) => (toasts = items))();
    expect(toasts).toContainEqual(expect.objectContaining({ title: 'Spelling corrected in "office"', message: CORRECTED }));
  });

  test('the list reads a legacy operator as the editor does', async () => {
    stored = rule({ spelling_error: '', conditions: [{ field: 'path', operator: 'not_contains', value: '/a', negate: false, case_sensitive: false, transforms: [] }] });
    await show(ui.RulesPage);
    expect(text()).toContain('NOT path contains "/a"');
  });

  test('the error of a refused save goes with the next edit', async () => {
    await show(ui.CustomRuleModal, { open: true, editingRule: rule({ action: 'block' }), onSave: async () => { throw new Error('invalid regex'); } });
    await click('Save changes');
    expect(text()).toContain('invalid regex');
    const name = document.querySelector<HTMLInputElement>('input[data-autofocus]')!;
    name.value = 'office 2';
    name.dispatchEvent(new Event('input', { bubbles: true }));
    ui.flushSync();
    expect(text()).not.toContain('invalid regex');
  });

  test('every control of the dry run has an id of its own', async () => {
    await show(ui.DryRunPanel, { canRun: true, runTest: async () => ({ error: 'no' }) });
    document.querySelector<HTMLButtonElement>('button[aria-expanded="false"]')!.click();
    ui.flushSync();
    const ids = [...document.querySelectorAll('[id]')].map((node) => node.id);
    expect(ids).toEqual([...new Set(ids)]);
    const label = [...document.querySelectorAll('label')].find((node) => node.textContent === 'Request body')!;
    expect(document.getElementById(label.htmlFor)!.tagName).toBe('TEXTAREA');
  });
});

describe('the save bar of the policy editor', () => {
  test('keeps its own height free below the control that takes the focus', async () => {
    const own = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetHeight');
    Object.defineProperty(HTMLElement.prototype, 'offsetHeight', { configurable: true, get: () => 80 });
    try {
      await show(ui.SaveBar, { form: { visibleIssues: [], isDirty: false, changeCount: 0 }, onreview: () => {}, ondiscard: () => {}, onsave: () => {} });
      expect(document.documentElement.style.scrollPaddingBottom).toBe('80px');
      expect(document.documentElement.style.scrollPaddingTop).toBe('var(--header-height)');
      await ui.unmount(mounted!);
      mounted = null;
      ui.flushSync();
      expect(document.documentElement.style.scrollPaddingBottom).toBe('');
    } finally {
      if (own) Object.defineProperty(HTMLElement.prototype, 'offsetHeight', own);
      else delete (HTMLElement.prototype as { offsetHeight?: number }).offsetHeight;
    }
  });
});
