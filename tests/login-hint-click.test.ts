// The login tab of a rule path opens on a click, so its wording needs a DOM.
import { expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import { bundleForBrowser } from './support/dom';

test('counting login attempts by User-Agent alone says who gets locked out', async () => {
  GlobalRegistrator.register({ url: 'http://localhost/' });
  try {
    const ui = await bundleForBrowser<typeof import('./support/login-tab-entry')>(join(import.meta.dir, 'support/login-tab-entry.ts'));
    const loginProtection = { enabled: true, maxAttempts: 3, windowSec: 60, lockoutSec: 300, byIp: false, byUserAgent: true, identifierField: '', methods: ['POST'] };
    const props = { open: true, rule: { ...ui.newPathRule(), path: '/login', loginProtection }, policy: ui.WafPolicyForm.fromRules({}).draft, onapply: () => {}, onclose: () => {} };
    const mounted = ui.mount(ui.PathRuleEditor, { target: document.body, props: props as never });
    ui.flushSync();
    [...document.querySelectorAll<HTMLButtonElement>('[role="tab"]')].find((tab) => tab.textContent?.trim().startsWith('Login'))!.click();
    ui.flushSync();
    expect(document.body.textContent).toContain('lock out every visitor with the same browser');
    await ui.unmount(mounted);
  } finally {
    await GlobalRegistrator.unregister();
  }
});
