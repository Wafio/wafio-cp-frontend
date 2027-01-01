// The settings of the check: what a save keeps of a stored policy, what the section shows of it, and what it says about
// a customer's own page.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { GlobalRegistrator } from '@happy-dom/global-registrator';
import { join } from 'node:path';
import { bundleForBrowser } from './support/dom';
import './support/runes';
import { draftFromRules, rulesFromDraft, toJsonValue, type Json } from '../src/lib/components/waf-policy/model';
import { pickChallengeType } from '../src/lib/components/waf-policy/draft';
import { diffPolicy } from '../src/lib/components/waf-policy/review';
import { checkPageProblem, previewDocument, responsePages, type PreviewColors } from '../src/lib/components/waf-policy/responses';

const saved = (challenge: Json, edit: (draft: ReturnType<typeof draftFromRules>) => void = () => {}) => {
  const rules = { challenge };
  const draft = draftFromRules(rules);
  edit(draft);
  return (toJsonValue(rulesFromDraft(draft, rules)) as { challenge: Json }).challenge;
};

describe('a save that does not touch them', () => {
  for (const type of ['js_challenge', 'adaptive', 'click_puzzle', 'turnstile', 'hcaptcha', 'a_later_type']) {
    test(`keeps the stored type ${type} and its difficulty`, () => {
      const challenge = saved({ enabled: true, type, pow_difficulty: 16 });
      expect(challenge.type).toBe(type);
      expect(challenge.pow_difficulty).toBe(16);
    });
  }

  test('adds no status of the check page', () => {
    expect(saved({ enabled: true })).not.toHaveProperty('page_status');
    expect(saved({ enabled: true, page_status: 403 }).page_status).toBe(403);
  });
});

test('200 is written over a stored 403, which the control plane keeps when a save leaves the key out', () => {
  expect(saved({ page_status: 403 }, (draft) => (draft.challenge.pageStatus = 200)).page_status).toBe(200);
  expect(saved({}, (draft) => (draft.challenge.pageStatus = 403)).page_status).toBe(403);
});

describe('picking a type', () => {
  const own = { type: 'adaptive', siteKey: '', secretKey: 'signing-key' };
  const turnstile = { type: 'turnstile', siteKey: 'site', secretKey: 'provider-secret' };

  test('between the own types keeps the signing key, and back gives the stored word again', () => {
    const draft = { ...own };
    pickChallengeType(draft, own, 'click_puzzle');
    expect(draft).toEqual({ ...own, type: 'click_puzzle' });
    pickChallengeType(draft, own, 'js_challenge');
    expect(draft).toEqual(own);
  });

  test('from an own type to a provider leaves the fields empty, never filled with the signing key', () => {
    const draft = { ...own };
    pickChallengeType(draft, own, 'turnstile');
    expect(draft).toEqual({ type: 'turnstile', siteKey: '', secretKey: '' });
  });

  test('from a saved provider to an own type makes a new signing key of 32 bytes', () => {
    const draft = { ...turnstile };
    pickChallengeType(draft, turnstile, 'js_challenge');
    expect(draft.secretKey).toMatch(/^[0-9a-f]{64}$/);
    const key = draft.secretKey;
    pickChallengeType(draft, turnstile, 'click_puzzle');
    expect(draft.secretKey).toBe(key);
    const other = { ...turnstile };
    pickChallengeType(other, turnstile, 'js_challenge');
    expect(other.secretKey).not.toBe(key);
  });

  test('one provider never gets the keys of another', () => {
    const draft = { ...turnstile };
    pickChallengeType(draft, turnstile, 'hcaptcha');
    expect(draft).toEqual({ type: 'hcaptcha', siteKey: '', secretKey: '' });
  });

  test('undoing a switch before saving brings the saved keys back', () => {
    const fromOwn = { ...own };
    for (const choice of ['turnstile', 'hcaptcha', 'js_challenge'] as const) pickChallengeType(fromOwn, own, choice);
    expect(fromOwn).toEqual(own);
    const fromProvider = { ...turnstile };
    for (const choice of ['js_challenge', 'turnstile'] as const) pickChallengeType(fromProvider, turnstile, choice);
    expect(fromProvider).toEqual(turnstile);
  });

  test('keeps what was typed for a provider over a look at another type, and gives it to no other', () => {
    const draft = { ...own };
    const typed = {};
    pickChallengeType(draft, own, 'turnstile', typed);
    Object.assign(draft, { siteKey: 'new-site', secretKey: 'new-secret' });
    pickChallengeType(draft, own, 'js_challenge', typed);
    expect(draft).toEqual(own);
    pickChallengeType(draft, own, 'hcaptcha', typed);
    expect(draft).toEqual({ type: 'hcaptcha', siteKey: '', secretKey: '' });
    pickChallengeType(draft, own, 'turnstile', typed);
    expect(draft).toEqual({ type: 'turnstile', siteKey: 'new-site', secretKey: 'new-secret' });
  });
});

test('the review names the choices', () => {
  const before = draftFromRules({ challenge: { type: 'adaptive' } });
  const after = draftFromRules({ challenge: { type: 'click_puzzle', page_status: 403 } });
  const changes = diffPolicy(before, after).map((c) => [c.label, c.before, c.after]);
  expect(changes).toEqual([
    ['Challenge type', 'Browser check', 'Browser check with a button'],
    ['Status of the check page', '200', '403']
  ]);
});

test("what a customer's own page lacks", () => {
  const page = (body: string) => `<!DOCTYPE html><html><head><title>Check</title></head><body>${body}</body></html>`;
  expect(checkPageProblem('')).toBeNull();
  expect(checkPageProblem(page('{{WAFIO_INJECT}}'))).toBeNull();
  expect(checkPageProblem(page('<!-- {{WAFIO_INJECT}} goes below --><script>a()</script>{{WAFIO_INJECT}}'))).toBeNull();
  expect(checkPageProblem(page('<h1>Wait</h1>'))).toStartWith('It has no {{WAFIO_INJECT}}');
  for (const dead of ['<!-- {{WAFIO_INJECT}} -->', '<!-- {{WAFIO_INJECT}}', '<SCRIPT>x = "{{WAFIO_INJECT}}"</SCRIPT>', '<textarea>{{WAFIO_INJECT}}</textarea>', '<template><p>{{WAFIO_INJECT}}</p></template>']) {
    expect(checkPageProblem(page(dead))).toContain('does not run');
  }
  expect(checkPageProblem(page('{{WAFIO_INJECT}}<hr>{{WAFIO_INJECT}}'))).toContain('more than once');
  for (const alive of ['<p title="<script>">a</p>', '<!-->', '<!--->', '<svg><title/></svg>', '<script>r = /="/</script><i title="y"></i>']) {
    expect(checkPageProblem(page(`${alive}{{WAFIO_INJECT}}<!-- end -->`))).toBeNull();
  }
});

test("a customer's page whose own Content-Security-Policy stops the check", () => {
  const page = (content: string, before = '') =>
    `<html><head>${before}<meta http-equiv="Content-Security-Policy" content="${content}"></head><body>{{WAFIO_INJECT}}</body></html>`;
  for (const content of ["default-src 'self'", "script-src 'none'", "default-src 'self' 'unsafe-inline'; script-src 'self'", "script-src 'unsafe-inline' 'nonce-abc'", "script-src 'unsafe-inline'; script-src-elem 'self'", "form-action 'none'"]) {
    expect(checkPageProblem(page(content))).toContain('Content-Security-Policy meta tag stops the check');
  }
  for (const content of ["default-src 'self'; script-src 'self' 'unsafe-inline'", "img-src 'self'", "script-src * 'unsafe-inline'"]) {
    expect(checkPageProblem(page(content))).toBeNull();
  }
  expect(checkPageProblem('<!-- <meta http-equiv="Content-Security-Policy" content="default-src \'none\'"> -->{{WAFIO_INJECT}}')).toBeNull();
});

test("says when a page's own policy blocks only the check's worker, by the directive the browser goes by", () => {
  const blocked = (content: string) =>
    checkPageProblem(`<meta http-equiv="Content-Security-Policy" content="${content}">{{WAFIO_INJECT}}`)?.includes("blocks the check's worker") ?? false;
  // worker-src, else child-src, else script-src, else default-src.
  expect(blocked("worker-src 'none'; child-src 'self'; script-src 'self' 'unsafe-inline'; default-src 'self'")).toBe(true);
  expect(blocked("worker-src 'self'; child-src 'none'; script-src 'unsafe-inline'; default-src 'none'")).toBe(false);
  expect(blocked("child-src 'none'; script-src 'self' 'unsafe-inline'; default-src 'self'")).toBe(true);
  expect(blocked("child-src 'self'; script-src 'unsafe-inline'; default-src 'none'")).toBe(false);
  expect(blocked("script-src 'unsafe-inline'; default-src 'self'")).toBe(true);
  expect(blocked("script-src 'self' 'unsafe-inline'; default-src 'none'")).toBe(false);
  expect(blocked("default-src 'unsafe-inline'")).toBe(true);
  expect(blocked("default-src https: 'unsafe-inline'")).toBe(false);
});

test('the preview puts the check where the agent does on a page without the token', () => {
  const colors = { background: '#000', text: '#fff', muted: '#999', border: '#333', accent: '#0f0', font: 'a', mono: 'b' } satisfies PreviewColors;
  const preview = (html: string, page: 'js' | 'block' = 'js') => previewDocument(html, page, 'html', colors);
  expect(preview('<body><h1>Wait</h1></BODY></html>')).toMatch(/<h1>Wait<\/h1><mark[^>]*>\[the check[^<]*<\/mark>\n<\/BODY>/);
  expect(preview('<h1>Wait</h1>')).toMatch(/<\/h1>\n<mark[^>]*>\[the check/);
  expect(preview('<body>{{WAFIO_INJECT}}</body>').match(/\[the check/g)).toHaveLength(1);
  expect(preview('<body>Blocked</body>', 'block')).not.toContain('[the check');
});

describe('the section', () => {
  let ui: typeof import('./support/good-bots-entry');
  let form: import('./support/good-bots-entry').WafPolicyForm;
  let component: Record<string, unknown> | undefined;

  beforeAll(async () => {
    GlobalRegistrator.register({ url: 'http://localhost/' });
    ui = await bundleForBrowser(join(import.meta.dir, 'support/good-bots-entry.ts'));
  }, 30_000);

  afterAll(async () => {
    if (component) await ui.unmount(component);
    await GlobalRegistrator.unregister();
  });

  async function open(challenge: Json, props: Record<string, unknown> = {}) {
    if (component) await ui.unmount(component);
    document.body.innerHTML = '';
    form = ui.WafPolicyForm.fromRules({ challenge: { enabled: true, ...challenge } });
    component = ui.mount(ui.ChallengeSection, { target: document.body.appendChild(document.createElement('div')), props: { form, ...props } as never });
    ui.flushSync();
  }
  const text = () => document.body.textContent!.replace(/\s+/g, ' ');
  const radio = (name: string, value: string) => document.querySelector<HTMLInputElement>(`input[name="${name}"][value="${value}"]`)!;
  const choose = (name: string, value: string) => {
    radio(name, value).click();
    ui.flushSync();
  };

  test('shows a stored adaptive policy as the browser check, with what it does not stop', async () => {
    await open({ type: 'adaptive' });
    expect(radio('wp-challenge-type', 'js_challenge').checked).toBe(true);
    expect(document.querySelectorAll('input[name="wp-challenge-type"]')).toHaveLength(4);
    expect(document.querySelector('#wp-challenge-secretKey')).toBeNull();
    expect(text()).toContain('stops programs that run no script');
    expect(text()).toContain('browsers that say a program drives them, and in doubt it asks for one press');
    expect(text()).toContain('A program written for this check can still pass');
    expect(form.draft.challenge.type).toBe('adaptive');
    expect(form.isDirty).toBe(false);
  });

  test('a provider asks for its keys, and going back leaves nothing to save', async () => {
    await open({ type: 'adaptive', secret_key: 'signing-key' });
    choose('wp-challenge-type', 'turnstile');
    expect(document.querySelector<HTMLInputElement>('#wp-challenge-secretKey')!.value).toBe('');
    expect(document.querySelector('#wp-challenge-siteKey')).not.toBeNull();
    expect(text()).not.toContain('A program written for this check');
    expect(form.validate().map((issue) => issue.path)).toEqual(['challenge.siteKey', 'challenge.secretKey']);
    choose('wp-challenge-type', 'js_challenge');
    expect(document.querySelector('#wp-challenge-secretKey')).toBeNull();
    expect(form.draft.challenge.type).toBe('adaptive');
    expect(form.isDirty).toBe(false);
  });

  test('a saved provider switched to the own check saves a new signing key', async () => {
    await open({ type: 'hcaptcha', site_key: 'site', secret_key: 'provider-secret' });
    choose('wp-challenge-type', 'js_challenge');
    expect((form.toRules().challenge as Json).secret_key).toMatch(/^[0-9a-f]{64}$/);
    expect(form.changes.map((change) => change.path)).toContain('challenge.secretKey');
  });

  const button = (label: string) => [...document.querySelectorAll('button')].find((b) => b.textContent!.trim() === label)!;

  test('creates and replaces the signing key without showing it', async () => {
    await open({});
    expect(text()).toContain('Signing key: not set, each agent uses its own');
    button('Create signing key').click();
    ui.flushSync();
    const first = form.draft.challenge.secretKey;
    expect(first).toMatch(/^[0-9a-f]{64}$/);
    expect(text()).toContain('Signing key: new, shared by all agents once you save');
    expect(document.body.innerHTML).not.toContain(first);
    await open({ secret_key: first });
    expect(text()).toContain('Signing key: shared by all agents');
    expect(text()).toContain('Visitors are checked again after you save a new key.');
    button('New signing key').click();
    ui.flushSync();
    expect((form.toRules().challenge as Json).secret_key).toMatch(/^[0-9a-f]{64}$/);
    expect(form.draft.challenge.secretKey).not.toBe(first);
  });

  test('tells a viewer that a redacted signing key is set', async () => {
    await open({});
    form.secrets = { secrets_redacted: true, challenge_secret_key_set: true };
    ui.flushSync();
    expect(text()).toContain('Signing key: shared by all agents');
  });

  test('offers the saved signing key again after a new one, and never a provider secret as one', async () => {
    await open({});
    button('Create signing key').click();
    ui.flushSync();
    expect(button('Keep the saved key')).toBeUndefined();

    await open({ secret_key: 'saved-key' });
    button('New signing key').click();
    ui.flushSync();
    button('Keep the saved key').click();
    ui.flushSync();
    expect(form.draft.challenge.secretKey).toBe('saved-key');
    expect(form.isDirty).toBe(false);
    expect(document.activeElement).toBe(button('New signing key'));

    await open({ type: 'turnstile', site_key: 'site', secret_key: 'provider-secret' });
    choose('wp-challenge-type', 'js_challenge');
    expect(button('Keep the saved key')).toBeUndefined();
    expect(button('New signing key')).toBeDefined();
  });

  test('says what a missing signing key does, and that a new project key leaves applications alone', async () => {
    await open({});
    expect(text()).toContain('With several agents behind a balancer, create one, or visitors can fail the check.');
    expect(text()).toContain('A new key here does not reach an application with its own challenge settings.');
    form.engineScope = 'app';
    ui.flushSync();
    expect(text()).not.toContain('A new key here');
  });

  test('has no signing key for a provider', async () => {
    await open({ type: 'turnstile', site_key: 'site', secret_key: 'provider-secret' });
    expect(text()).not.toContain('Signing key');
    expect(button('New signing key')).toBeUndefined();
  });

  test('lets a viewer change neither the type, the status nor the key', async () => {
    await open({ secret_key: 'saved-key' }, { readonly: true });
    const groups = [...document.querySelectorAll<HTMLInputElement>('input[type="radio"]')].map((input) => input.closest('fieldset')!);
    expect(new Set(groups).size).toBe(3);
    for (const group of groups) expect(group.disabled).toBe(true);
    expect((button('New signing key') as HTMLButtonElement).disabled).toBe(true);
  });

  test('says what Records only changes, and which status a proxy in front can hide', async () => {
    await open({ trigger: 'on_bot_detect' });
    expect(text()).toContain("Unless an application's Bad bots card says Records only, the check stops");
    expect(text()).toContain('Where the card says Records only, every browser that answers the check passes and its cookie lasts the whole lifetime set below.');
    expect(text()).toContain("Requests with 50 points or more. Where the application's Bad bots card says Records only: requests whose headers look like a program's.");
    expect(text()).toContain('with 403 they also learn that your page was not served');
    expect(text()).toContain('replaces 403 pages with its own (nginx with proxy_intercept_errors on) hides the check from everyone: choose 200 there');
    expect(radio('wp-challenge-status', '403').closest('label')!.textContent).toContain('403 Forbidden');
    expect(radio('wp-challenge-status', '200').closest('label')!.textContent).toContain('200 OK');
  });

  test('asks for both keys of a provider at once, and keeps them over a look at another type until a discard', async () => {
    await open({ secret_key: 'saved-key' });
    choose('wp-challenge-type', 'turnstile');
    expect(form.error('challenge.siteKey')).toBe('Turnstile site key is required.');
    expect(form.error('challenge.secretKey')).toBe('Turnstile secret key is required.');
    Object.assign(form.draft.challenge, { siteKey: 'site', secretKey: 'secret' });
    choose('wp-challenge-type', 'js_challenge');
    expect(form.isDirty).toBe(false);
    choose('wp-challenge-type', 'turnstile');
    expect(form.draft.challenge).toMatchObject({ siteKey: 'site', secretKey: 'secret' });
    form.discard();
    ui.flushSync();
    choose('wp-challenge-type', 'turnstile');
    expect(form.draft.challenge).toMatchObject({ siteKey: '', secretKey: '' });
  });

  test('says what happens to the requests that cannot see the check, for both triggers', async () => {
    await open({ trigger: 'always' });
    expect(text()).toContain('A form that a browser posts without the cookie gets the check page');
    choose('wp-challenge-trigger', 'on_bot_detect');
    expect(text()).toContain('Where the Bad bots card says Records only, a form that a detected program posts gets the check page and does not reach the application. Elsewhere it passes and is recorded, unless its score is high enough to be refused.');
  });

  test('takes the status of the check page', async () => {
    await open({});
    expect(radio('wp-challenge-status', '200').checked).toBe(true);
    choose('wp-challenge-status', '403');
    expect(form.draft.challenge.pageStatus).toBe(403);
    expect(text()).toContain('proxy_intercept_errors');
  });

  test('shows a refusal of the status at its choice until another one is picked', async () => {
    await open({});
    choose('wp-challenge-status', '403');
    form.refuse('challenge.page_status must be 200 or 403, got 403');
    ui.flushSync();
    expect(document.querySelector('[role="alert"]')!.textContent).toContain('challenge.page_status');
    choose('wp-challenge-status', '200');
    expect(text()).not.toContain('challenge.page_status');
  });

  test('warns about the one page that the chosen type shows', async () => {
    await open({ type: 'js_challenge', custom_js_challenge_html: '<p>Wait</p>', custom_click_puzzle_html: '<!-- {{WAFIO_INJECT}} -->' });
    expect(text()).toContain('Your Browser check page: It has no');
    expect(text()).not.toContain('Your Click puzzle page');
    choose('wp-challenge-type', 'click_puzzle');
    expect(text()).toContain('Your Click puzzle page');
    expect(text()).not.toContain('Your Browser check page');
    choose('wp-challenge-type', 'hcaptcha');
    expect(text()).not.toContain('Your Click puzzle page');
  });

  test('warns about the Browser check page where the puzzle page is the built-in one', async () => {
    await open({ type: 'click_puzzle', custom_js_challenge_html: '<p>Wait</p>', custom_click_puzzle_html: '<p>built-in puzzle</p>' });
    form.secrets = { own_pages: ['custom_js_challenge_html'] };
    ui.flushSync();
    expect(text()).toContain('Your Browser check page: It has no');
  });

  test('says which response pages are the built-in ones, and offers the puzzle page only as the customer\'s own', async () => {
    const rules = { challenge: { custom_click_puzzle_html: '<p>built-in puzzle</p>', custom_block_html: '<p>ours</p>', custom_geo_block_html: '<p>built-in</p>' } };
    const show = async (own: string[]) => {
      if (component) await ui.unmount(component);
      document.body.innerHTML = '';
      form = ui.WafPolicyForm.fromRules(rules);
      form.secrets = { own_pages: own };
      component = ui.mount(ui.ResponsesSection, { target: document.body.appendChild(document.createElement('div')), props: { form } as never });
      ui.flushSync();
    };
    const row = (label: string) => [...document.querySelectorAll('tbody tr')].find((tr) => tr.querySelector('th')!.textContent === label)?.querySelector('.wp-resp-status')!.textContent!.trim();

    await show(['custom_block_html']);
    expect(row('WAF block')).toBe('Custom HTML');
    expect(row('Geo block')).toBe('Built-in page');
    expect(row('Click puzzle')).toBeUndefined();
    expect(form.isDirty).toBe(false);
    expect(form.toRules().challenge).toMatchObject(rules.challenge);
    form.draft.responses.geoBlockHtml = '<p>changed</p>';
    ui.flushSync();
    expect(row('Geo block')).toBe('Custom HTML');

    await show(['custom_click_puzzle_html']);
    expect(row('Click puzzle')).toBe('Custom HTML');
    form.draft.responses.clickPuzzleHtml = '';
    ui.flushSync();
    // Cleared but not saved: still there, so it can be undone.
    expect(row('Click puzzle')).toBe('Built-in page');
    expect(responsePages(form).map((page) => page.id)).toContain('click');
  });
});
