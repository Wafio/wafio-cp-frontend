<!--
  ChallengeSection: WAFio's browser check, or a CAPTCHA, before a visitor gets through. IP reputation has its
  own section (IpReputationSection).
-->
<script lang="ts">
  import Field from '#lib/components/ui/Field.svelte';
  import Alert from '#lib/components/ui/Alert.svelte';
  import { formatDuration } from '#lib/format.js';
  import PolicySection from './PolicySection.svelte';
  import ChoiceGroup from './ChoiceGroup.svelte';
  import Switch from '#lib/components/ui/Switch.svelte';
  import SecretInput from './SecretInput.svelte';
  import { isHiddenSecret } from '#lib/secret-redaction.js';
  import Button from '#lib/components/ui/Button.svelte';
  import { randomHex } from './good-bots';
  import { CHALLENGE_TYPE_LABELS, pickChallengeType, shownChallengeType } from './draft';
  import { checkPageProblem } from './responses';
  import { sectionDomId } from './sections';
  import { fieldId } from './validate';
  import type { WafPolicyForm } from './waf-policy-form.svelte';

  let { form, readonly = false }: { form: WafPolicyForm; readonly?: boolean } = $props();

  const c = $derived(form.draft.challenge);
  const secretHidden = $derived(isHiddenSecret(form.secrets?.secrets_redacted, form.secrets?.challenge_secret_key_set, form.draft.challenge.secretKey));
  const type = $derived(shownChallengeType(c.type));
  const captcha = $derived(type === 'turnstile' || type === 'hcaptcha');
  const keySet = $derived(secretHidden || c.secretKey !== '');
  const keyUnsaved = $derived(c.secretKey !== form.baseline.challenge.secretKey);
  /** A saved provider's secret is no signing key. */
  const savedKey = $derived(['turnstile', 'hcaptcha'].includes(form.baseline.challenge.type) ? '' : form.baseline.challenge.secretKey);
  const KEY_BUTTON = 'wp-challenge-newKey';
  function keepSavedKey() {
    form.draft.challenge.secretKey = savedKey;
    // The button that was pressed goes away.
    document.getElementById(KEY_BUTTON)?.focus();
  }
  const provider = $derived(CHALLENGE_TYPE_LABELS[type]);
  /** A CAPTCHA has its provider's page; else the check is put into one page of the customer's own, or none. */
  const pageProblem = $derived.by(() => {
    if (captcha) return null;
    const r = form.draft.responses;
    const puzzle = type === 'click_puzzle' && form.ownTemplate('clickPuzzleHtml');
    const problem = checkPageProblem(puzzle ? r.clickPuzzleHtml : r.jsChallengeHtml);
    return problem ? { page: puzzle ? 'Click puzzle page' : 'Browser check page', problem } : null;
  });

  const DESCRIPTIONS = {
    js_challenge: "WAFio's own, with no third party. No click for most visitors; one in doubt is asked to press a button.",
    click_puzzle: 'The same check, and every visitor presses a button.',
    turnstile: "Cloudflare's widget instead of WAFio's check. Needs a site key and a secret key from Cloudflare.",
    hcaptcha: "hCaptcha's widget instead of WAFio's check. Needs a site key and a secret key from hCaptcha."
  };
  const TYPES = (Object.keys(DESCRIPTIONS) as (keyof typeof DESCRIPTIONS)[]).map((value) => ({
    value,
    label: CHALLENGE_TYPE_LABELS[value],
    description: DESCRIPTIONS[value]
  }));

  const TRIGGERS: { value: typeof c.trigger; label: string; description: string }[] = [
    { value: 'always', label: 'Every new visitor', description: 'Everyone without a valid cookie who asks for a page.' },
    {
      value: 'on_bot_detect',
      label: 'Only on bot detection',
      description: "Requests with 50 points or more. Where the application's Bad bots card says Records only: requests whose headers look like a program's."
    }
  ];
  const STATUSES: { value: 200 | 403; label: string }[] = [
    { value: 403, label: '403 Forbidden' },
    { value: 200, label: '200 OK' }
  ];
</script>

<PolicySection id="challenge" title="Bot challenge" description="Check visitors without a valid cookie before they reach the application. A passed check sets a signed cookie for the configured lifetime." {form}>
  <div class="wp-stack">
    <Switch bind:checked={form.draft.challenge.enabled} id={fieldId('challenge.enabled')} disabled={readonly} label="Challenge visitors"
      onchange={(on) => { if (!form.baseline.challenge.enabled) form.draft.challenge.followMode = on || form.baseline.challenge.followMode; }} />
    <Switch bind:checked={form.draft.challenge.allowLocalIPs} id={fieldId('challenge.allowLocalIPs')} disabled={readonly}
      label="Skip local and private addresses"
      hint="A client that connects to the WAF agent itself from loopback, RFC 1918 or CGNAT (100.64.0.0/10) skips the challenge. An address that only a proxy header names does not. Recommended for health checks and internal services. IP reputation never checks these addresses." />
    <Switch bind:checked={form.draft.challenge.followMode} id={fieldId('challenge.followMode')} disabled={readonly}
      label="Only record the check in Monitor mode"
      hint="On, an application in Monitor mode records who would get the check and lets the request through. Needs WAF agent 2.4.0." />
    {#if !c.followMode && (c.enabled || (c.ipRepEnabled && !(c.ipRepLevel1Block && c.ipRepLevel2Block)))}
      <Alert tone="warning" compact>Visitors of an application in Monitor mode still get the check page.</Alert>
    {/if}
  </div>

  {#if c.enabled}
    <div class="wp-challenge">
      <ChoiceGroup legend="Challenge type" name="wp-challenge-type" options={TYPES} columns={2} value={type} disabled={readonly}
        hint="A WAF agent older than 2.4.0 keeps showing its own JavaScript challenge or click puzzle."
        onchange={(choice) => pickChallengeType(form.draft.challenge, form.baseline.challenge, choice, form.typedKeys)} />
      {#if !captcha}
        <div class="wp-challenge-limits">
          <p class="wp-note">Unless an application's Bad bots card says Records only, the check stops programs that run no script. With the official WAF agent, which has the engine built in, it also stops browsers that say a program drives them, and in doubt it asks for one press: such a visitor is checked again after 100 pages or 15 minutes. A program written for this check can still pass. So can an ordinary browser started without automation, and a program can then use its cookie or take the browser over. The <a href="#{sectionDomId('rate-limits')}">HTTP flood limit</a> is what limits how many pages they get.</p>
          <p class="wp-note">Where the card says Records only, every browser that answers the check passes and its cookie lasts the whole lifetime set below. What would have been refused is recorded.</p>
        </div>
      {/if}
      {#if pageProblem}
        <Alert tone="warning" compact>Your {pageProblem.page}: {pageProblem.problem} Edit it under <a href="#{sectionDomId('responses')}">Custom responses</a>.</Alert>
      {/if}

      <ChoiceGroup legend="When the check is shown" name="wp-challenge-trigger" options={TRIGGERS} columns={2} bind:value={form.draft.challenge.trigger} disabled={readonly} />
      <p class="wp-note">
        API calls, script requests and files that do not ask for a page pass without the check. Unless the application's Bad bots card says Records only, a GET that does not ask for a page but is answered with one can get the check too, except when the browser says a script made it.
        {#if c.trigger === 'always'}
          A form that a browser posts without the cookie gets the check page and does not reach the application. A program that does not ask for a page can post one without the check: a <a href="#{sectionDomId('rate-limits')}">rate limit</a> or a login protection limits those.
        {:else}
          Where the Bad bots card says Records only, a form that a detected program posts gets the check page and does not reach the application. Elsewhere it passes and is recorded, unless its score is high enough to be refused.
        {/if}
        Let your own monitoring, test tools and callbacks from other services through under <a href="#{sectionDomId('good-bots')}">Good bots</a>.
      </p>

      <ChoiceGroup legend="Status of the check page" name="wp-challenge-status" options={STATUSES} columns={2} bind:value={form.draft.challenge.pageStatus} disabled={readonly} error={form.error('challenge.pageStatus')}
        hint="Either way the check page asks search engines not to index it; with 403 they also learn that your page was not served. A proxy in front that replaces 403 pages with its own (nginx with proxy_intercept_errors on) hides the check from everyone: choose 200 there. A WAF agent older than 2.4.0 always answers 200." />

      {#if !captcha}
        <div class="wp-challenge-key">
          <p class="wp-note" aria-live="polite">Signing key: {!keySet ? 'not set, each agent uses its own. With several agents behind a balancer, create one, or visitors can fail the check.' : keyUnsaved ? 'new, shared by all agents once you save' : 'shared by all agents'}</p>
          <div class="wp-challenge-keyActions">
            <Button id={KEY_BUTTON} variant="secondary" size="sm" disabled={readonly} onclick={() => (form.draft.challenge.secretKey = randomHex(32))}>{keySet ? 'New signing key' : 'Create signing key'}</Button>
            {#if keyUnsaved && savedKey}
              <Button variant="ghost" size="sm" disabled={readonly} onclick={keepSavedKey}>Keep the saved key</Button>
            {/if}
          </div>
          <p class="wp-note">Visitors are checked again after you save a new key.{form.engineScope === 'project' ? ' A new key here does not reach an application with its own challenge settings.' : ''}</p>
        </div>
      {/if}

      <div class="wp-grid">
        {#if captcha}
          <Field label="{provider} site key" hint="Public key from the provider dashboard; it is included in the page." error={form.error('challenge.siteKey')} id={fieldId('challenge.siteKey')} required>
            {#snippet children(ctl)}<input {...ctl} type="text" spellcheck="false" autocomplete="off" bind:value={form.draft.challenge.siteKey} disabled={readonly} />{/snippet}
          </Field>
          <Field label="{provider} secret key" hint="Used by the agent to verify tokens; never sent to visitors." error={form.error('challenge.secretKey')} id={fieldId('challenge.secretKey')} required>
            {#snippet children(ctl)}<SecretInput {...ctl} label="{provider} secret key" bind:value={form.draft.challenge.secretKey} disabled={readonly} hidden={secretHidden} />{/snippet}
          </Field>
        {/if}
        <Field label="Cookie lifetime (seconds)" hint="60 seconds to 24 hours (86,400). {typeof c.cookieTTL === 'number' && c.cookieTTL > 0 ? formatDuration(c.cookieTTL, 's') : ''}" error={form.error('challenge.cookieTTL')} id={fieldId('challenge.cookieTTL')} required>
          {#snippet children(ctl)}<input {...ctl} type="number" min="60" max="86400" step="1" bind:value={form.draft.challenge.cookieTTL} disabled={readonly} />{/snippet}
        </Field>
      </div>

      <h4 class="wp-subhead">Testing</h4>
      <Switch bind:checked={form.draft.challenge.simulation} id={fieldId('challenge.simulation')} disabled={readonly}
        label="Simulation mode"
        hint="Shows the challenge on every request, even after it was solved. For testing only." />
      {#if c.simulation}
        <Alert tone="warning" compact>Simulation mode challenges every request. Turn it off before production traffic reaches this policy.</Alert>
      {/if}
    </div>
  {/if}
</PolicySection>

<style>
  .wp-challenge { display: flex; flex-direction: column; gap: var(--sp-4); margin-top: var(--sp-4); min-width: 0; }
  .wp-challenge :global(.wp-subhead) { margin-bottom: 0; }
  .wp-challenge-limits { display: flex; flex-direction: column; gap: var(--sp-2); }
  .wp-challenge-key { display: flex; flex-direction: column; align-items: flex-start; gap: var(--sp-2); }
  .wp-challenge-keyActions { display: flex; flex-wrap: wrap; gap: var(--sp-2); }
  @media (max-width: 640px) { .wp-challenge-key :global(.btn) { min-height: 44px; } }
</style>
