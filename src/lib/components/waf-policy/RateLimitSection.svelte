<!--
  RateLimitSection: repeat-offender blocking (block_policy) and the L7 HTTP
  flood limit (l7_flood). Both key clients by the same key fields.
-->
<script lang="ts">
  import Alert from '#lib/components/ui/Alert.svelte';
  import Field from '#lib/components/ui/Field.svelte';
  import { formatDuration } from '#lib/format.js';
  import { KEY_FIELDS, UNFILLED_KEY_FIELD } from '#lib/validation.js';
  import LifetimeInput from '../apps/LifetimeInput.svelte';
  import ChoiceGroup from './ChoiceGroup.svelte';
  import PolicySection from './PolicySection.svelte';
  import Switch from '#lib/components/ui/Switch.svelte';
  import { splitLines } from './helpers';
  import { fieldId } from './validate';
  import type { WafPolicyForm } from './waf-policy-form.svelte';

  let { form, readonly = false }: { form: WafPolicyForm; readonly?: boolean } = $props();

  const bp = $derived(form.draft.blockPolicy);
  const flood = $derived(form.draft.flood);
  const TARGETS = [
    { value: 'waf', label: 'WAFio only', description: 'The client gets 403 from WAFio on this application until the block ends. Its other traffic to the server, SSH included, is untouched.' },
    { value: 'kernel', label: 'WAFio and the server firewall', description: "The host agent also drops what the client's address sends on every port, SSH included, until the block ends, except answers to connections this server opened to it. Needs the host agent on the same server, and acts only for applications in Block mode. Behind a CDN or a load balancer on another machine only the WAFio block applies." }
  ];
  const KEY_HINT = `Comma-separated: ${KEY_FIELDS.join(', ')}, or header:Header-Name. Empty = remote_addr. When no part of the key has a value, WAF agent 2.4.0 and later uses the client address. With user_agent in the key, a client that changes its User-Agent counts as a new client.`;
  const keyHint = (text: string) => (splitLines(text, { commas: true }).includes(UNFILLED_KEY_FIELD) ? `${KEY_HINT} ${UNFILLED_KEY_FIELD} is never filled.` : KEY_HINT);
  const IPV6_HINT = 'Off, each full IPv6 address is a client of its own. Needs WAF agent 2.4.0.';
  const FLOOD_IPV6_HINT = 'For the limit by client key: off, each full IPv6 address is a client of its own. The limit per address always counts a /64 network. Needs WAF agent 2.4.0.';
  const IPV6_WARNING = 'An IPv6 client can change its address inside its /64 network and start a new count. Turn this on to count the network.';
  /**
   * A limit that was off counts by network once it is turned on, and a repeat-offender block starts its count again
   * after a day. One that runs keeps its way of counting.
   */
  function newLimitDefaults(key: 'blockPolicy' | 'flood', on: boolean) {
    const saved = form.baseline[key];
    if (saved.enabled) return;
    form.draft[key].ipv6Network = on || saved.ipv6Network;
    if (key === 'blockPolicy') form.draft.blockPolicy.countWindowSec = form.baseline.blockPolicy.countWindowSec || (on ? 86400 : 0);
  }
  const duration = (seconds: number | null) => (typeof seconds === 'number' && seconds > 0 ? formatDuration(seconds, 's') : '');
</script>

<PolicySection id="rate-limits" title="Rate limits" description="Temporarily block clients that keep getting blocked, and cap how many requests one client can send." {form}>
  <h4 class="wp-subhead">Repeat offenders</h4>
  <Switch bind:checked={form.draft.blockPolicy.enabled} id={fieldId('blockPolicy.enabled')} disabled={readonly}
    onchange={(on) => newLimitDefaults('blockPolicy', on)}
    label="Block clients that keep getting blocked"
    hint="After the given number of requests blocked by a detection engine, a script rule or bot protection set to Block, every request from the client is blocked for the duration. Without a counting period the count grows until a block ends or the agent restarts, so choose a number that visitors who share an address do not reach. Blocks by Match & act rules, the Bad bots card, IP and country lists, rate limits and the upload scan do not count. Active blocks are listed under Block window." />
  <div class="wp-grid wp-gap-top">
    <Field label="Block after (blocked requests)" hint="1 to 999." error={form.error('blockPolicy.afterN')} id={fieldId('blockPolicy.afterN')} required>
      {#snippet children(c)}<input {...c} type="number" min="1" max="999" step="1" bind:value={form.draft.blockPolicy.afterN} disabled={readonly} />{/snippet}
    </Field>
    <Field label="Start the count again after" hint="1 hour to 30 days. Empty: never." error={form.error('blockPolicy.countWindowSec')} id={fieldId('blockPolicy.countWindowSec')}>
      {#snippet children(c)}<LifetimeInput control={c} label="Start the count again after" placeholder="Never" emptyUnit="h" bind:value={form.draft.blockPolicy.countWindowSec} disabled={readonly || !bp.enabled} />{/snippet}
    </Field>
    <Field label="Block duration (seconds)" hint="1 second to 7 days (604,800). {duration(bp.durationSec)}" error={form.error('blockPolicy.durationSec')} id={fieldId('blockPolicy.durationSec')} required>
      {#snippet children(c)}<input {...c} type="number" min="1" max="604800" step="1" bind:value={form.draft.blockPolicy.durationSec} disabled={readonly} />{/snippet}
    </Field>
    <Field label="Client key" hint={keyHint(form.draft.blockPolicy.keyFields)} error={form.error('blockPolicy.keyFields')} id={fieldId('blockPolicy.keyFields')} class="wp-span-2">
      {#snippet children(c)}<input {...c} type="text" spellcheck="false" placeholder="remote_addr, user_agent" bind:value={form.draft.blockPolicy.keyFields} disabled={readonly} />{/snippet}
    </Field>
  </div>
  {#if bp.enabled && bp.countWindowSec === 0}
    <div class="wp-gap-top">
      <Alert tone="warning" compact>Without a counting period, an address that is refused now and then is blocked in the end. Choose a period to start the count again.</Alert>
    </div>
  {/if}
  <div class="wp-gap-top">
    <Switch bind:checked={form.draft.blockPolicy.ipv6Network} id={fieldId('blockPolicy.ipv6Network')} disabled={readonly || !bp.enabled} label="Count and block an IPv6 client by its /64 network" hint={IPV6_HINT} />
  </div>
  {#if bp.enabled && !bp.ipv6Network}
    <div class="wp-gap-top">
      <Alert tone="warning" compact message={IPV6_WARNING} />
    </div>
  {/if}
  <div class="wp-gap-top">
    <ChoiceGroup legend="Where the block applies" name="wp-block-target" options={TARGETS} bind:value={form.draft.blockPolicy.target} error={form.error('blockPolicy.target')} disabled={readonly || !bp.enabled} columns={2} />
  </div>
  {#if bp.target === 'kernel'}
    <div class="wp-gap-top">
      <Alert tone="warning" compact>Test attacks from an address you do not use to manage the server: a blocked address loses SSH until the block ends.</Alert>
    </div>
  {/if}

  <h4 class="wp-subhead">HTTP flood</h4>
  <Switch bind:checked={form.draft.flood.enabled} id={fieldId('flood.enabled')} disabled={readonly}
    onchange={(on) => newLimitDefaults('flood', on)}
    label="Limit requests per client"
    hint="A client that sends more than the maximum within one period gets 403 until the period ends." />
  <div class="wp-grid wp-gap-top">
    <Field label="Maximum requests per period" hint="1–100,000." error={form.error('flood.maxRequests')} id={fieldId('flood.maxRequests')} required>
      {#snippet children(c)}<input {...c} type="number" min="1" max="100000" step="1" bind:value={form.draft.flood.maxRequests} disabled={readonly || !flood.enabled} />{/snippet}
    </Field>
    <Field label="Period (seconds)" hint="1 second to 24 hours (86,400). {duration(flood.windowSec)}" error={form.error('flood.windowSec')} id={fieldId('flood.windowSec')} required>
      {#snippet children(c)}<input {...c} type="number" min="1" max="86400" step="1" bind:value={form.draft.flood.windowSec} disabled={readonly || !flood.enabled} />{/snippet}
    </Field>
    <Field label="Requests per address" hint="A second limit for one client address in the same period, whatever the client key. An office or a mobile network shares one address, so set it far above the maximum per client. Empty or 0: none." error={form.error('flood.maxPerAddress')} id={fieldId('flood.maxPerAddress')} class="wp-span-2" optional>
      {#snippet children(c)}<input {...c} type="number" min="0" max="1000000" step="1" bind:value={form.draft.flood.maxPerAddress} disabled={readonly || (!flood.enabled && !form.isChanged('flood.maxPerAddress') && !form.error('flood.maxPerAddress'))} />{/snippet}
    </Field>
    <Field label="Client key" hint={keyHint(form.draft.flood.keyFields)} error={form.error('flood.keyFields')} id={fieldId('flood.keyFields')} class="wp-span-2">
      {#snippet children(c)}<input {...c} type="text" spellcheck="false" placeholder="remote_addr" bind:value={form.draft.flood.keyFields} disabled={readonly || !flood.enabled} />{/snippet}
    </Field>
    <Field label="Exempt clients" hint="IP addresses or CIDR ranges, one per line, such as your own servers calling the API. Not counted by the flood limit; every other check still applies." error={form.error('flood.allowIps')} id={fieldId('flood.allowIps')} class="wp-span-2">
      {#snippet children(c)}<textarea {...c} class="wp-textarea" rows="3" spellcheck="false" placeholder={'203.0.113.7\n10.0.0.0/8'} bind:value={form.draft.flood.allowIps} disabled={readonly || !flood.enabled}></textarea>{/snippet}
    </Field>
  </div>
  <div class="wp-gap-top">
    <Switch bind:checked={form.draft.flood.ipv6Network} id={fieldId('flood.ipv6Network')} disabled={readonly || !flood.enabled} label="Count an IPv6 client by its /64 network" hint={FLOOD_IPV6_HINT} />
  </div>
  {#if flood.enabled && !flood.ipv6Network}
    <div class="wp-gap-top">
      <Alert tone="warning" compact message={IPV6_WARNING} />
    </div>
  {/if}
</PolicySection>

<style>
  .wp-gap-top { margin-top: var(--sp-4); }
</style>
