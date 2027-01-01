<!--
  AccessSection: allow and block by client IP / CIDR range and by country.
  Geo decisions use the client address, which a trusted proxy may name (the application's proxy settings).
-->
<script lang="ts">
  import Field from '#lib/components/ui/Field.svelte';
  import Switch from '#lib/components/ui/Switch.svelte';
  import PolicySection from './PolicySection.svelte';
  import ReferenceListModal from './ReferenceListModal.svelte';
  import { splitLines } from './model';
  import { fieldId } from './validate';
  import type { WafPolicyForm } from './waf-policy-form.svelte';

  let {
    form,
    readonly = false,
    countries = []
  }: {
    form: WafPolicyForm;
    readonly?: boolean;
    /** ISO country codes and names from the server (for the reference list). */
    countries?: { code: string; name: string }[];
  } = $props();

  let showCountries = $state(false);

  const count = (text: string) => {
    const n = splitLines(text, { commas: true }).length;
    return n === 0 ? 'None' : `${n} ${n === 1 ? 'entry' : 'entries'}`;
  };

  const FIELDS = [
    { path: 'allowIps', label: 'Always allow these IPs', hint: 'IP addresses or CIDR ranges, one per line. They pass the lists on this card, even from a blocked country. Every other check still applies to them.', placeholder: '203.0.113.7\n10.0.0.0/8' },
    { path: 'blockIps', label: 'Block these IPs', hint: 'IP addresses or CIDR ranges, one per line. Rejected with 403.', placeholder: '198.51.100.0/24' },
    { path: 'allowCountries', label: 'Only allow these countries', hint: 'ISO 3166-1 alpha-2 codes, one per line. When set, every other country is rejected and the list of blocked countries is not read.', placeholder: 'ID\nSG' },
    { path: 'blockCountries', label: 'Block these countries', hint: 'ISO 3166-1 alpha-2 codes, one per line. Rejected with 403.', placeholder: 'RU' }
  ] as const;
</script>

<PolicySection id="access" title="Access control" description="Allow or block clients by address and by country before any inspection runs. Both use the client address: the connection address, or the one a trusted proxy names when the application has Trust X-Forwarded-For and X-Real-IP on. The country lists need the country database on the agent server: without it every country passes." {form}>
  <div class="wp-grid">
    {#each FIELDS as field (field.path)}
      {@const path = `geo.${field.path}`}
      <Field label={field.label} hint="{field.hint} {count(form.draft.geo[field.path])}." error={form.error(path)} id={fieldId(path)}>
        {#snippet labelExtra()}
          {#if field.path === 'allowCountries' || field.path === 'blockCountries'}
            <button type="button" class="wp-link-button" onclick={() => (showCountries = true)}>Country codes</button>
          {/if}
        {/snippet}
        {#snippet children(c)}
          <textarea {...c} class="wp-textarea" rows="4" spellcheck="false" placeholder={field.placeholder} bind:value={form.draft.geo[field.path]} disabled={readonly}></textarea>
        {/snippet}
      </Field>
    {/each}
  </div>

  <Switch bind:checked={form.draft.geo.blockUnknownCountry} id={fieldId('geo.blockUnknownCountry')} disabled={readonly}
    label="Refuse an address with no known country"
    hint="With 'Only allow these countries' set, a public address the country database has no answer for is refused. Private and local addresses pass. Off, or with a WAF agent older than 2.4.0, such an address passes." />
</PolicySection>

<ReferenceListModal
  open={showCountries}
  title="Country codes (ISO 3166-1 alpha-2)"
  description="Use the two-letter code in the country lists, one per line."
  load={async () => (countries.length ? { items: countries.map((c) => ({ value: c.code, note: c.name })) } : { error: 'The country list has not loaded. Check your connection and retry.' })}
  onclose={() => (showCountries = false)}
/>
