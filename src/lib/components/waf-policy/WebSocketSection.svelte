<!--
  WebSocketSection: per-application WebSocket inspection, origin check and
  message limits (0 = agent default: 64 KiB text, 1 MiB binary, 100/min).
-->
<script lang="ts">
  import Field from '#lib/components/ui/Field.svelte';
  import PolicySection from './PolicySection.svelte';
  import Switch from '#lib/components/ui/Switch.svelte';
  import ByteSizeInput from './ByteSizeInput.svelte';
  import { fieldId } from './validate';
  import type { WafPolicyForm } from './waf-policy-form.svelte';

  let { form, readonly = false }: { form: WafPolicyForm; readonly?: boolean } = $props();

  const w = $derived(form.draft.websocket);
  /** Nothing below runs while WebSocket is off; a field with an error stays editable, or the policy could not be saved. */
  const idle = (path: string) => readonly || (!w.enabled && !form.error(path));
</script>

<PolicySection id="websocket" title="WebSocket" description="Inspect WebSocket messages with the detection engines and limit their size and rate. The Origin check and the limits hold in Monitor mode too." {form}>
  <div class="wp-grid">
    <Switch bind:checked={form.draft.websocket.enabled} id={fieldId('websocket.enabled')} disabled={readonly} label="Allow WebSocket and inspect its messages" hint="Off, WebSocket does not work for this application: it gets the request as plain HTTP." />
    <Switch bind:checked={form.draft.websocket.scanServerFrames} id={fieldId('websocket.scanServerFrames')} disabled={readonly || !w.enabled} label="Also scan messages from the server" />
    <Switch bind:checked={form.draft.websocket.scanBinaryHashes} id={fieldId('websocket.scanBinaryHashes')} disabled={readonly || !w.enabled} label="Check binary messages against malware hashes" hint="Compares each binary message from the client with the signature database on the WAF agent. Your own hash lists apply to uploads only." />
    <Switch bind:checked={form.draft.websocket.originCheck} id={fieldId('websocket.originCheck')} disabled={idle('websocket.origins')} label="Require an allowed Origin" hint="Refuses a connection whose Origin is not listed, and one without an Origin, as many mobile apps and programs send it." />
    <Field label="Allowed origins" hint="One exact origin per line (scheme, host and port when not default); no paths or wildcards." error={form.error('websocket.origins')} id={fieldId('websocket.origins')} class="wp-span-2" required={w.originCheck}>
      {#snippet children(c)}<textarea {...c} class="wp-textarea is-short" rows="3" spellcheck="false" placeholder="https://app.example.com" bind:value={form.draft.websocket.origins} disabled={idle('websocket.origins')}></textarea>{/snippet}
    </Field>
  </div>
  <h4 class="wp-subhead">Limits</h4>
  <div class="wp-grid-3">
    <Field label="Maximum text message" hint={`0 = agent default, 64 KiB. A larger message closes the connection. ${form.note('websocket.maxTextBytes')}`} error={form.error('websocket.maxTextBytes')} id={fieldId('websocket.maxTextBytes')}>
      {#snippet children(c)}<ByteSizeInput {...c} bind:value={form.draft.websocket.maxTextBytes} emptyLabel="Agent default" disabled={idle('websocket.maxTextBytes')} />{/snippet}
    </Field>
    <Field label="Maximum binary message" hint={`0 = agent default, 1 MiB. A larger message closes the connection. A binary message that holds text, such as JSON, is held to Maximum text message. ${form.note('websocket.maxBinaryBytes')}`} error={form.error('websocket.maxBinaryBytes')} id={fieldId('websocket.maxBinaryBytes')}>
      {#snippet children(c)}<ByteSizeInput {...c} bind:value={form.draft.websocket.maxBinaryBytes} emptyLabel="Agent default" disabled={idle('websocket.maxBinaryBytes')} />{/snippet}
    </Field>
    <Field label="Messages per minute" hint={`0 = agent default, 100. More messages close the connection. While messages from the server are scanned, both directions share the count. ${form.note('websocket.maxMessagesPerMin')}`} error={form.error('websocket.maxMessagesPerMin')} id={fieldId('websocket.maxMessagesPerMin')}>
      {#snippet children(c)}<input {...c} type="number" min="0" step="1" bind:value={form.draft.websocket.maxMessagesPerMin} disabled={idle('websocket.maxMessagesPerMin')} />{/snippet}
    </Field>
    <Field label="Open connections" hint={`Empty or 0 = no limit. A new handshake over the limit gets 503. Max upstream connections of the application does not count WebSocket connections. A WAF agent older than 2.4.0 has no limit. ${form.note('websocket.maxConnections')}`} error={form.error('websocket.maxConnections')} id={fieldId('websocket.maxConnections')}>
      {#snippet children(c)}<input {...c} type="number" min="0" step="1" placeholder="No limit" bind:value={form.draft.websocket.maxConnections} disabled={idle('websocket.maxConnections')} />{/snippet}
    </Field>
  </div>
</PolicySection>
