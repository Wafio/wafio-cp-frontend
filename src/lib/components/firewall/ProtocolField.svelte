<!--
  ProtocolField: the protocol of a port rule: TCP, UDP, both, or a protocol
  without ports, picked by name or typed as its number.
-->
<script lang="ts">
  import './controls.css';
  import Select from '#lib/components/ui/Select.svelte';
  import { BY_NUMBER, protocolOptions, resolveProtocol } from './rules';

  let {
    proto = $bindable('tcp'),
    number = $bindable(''),
    portless = undefined,
    disabled = false,
  }: {
    proto?: string;
    number?: string;
    /** See protocolOptions(). */
    portless?: boolean;
    disabled?: boolean;
  } = $props();

  const uid = $props.id();
  const options = $derived(protocolOptions(portless));
  const error = $derived(number.trim() ? resolveProtocol(proto, number).error : null);
</script>

<div class="pf">
  <label class="pf-label" for={`${uid}-proto`}>Protocol</label>
  <Select id={`${uid}-proto`} {options} bind:value={proto} {disabled} />
  {#if proto === BY_NUMBER}
    <label class="pf-label" for={`${uid}-number`}>Protocol number</label>
    <input
      id={`${uid}-number`}
      class="fw-input pf-number"
      type="text"
      inputmode="numeric"
      bind:value={number}
      {disabled}
      autocomplete="off"
      aria-invalid={error ? 'true' : undefined}
      aria-describedby={error ? `${uid}-error` : undefined}
    />
    {#if error}<p id={`${uid}-error`} class="pf-error" role="alert">{error}</p>{/if}
  {/if}
</div>

<style>
  .pf { display: grid; gap: var(--sp-1); min-width: 8rem; max-width: 100%; align-content: start; }
  .pf-label { font-size: var(--fs-xs); font-weight: var(--fw-medium); color: var(--text-secondary); }
  .pf-number { width: 100%; }
  .pf-error { margin: 0; font-size: var(--fs-xs); color: var(--danger); }
</style>
