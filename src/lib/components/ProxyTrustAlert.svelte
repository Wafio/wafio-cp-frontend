<!--
  ProxyTrustAlert: tells an administrator that the dashboard runs behind a reverse proxy the control plane does not
  trust. Nothing is shown unless GET /api/me says so.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import { getMe } from '#lib/api.js';
  import Alert from '#lib/components/ui/Alert.svelte';

  let shown = $state(false);
  onMount(async () => {
    shown = (await getMe()).data?.proxy_not_trusted === true;
  });
</script>

{#if shown}
  <div class="proxy-trust">
    <Alert tone="warning" message="A request from this server or its private network named another client address, and the control plane does not trust that peer. If it is your reverse proxy, all visitors share one address, and anyone who knows an administrator's email can lock that account: list exactly the proxy's address in server.trusted_proxies in config.yaml and restart. The control plane log names the peer. If you have no reverse proxy, change nothing." />
  </div>
{/if}

<style>
  .proxy-trust { margin-bottom: var(--sp-4); }
</style>
