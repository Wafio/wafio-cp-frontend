<!--
  ServicesView: what each service of a host starts, writes and connects to, under Policies (?section=services).
  Entries can be accepted as normal and an accept taken back. Entries are never typed in.
-->
<script lang="ts">
  import { tick, untrack } from 'svelte';
  import {
    listBehaviour,
    takeBackBehaviour,
    type BehaviourAccept,
    type BehaviourEntry,
    type BehaviourPage,
    type BehaviourState,
  } from '#lib/api.js';
  import { formatNumber } from '#lib/format.js';
  import { base } from '#lib/paths.js';
  import Alert from '#lib/components/ui/Alert.svelte';
  import Badge from '#lib/components/ui/Badge.svelte';
  import Button from '#lib/components/ui/Button.svelte';
  import ConfirmModal from '#lib/components/ui/ConfirmModal.svelte';
  import DataTable from '#lib/components/ui/DataTable.svelte';
  import DateTime from '#lib/components/ui/DateTime.svelte';
  import Select from '#lib/components/ui/Select.svelte';
  import type { DataTableColumn } from '#lib/components/ui/types.js';
  import AcceptBehaviour from './AcceptBehaviour.svelte';
  import { QUESTION_LABEL, STATE_LABEL, STATE_TONE, actText, returnFocus, targetText, type Act } from './behaviour';

  let { projectId, hostId, hostLabel = '', canConfigure = false }: { projectId: string; hostId: string; hostLabel?: string; canConfigure?: boolean } = $props();

  const PAGE = 50;
  const noPermission = 'Requires the member or owner role';
  const STATES: { value: BehaviourState | ''; label: string }[] = [
    { value: '', label: 'All' },
    ...(['please_check', 'new', 'learned', 'accepted'] as const).map((value) => ({ value, label: STATE_LABEL[value] })),
  ];

  let result = $state.raw<BehaviourPage | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let stateFilter = $state<BehaviourState | ''>('');
  let offset = $state(0);
  let accepting = $state.raw<Act[] | null>(null);
  let taking = $state.raw<BehaviourAccept | null>(null);
  let takingBusy = $state(false);
  let notice = $state.raw<{ title: string; text: string; tone: 'success' | 'info' | 'error' } | null>(null);
  // Where the last action began, for the focus once its notice is closed.
  let from: { button: HTMLButtonElement; row: HTMLElement | null } | null = null;
  let seq = 0;
  let abort: AbortController | null = null;

  async function load() {
    const mine = ++seq;
    abort?.abort();
    const controller = (abort = new AbortController());
    loading = true;
    error = null;
    const res = await listBehaviour(projectId, { hostId, state: stateFilter, limit: PAGE, offset }, controller.signal);
    if (mine !== seq) return;
    if (res.error || !res.data) {
      loading = false;
      error = res.error?.error ?? 'The services could not be loaded.';
      return;
    }
    // An accept or a take back can empty the last page.
    if (offset > 0 && !res.data.data?.length) {
      offset = Math.max(0, offset - PAGE);
      return load();
    }
    result = res.data;
    loading = false;
  }

  $effect(() => {
    void [projectId, hostId];
    untrack(() => void load());
    return () => {
      seq++;
      abort?.abort();
    };
  });

  function filterBy(next: BehaviourState | '') {
    stateFilter = next;
    offset = 0;
    void load();
  }

  const began = (button: HTMLButtonElement) => (from = { button, row: button.closest('tr') });

  /** `text` is read after the list is loaded again. */
  async function report(title: string, text: () => string, tone: 'success' | 'info' | 'error' = 'success') {
    await load();
    notice = { title, text: text(), tone };
    // The button that was used may be gone: focus goes to what happened.
    await tick();
    const element = document.getElementById('services-notice');
    element?.scrollIntoView({ block: 'nearest' });
    element?.focus({ preventScroll: true });
  }

  const rows = $derived(result?.data ?? []);
  const unlisted = $derived((result?.unlisted ?? []).map((u) => ({ key: `${u.host_id} ${u.service}`, service: u.service })));
  const projectAccepts = $derived(result?.project_accepts ?? []);

  /** Where the thing is still accepted without `gone`, from what the list shows; '' when nowhere. */
  function acceptedStill(gone: BehaviourAccept): string {
    const same = (x: Pick<BehaviourAccept, 'service' | 'question' | 'target'>) => x.service === gone.service && x.question === gone.question && x.target === gone.target;
    if (projectAccepts.some((a) => a.id !== gone.id && same(a))) return 'every host';
    return rows.some((e) => same(e) && e.accept && e.accept.id !== gone.id) ? hostLabel || 'this host' : '';
  }

  const named = (a: BehaviourAccept) => `${a.service} ${actText(a.question, a.target)}`;

  async function takeBack() {
    const accept = taking;
    if (!accept || !canConfigure) return;
    takingBusy = true;
    const res = await takeBackBehaviour(projectId, accept.id);
    takingBusy = false;
    taking = null;
    if (res.error?.status === 404) void report('Already taken back', () => 'Somebody else took it back already.', 'info');
    else if (res.error) void report('Not taken back', () => res.error?.error || 'The accept could not be taken back.', 'error');
    else {
      void report('Taken back', () => {
        const still = acceptedStill(accept);
        return still ? `${named(accept)} is still accepted on ${still}.` : `${named(accept)} is judged again.`;
      });
    }
  }

  const confirmTakeBack = $derived.by(() => {
    if (!taking) return '';
    if (taking.host_id !== null && acceptedStill(taking) === 'every host') return `${named(taking)} stays accepted: it is also accepted on every host of this project.`;
    return `${named(taking)} is judged again and can be reported${taking.host_id === null ? ', on every host of this project' : ''}. Incidents already resolved stay resolved.`;
  });

  /** An entry the rules or the list would report; what is only learned needs no accept. */
  const acceptable = (e: BehaviourEntry) => e.state !== 'accepted' && (e.state !== 'learned' || Boolean(e.reported_at));

  const columns: DataTableColumn<BehaviourEntry>[] = [
    { key: 'service', label: 'Service', rowHeader: true },
    { key: 'what', label: 'What it does' },
    { key: 'state', label: 'State' },
    { key: 'last', label: 'Last seen' },
  ];
  const acceptColumns: DataTableColumn<BehaviourAccept>[] = [
    { key: 'service', label: 'Service', rowHeader: true },
    { key: 'what', label: 'What it does' },
    { key: 'when', label: 'Accepted' },
  ];
  const unlistedColumns: DataTableColumn<{ key: string; service: string }>[] = [{ key: 'service', label: 'Service', rowHeader: true }];
</script>

{#snippet what(question: BehaviourEntry['question'], target: string)}
  <span class="what">{QUESTION_LABEL[question] ?? question} <code class="literal">{targetText(question, target)}</code></span>
{/snippet}

<section class="services" aria-labelledby="services-title">
  <div class="head">
    <div>
      <h2 id="services-title" class="title" tabindex="-1">Services</h2>
      <p class="caption">What each service on this host starts, writes and connects to. Of the files a service writes, only system, login, network and start-up files are listed: a new file in the web folder is not one of them. A service is watched for seven days; after that, something new it starts, or a new one of those files it writes, is reported until you accept it. A new connection alone is not reported. It only alerts, nothing is stopped or blocked.</p>
      <p class="caption">Work inside one process, such as a PHP page reading the database, is not seen, nor are programs started by hand from a login. A monthly or yearly job is reported at its first run after the first week. Where sshd does not use PAM, what an administrator runs counts as sshd.</p>
    </div>
    <div class="filters">
      <div class="field">
        <label class="field-label" for="services-state">State</label>
        <Select id="services-state" class="state-filter" size="sm" options={STATES} value={stateFilter} onchange={filterBy} />
      </div>
      <Button variant="secondary" size="sm" onclick={() => load()} disabled={loading} {loading}>Refresh</Button>
    </div>
  </div>

  {#if result?.alerts === false}
    <Alert tone="info" title="Alerts are off for this project">
      WAFio records what services do here and opens no incident for it.
      {#if result.would_report > 0}
        {result.would_report === 1 ? '1 thing on this host that is not accepted has' : `${formatNumber(result.would_report)} things on this host that are not accepted have`} been reported, or would have been with alerts on. One incident can hold several, so this is not a number of incidents.
      {/if}
      {#snippet actions()}
        {#if canConfigure}<Button variant="secondary" size="sm" href={`${base}/projects/${projectId}/settings/general`}>Open Project settings</Button>{/if}
      {/snippet}
    </Alert>
  {/if}

  {#if (result?.please_check ?? 0) > 0}
    <p class="check">{formatNumber(result?.please_check ?? 0)} to check: seen in the first week and worth a look.</p>
  {/if}

  {#if notice}
    <div id="services-notice" tabindex="-1">
      <Alert
        tone={notice.tone}
        title={notice.title}
        message={notice.text}
        ondismiss={() => {
          notice = null;
          returnFocus(from, 'services-title');
        }}
      />
    </div>
  {/if}

  <DataTable
    stack
    density="compact"
    {rows}
    {columns}
    rowKey={(e) => e.id}
    caption="What the services of this host do"
    itemLabel="entries"
    total={result?.total ?? 0}
    {offset}
    limit={PAGE}
    onpage={(next) => {
      offset = next;
      void load();
    }}
    loading={loading && !result}
    {error}
    onretry={load}
    emptyTitle={stateFilter ? 'Nothing with this state' : 'No service has been seen yet'}
    emptyMessage={stateFilter ? 'Choose another state.' : 'Services appear once the host agent reports them. That needs host agent 2.4.0 or later and a host with systemd.'}
  >
    {#snippet cell(entry, column)}
      {#if column.key === 'service'}
        <code class="long literal">{entry.service}</code>
      {:else if column.key === 'what'}
        {@render what(entry.question, entry.target)}
      {:else if column.key === 'state'}
        <Badge tone={STATE_TONE[entry.state] ?? 'neutral'}>{STATE_LABEL[entry.state] ?? entry.state}</Badge>
        {#if entry.accept && entry.accept.host_id === null}<span class="muted block">on every host</span>{/if}
      {:else if column.key === 'last'}
        <DateTime value={entry.last_seen_at} format="date" />
        <span class="muted block">first <DateTime value={entry.first_seen_at} format="date" /></span>
      {/if}
    {/snippet}
    {#snippet actions(entry)}
      {#if acceptable(entry)}
        <Button
          variant="ghost"
          size="sm"
          disabled={!canConfigure}
          title={canConfigure ? undefined : noPermission}
          aria-label={`Accept as normal: ${entry.service} ${actText(entry.question, entry.target)}`}
          onclick={(event: MouseEvent) => {
            began(event.currentTarget as HTMLButtonElement);
            accepting = [{ id: entry.id, service: entry.service, question: entry.question, target: entry.target }];
          }}>Accept as normal…</Button
        >
      {:else if entry.accept}
        <Button
          variant="ghost"
          size="sm"
          disabled={!canConfigure}
          title={canConfigure ? undefined : noPermission}
          aria-label={`Take back: ${entry.service} ${actText(entry.question, entry.target)}`}
          onclick={(event: MouseEvent) => {
            began(event.currentTarget as HTMLButtonElement);
            taking = entry.accept ?? null;
          }}>Take back…</Button
        >
      {/if}
    {/snippet}
  </DataTable>

  {#if unlisted.length}
    <section class="part" aria-labelledby="unlisted-title">
      <h3 id="unlisted-title" class="subtitle">Services without a list</h3>
      <p class="caption">In the first week of each of these, the list of the service or the list of its host was full (200 for a service, 2,000 for a host). So nothing is learned for it, and only the built-in rules watch it.</p>
      <DataTable stack density="compact" rows={unlisted} columns={unlistedColumns} rowKey={(u) => u.key} caption="Services without a list" itemLabel="services" pageSize={10}>
        {#snippet cell(row)}<code class="long literal">{row.service}</code>{/snippet}
      </DataTable>
    </section>
  {/if}

  {#if projectAccepts.length}
    <section class="part" aria-labelledby="everywhere-title">
      <h3 id="everywhere-title" class="subtitle">Accepted on every host of this project</h3>
      <DataTable stack density="compact" rows={projectAccepts} columns={acceptColumns} rowKey={(a) => a.id} caption="Accepted on every host of this project" itemLabel="accepts" pageSize={10}>
        {#snippet cell(accept, column)}
          {#if column.key === 'service'}<code class="long literal">{accept.service}</code>
          {:else if column.key === 'what'}{@render what(accept.question, accept.target)}
          {:else}<DateTime value={accept.accepted_at} />{/if}
        {/snippet}
        {#snippet actions(accept)}
          <Button
            variant="ghost"
            size="sm"
            disabled={!canConfigure}
            title={canConfigure ? undefined : noPermission}
            aria-label={`Take back on every host: ${accept.service} ${actText(accept.question, accept.target)}`}
            onclick={(event: MouseEvent) => {
              began(event.currentTarget as HTMLButtonElement);
              taking = accept;
            }}>Take back…</Button
          >
        {/snippet}
      </DataTable>
    </section>
  {/if}
</section>

<ConfirmModal
  open={taking !== null}
  title="Take back this accept?"
  message={confirmTakeBack}
  confirmLabel="Take back"
  tone="warning"
  loading={takingBusy}
  onconfirm={takeBack}
  onclose={() => (taking = null)}
/>

{#if accepting}
  <AcceptBehaviour
    {projectId}
    host={hostLabel || undefined}
    acts={accepting}
    onclose={() => (accepting = null)}
    onaccepted={(count, resolved, allHosts) =>
      void report('Accepted as normal', () => `Accepted for ${allHosts ? 'every host of this project' : hostLabel || 'this host'}.${resolved ? ` ${resolved === 1 ? '1 incident' : `${formatNumber(resolved)} incidents`} resolved.` : ''}`)}
  />
{/if}

<style>
  .services { display: grid; gap: var(--sp-3); min-width: 0; }
  .head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: var(--sp-3); }
  .title { margin: 0; font-size: var(--fs-md); font-weight: var(--fw-semibold); }
  .subtitle { margin: 0; font-size: var(--fs-base); font-weight: var(--fw-semibold); }
  .caption { margin: var(--sp-1) 0 0; font-size: var(--fs-xs); color: var(--text-muted); max-width: 72ch; }
  .check { margin: 0; font-size: var(--fs-sm); color: var(--text-primary); }
  .filters { display: flex; flex-wrap: wrap; align-items: flex-end; gap: var(--sp-3); }
  .field { display: grid; gap: var(--sp-1); }
  .field-label { font-size: var(--fs-xs); color: var(--text-muted); }
  .field :global(.state-filter) { min-width: 9rem; }
  .part { display: grid; gap: var(--sp-2); min-width: 0; margin-top: var(--sp-3); }
  .what, .long { overflow-wrap: anywhere; }
  .muted { color: var(--text-muted); font-size: var(--fs-xs); }
  .block { display: block; }
  code { font-size: var(--fs-xs); }
</style>
