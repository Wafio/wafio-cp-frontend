<!--
  GoodBotsSection: the programs let through the bot score, the challenge and rate limits (bot_protection.good_bots),
  and the older allowlists, which keep their keys and effect. Edits are saved with the policy.
-->
<script lang="ts">
  import { tick, untrack } from 'svelte';
  import Badge from '#lib/components/ui/Badge.svelte';
  import Button from '#lib/components/ui/Button.svelte';
  import EmptyState from '#lib/components/ui/EmptyState.svelte';
  import Field from '#lib/components/ui/Field.svelte';
  import InlineError from '#lib/components/ui/InlineError.svelte';
  import Modal from '#lib/components/ui/Modal.svelte';
  import Spinner from '#lib/components/ui/Spinner.svelte';
  import KeyRevealModal from '#lib/components/KeyRevealModal.svelte';
  import { getDefaultJA4Allowlist, getGoodBots, type GoodBotsInfo, type KnownGoodBot } from '#lib/api.js';
  import { EMPTY, formatDateTime, formatRelative } from '#lib/format.js';
  import GoodBotEditor from './GoodBotEditor.svelte';
  import PolicySection from './PolicySection.svelte';
  import ReferenceListModal from './ReferenceListModal.svelte';
  import { MAX_GOOD_BOTS, goodBotProof, goodBotSkips, isNameOnly, knownGoodBot, newGoodBot, splitLines, type GoodBotDraft } from './model';
  import { fieldId } from './validate';
  import type { WafPolicyForm } from './waf-policy-form.svelte';

  let { form, readonly = false, projectId = '', appId = '' }: { form: WafPolicyForm; readonly?: boolean; projectId?: string; appId?: string } = $props();

  const bot = $derived(form.draft.bot);
  const bots = $derived(bot.goodBots);
  const hasJa3 = $derived(bot.ja3Blocklist.trim() !== '' || bot.ja3Allowlist.trim() !== '' || form.baseline.bot.ja3Blocklist.trim() !== '' || form.baseline.bot.ja3Allowlist.trim() !== '');

  // A ready list older than this is flagged; the control plane keeps using the last good one.
  const STALE_MS = 7 * 24 * 60 * 60 * 1000;

  let info = $state.raw<GoodBotsInfo | null>(null);
  let loading = $state(false);
  let loadError = $state('');
  let request = 0;

  async function load() {
    if (!projectId) return;
    const token = ++request;
    loading = true;
    loadError = '';
    const res = await getGoodBots(projectId, appId || undefined);
    if (token !== request) return;
    loading = false;
    if (res.data) info = res.data;
    else loadError = `Could not load the ready list and the last-seen times${res.error?.error ? `: ${res.error.error.replace(/\.$/, '')}` : ''}.`;
  }
  $effect(() => {
    void [projectId, appId];
    untrack(() => {
      info = null;
      void load();
    });
  });

  const catalog = $derived(info?.catalog ?? []);
  const listOf = (entry: GoodBotDraft): KnownGoodBot | undefined => (entry.known ? catalog.find((item) => item.id === entry.known) : undefined);

  let picking = $state(false);
  let editing = $state<{ index: number | null; bot: GoodBotDraft } | null>(null);
  let removed = $state<{ index: number; bot: GoodBotDraft } | null>(null);
  let undoButton = $state<HTMLButtonElement>();
  // A save, Discard or reload replaces these; what was removed before is then not to be brought back.
  $effect(() => {
    void [form.draft, form.baseline];
    removed = null;
  });
  const undoable = $derived(removed && !bots.some((entry) => entry.id === removed?.bot.id) ? removed : null);
  const focusRow = (index: number) => document.getElementById(fieldId(`bot.goodBots.${index}.edit`))?.focus();
  let reveal = $state<{ name: string; header: string; secret: string } | null>(null);
  let showJa4 = $state(false);

  function addKnown(item: KnownGoodBot) {
    form.draft.bot.goodBots.push(knownGoodBot(item, bots));
  }

  function apply(next: GoodBotDraft, secret: string) {
    if (!editing) return;
    if (editing.index === null) form.draft.bot.goodBots.push(next);
    else form.draft.bot.goodBots[editing.index] = next;
    editing = null;
    if (secret) reveal = { name: next.name, header: next.headerName, secret };
  }

  async function remove(index: number) {
    const [entry] = form.draft.bot.goodBots.splice(index, 1);
    removed = { index, bot: JSON.parse(JSON.stringify(entry)) };
    await tick();
    if (undoButton) undoButton.focus();
    else focusRow(Math.min(index, bots.length - 1));
  }

  async function undo() {
    if (!undoable) return;
    const at = Math.min(undoable.index, form.draft.bot.goodBots.length);
    form.draft.bot.goodBots.splice(at, 0, undoable.bot);
    removed = null;
    await tick();
    focusRow(at);
  }

  const entries = (text: string) => {
    const n = splitLines(text).length;
    return n === 0 ? 'None added' : `${n} added`;
  };

  async function loadJa4Allowlist() {
    const res = await getDefaultJA4Allowlist();
    return res.data ? { items: res.data.items.map((item) => ({ value: item.fingerprint, note: item.comment })), source: res.data.source } : { error: res.error?.error ?? 'Could not load the list.' };
  }
</script>

<PolicySection id="good-bots" title="Good bots" description="Programs let through the bot score, the challenge and, where you choose, rate limits. Detection engines, upload scan, path blocks, access and custom rules, body limits, login protection and IP reputation blocks still apply to them. Bot protection set to Block lets a program through that proves itself and skips the bot score; one named only by its User-Agent it still refuses." {form}>
  {#snippet aside()}
    <span class="wp-muted gb-count">{bots.length} / {MAX_GOOD_BOTS}</span>
  {/snippet}

  {#if undoable}
    <div class="gb-undo" role="status">
      <span>Removed <code>{undoable.bot.name}</code>. It is deleted when you save.</span>
      <button type="button" class="wp-link-button" bind:this={undoButton} onclick={undo}>Undo</button>
    </div>
  {/if}

  {#if loading}<Spinner label="Loading the ready list and last-seen times" layout="block" />{/if}
  <InlineError message={loadError} onretry={() => void load()} retrying={loading} />

  {#if bots.length === 0}
    <EmptyState title="No good bots" message="Add a search engine or monitor from the ready list, or a program of your own." level={4} compact />
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div class="wp-table-wrap gb-box" role="region" aria-label="Good bots" tabindex="0">
      <table class="wp-table gb-table">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Proof</th>
            <th scope="col">Strength</th>
            <th scope="col">Skips</th>
            <th scope="col">Last seen</th>
            <th scope="col">Age of the list</th>
            <th scope="col"><span class="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {#each bots as entry, index (index)}
            {@const problem = form.error(`bot.goodBots.${index}`)}
            {@const list = listOf(entry)}
            {@const seen = info?.last_seen?.[entry.name]}
            <tr>
              <th scope="row">
                {entry.name || EMPTY}
                {#if problem}<span class="wp-cell-error">{problem}</span>{/if}
              </th>
              <td data-label="Proof">
                {goodBotProof(entry)}
                {#if list}<br /><a href={list.page} target="_blank" rel="noopener noreferrer">Operator's page <span class="sr-only">for {entry.name}</span></a>{/if}
              </td>
              <td data-label="Strength">
                {#if isNameOnly(entry)}<Badge tone="warning">Weak</Badge>{:else}<Badge tone="success">Strong</Badge>{/if}
              </td>
              <td data-label="Skips">{goodBotSkips(entry).join(', ') || 'Nothing'}</td>
              <td data-label="Last seen">
                {#if !info}<span class="wp-muted">Unknown</span>
                {:else if !seen}<span class="wp-muted">Not seen</span>
                {:else}<time datetime={seen} title={formatDateTime(seen)}>{formatRelative(seen)}</time>{/if}
              </td>
              <td data-label="Age of the list">
                {#if !entry.known}<span class="wp-muted">{EMPTY}</span>
                {:else if !list}<span class="wp-muted">Unknown</span>
                {:else if !list.list_fetched_at}<Badge tone="warning">Not fetched yet</Badge>
                {:else}
                  <time datetime={list.list_fetched_at} title="Fetched {formatDateTime(list.list_fetched_at)}">{formatRelative(list.list_fetched_at)}</time>
                  {#if Date.now() - Date.parse(list.list_fetched_at) > STALE_MS}<Badge tone="warning">Over 7 days</Badge>{/if}
                {/if}
              </td>
              <td>
                <div class="gb-actions">
                  <Button variant="secondary" size="sm" id={fieldId(`bot.goodBots.${index}.edit`)} onclick={() => (editing = { index, bot: entry })}>
                    {readonly ? 'View' : 'Edit'} <span class="sr-only">{entry.name}</span>
                  </Button>
                  {#if !readonly}
                    <Button variant="ghost" size="sm" onclick={() => remove(index)}>Remove <span class="sr-only">{entry.name}</span></Button>
                  {/if}
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  {#if form.error('bot.goodBots')}<p class="wp-cell-error" role="alert">{form.error('bot.goodBots')}</p>{/if}

  {#if !readonly}
    <div class="gb-add">
      <Button variant="secondary" onclick={() => (picking = true)} disabled={bots.length >= MAX_GOOD_BOTS || !projectId}>Add a known bot</Button>
      <Button variant="secondary" onclick={() => (editing = { index: null, bot: newGoodBot() })} disabled={bots.length >= MAX_GOOD_BOTS}>Add your own</Button>
      {#if bots.length >= MAX_GOOD_BOTS}<span class="wp-note wp-muted">The limit is {MAX_GOOD_BOTS} good bots.</span>{/if}
    </div>
  {/if}

  <h4 class="wp-subhead">Older lists</h4>
  <p class="wp-note gb-older-note">These lists go by a name or a TLS fingerprint, which a client can copy.</p>
  <div class="wp-grid">
    <Field label="Challenge allowlist" hint="User-Agent substrings (case-insensitive), one per line, that skip the challenge. Unless the application's Bad bots card says Records only, they skip only the check of every visitor, and a score of 50 or more still gets the check. Empty = the 17 built-in crawlers. Entries match the User-Agent only, unless an application has Check the address of search engines on (routing settings): there an entry that names Googlebot or Bingbot also needs an address in the published ranges of that crawler, where the agent has them (Bing publishes no IPv6 ranges)." id={fieldId('challenge.goodBotAllowlist')} optional class="wp-span-2">
      {#snippet children(c)}<textarea {...c} class="wp-textarea" rows="4" spellcheck="false" placeholder={'Googlebot\nbingbot\nDuckDuckBot'} bind:value={form.draft.challenge.goodBotAllowlist} disabled={readonly}></textarea>{/snippet}
    </Field>
    <Field label="User-Agent allowlist" hint="Bot protection does not count a matching User-Agent as a sign of a bot. What the client does still counts. {entries(bot.uaAllowlist)}." error={form.error('bot.uaAllowlist')} id={fieldId('bot.uaAllowlist')}>
      {#snippet children(c)}<textarea {...c} class="wp-textarea" rows="4" spellcheck="false" placeholder={'Googlebot\nbingbot'} bind:value={form.draft.bot.uaAllowlist} disabled={readonly}></textarea>{/snippet}
    </Field>
    <Field label="JA4 allowlist" hint={`TLS fingerprints that Bot protection does not count as a sign of a bot, one per line. What the client does still counts. ${entries(bot.ja4Allowlist)}. ${form.note('bot.ja4Allowlist')}`} error={form.error('bot.ja4Allowlist')} id={fieldId('bot.ja4Allowlist')}>
      {#snippet labelExtra()}<button type="button" class="wp-link-button" onclick={() => (showJa4 = true)}>Built-in list</button>{/snippet}
      {#snippet children(c)}<textarea {...c} class="wp-textarea" rows="4" spellcheck="false" placeholder="t13d1516h2_8daaf6152771_b92d69e0f5f8" bind:value={form.draft.bot.ja4Allowlist} disabled={readonly}></textarea>{/snippet}
    </Field>
    {#if hasJa3}
      <Field label="JA3 allowlist" hint="JA3 (MD5) hashes, one per line. {entries(bot.ja3Allowlist)}." error={form.error('bot.ja3Allowlist')} id={fieldId('bot.ja3Allowlist')} class="wp-span-2">
        {#snippet children(c)}<textarea {...c} class="wp-textarea is-short" rows="3" spellcheck="false" bind:value={form.draft.bot.ja3Allowlist} disabled={readonly}></textarea>{/snippet}
      </Field>
    {/if}
  </div>
</PolicySection>

<Modal open={picking} size="lg" title="Add a known bot" onclose={() => (picking = false)}>
  <p class="wp-note">These operators publish the addresses their programs send from. The control plane fetches them, and a request is the program only from those addresses.</p>
  {#if loading}
    <Spinner label="Loading the ready list" layout="block" />
  {:else if loadError}
    <InlineError message={loadError} onretry={() => void load()} />
  {:else if catalog.length === 0}
    <EmptyState title="The ready list is empty" message="Update the control plane, or add the program with “Add your own”." level={3} compact />
  {:else}
    <ul class="gb-catalog">
      {#each catalog as item (item.id)}
        {@const added = bots.some((entry) => entry.known === item.id)}
        <li>
          <span class="gb-catalog-name">
            {item.name}
            <a href={item.page} target="_blank" rel="noopener noreferrer">Operator's page <span class="sr-only">for {item.name}</span></a>
          </span>
          <Button variant="secondary" size="sm" disabled={added || bots.length >= MAX_GOOD_BOTS} onclick={() => addKnown(item)}>
            {added ? 'Added' : 'Add'} <span class="sr-only">{item.name}</span>
          </Button>
        </li>
      {/each}
    </ul>
  {/if}
  {#snippet footer()}<Button variant="primary" onclick={() => (picking = false)}>Done</Button>{/snippet}
</Modal>

{#if editing}
  <GoodBotEditor bot={editing.bot} isNew={editing.index === null} {readonly} page={listOf(editing.bot)?.page}
    refused={form.refused?.path === `bot.goodBots.${editing.index}` ? form.refused : null} onapply={apply} onclose={() => (editing = null)} />
{/if}

{#if reveal}
  <KeyRevealModal
    title="Secret of {reveal.name}"
    description="The program sends it in the header {reveal.header}. It works once you save the policy."
    value={reveal.secret}
    onclose={() => (reveal = null)}
  />
{/if}

{#if showJa4}
  <ReferenceListModal open={true} title="Built-in JA4 allowlist" description="TLS fingerprints of common browsers, for reference. WAFio applies only the ones you add to your own list." load={loadJa4Allowlist} onclose={() => (showJa4 = false)} />
{/if}

<style>
  .gb-count { font-size: var(--fs-sm); }
  .gb-undo {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--sp-3);
    margin-bottom: var(--sp-3);
    padding: var(--sp-2) var(--sp-3);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--bg-secondary);
    font-size: var(--fs-sm);
    color: var(--text-secondary);
  }
  .gb-undo code { font-family: var(--font-mono); color: var(--text-primary); overflow-wrap: anywhere; }
  .gb-table a { font-size: var(--fs-xs); }
  .gb-actions { display: flex; flex-direction: column; align-items: flex-end; gap: var(--sp-1); }
  .gb-table th, .gb-table td { padding-inline: var(--sp-2); }
  /* The cells with typed text break anywhere; the fixed words of the other columns stay whole. */
  .gb-table th, .gb-table td[data-label='Proof'] { overflow-wrap: anywhere; }
  /* The box also narrows beside the sidebar, so the rows stack by its width, not by the screen's. */
  .gb-box { container-type: inline-size; }
  @container (max-width: 640px) {
    .gb-table thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
    .gb-table, .gb-table tbody, .gb-table tr, .gb-table th, .gb-table td { display: block; }
    .gb-table tbody tr { border-bottom: 1px solid var(--border); padding: var(--sp-2) 0; }
    .gb-table tbody tr:last-child { border-bottom: 0; }
    .gb-table th, .gb-table td { border-bottom: 0; padding: var(--sp-1) var(--sp-3); }
    .gb-table td[data-label]::before { content: attr(data-label) ': '; color: var(--text-muted); }
    .gb-actions { flex-direction: row; align-items: center; gap: var(--sp-2); }
  }
  .gb-add { display: flex; flex-wrap: wrap; align-items: center; gap: var(--sp-3); margin-top: var(--sp-4); }
  .gb-older-note { margin-bottom: var(--sp-3); }
  .gb-catalog { list-style: none; margin: var(--sp-3) 0 0; padding: 0; }
  .gb-catalog li { display: flex; align-items: center; justify-content: space-between; gap: var(--sp-3); padding: var(--sp-2) 0; border-bottom: 1px solid var(--border); }
  .gb-catalog li:last-child { border-bottom: 0; }
  .gb-catalog-name { display: flex; flex-direction: column; min-width: 0; font-size: var(--fs-sm); color: var(--text-primary); }
  .gb-catalog-name a { font-size: var(--fs-xs); }
  @media (max-width: 640px) {
    .gb-undo button, .gb-actions :global(.btn), .gb-add :global(.btn), .gb-catalog :global(.btn) { min-height: 2.75rem; }
  }
</style>
