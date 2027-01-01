<!--
  BotCard: the bad bot protection of one application. The switch (proxy_config.bot_block), the challenge and login
  protection in force, the numbers of the last 7 days (each opens the decisions) and the programs, with "Add as good
  bot". A control plane without the bot score answers 404, and the card is then not shown.
-->
<script lang="ts">
  import { tick, untrack } from 'svelte';
  import { endBotExempt, getAppBots, markAppBotsSeen, setAppBotBlock, type AppBots, type BotProgram, type ProxyWarning } from '#lib/api.js';
  import { Alert, Badge, Button, ConfirmModal, DateTime, InlineError, Spinner, Switch } from '#lib/components/ui/index.js';
  import { toast } from '#lib/stores/toast.js';
  import type { FeedFilter } from '#lib/waf-live.js';
  import { botChallengeText, botNumberRows, botState, botStateText, programName, programVerdict, scoreBlocks, searchEngineNames, sightWarnings } from './bot-card';
  import { botSignLines, botSignRows, botSignText, parseBotSigns } from './decision-format';

  let {
    projectId,
    appId,
    canConfigure = false,
    mode = null,
    proxyWarnings = [],
    configHref,
    routingHref,
    decisionsHref,
    onaddgoodbot,
  }: {
    projectId: string;
    appId: string;
    canConfigure?: boolean;
    /** The route's Monitor or Block mode. */
    mode?: string | null;
    proxyWarnings?: readonly ProxyWarning[];
    configHref: string;
    routingHref: string;
    /** Link to the decisions of the last 7 days with this filter. */
    decisionsHref: (filter: Partial<FeedFilter>) => string;
    onaddgoodbot: (program: BotProgram) => void;
  } = $props();

  const FIRST_PROGRAMS = 10;

  let card = $state<AppBots | null>(null);
  let loading = $state(true);
  let error = $state('');
  let unsupported = $state(false);
  let saving = $state(false);
  let saveError = $state('');
  let confirmOpen = $state(false);
  let addEngines = $state(true);
  let switchOn = $state(false);
  let showAll = $state(false);
  /** The address whose exemption "End now" asks about. */
  let ending = $state('');
  let endingBusy = $state(false);
  let endError = $state('');
  let stateText = $state<HTMLElement | null>(null);
  let exemptTitle = $state<HTMLElement | null>(null);
  let epoch = 0;

  async function load() {
    const my = ++epoch;
    loading = true;
    error = '';
    const res = await getAppBots(projectId, appId);
    if (my !== epoch) return;
    loading = false;
    if (res.error || !res.data) {
      unsupported = res.error?.status === 404;
      error = res.error?.error || 'Could not load the bad bot protection.';
      return;
    }
    card = res.data;
    switchOn = res.data.bot_block === true;
    // Whoever can act on them has now seen the refused programs; the badges here stay until the next load.
    if (canConfigure && ((res.data.new ?? 0) > 0 || res.data.programs.some((p) => p.new))) void markAppBotsSeen(projectId, appId);
  }

  $effect(() => {
    void `${projectId}/${appId}`;
    untrack(() => {
      card = null;
      unsupported = false;
      saving = false;
      saveError = '';
      confirmOpen = false;
      showAll = false;
      ending = '';
      endingBusy = false;
      endError = '';
      void load();
    });
    return () => {
      epoch++;
    };
  });

  async function save(block: boolean | null, addSearchEngines?: boolean) {
    if (!card || saving) return;
    const my = epoch;
    saving = true;
    saveError = '';
    const res = await setAppBotBlock(projectId, appId, block, addSearchEngines);
    if (my !== epoch) return;
    saving = false;
    confirmOpen = false;
    if (res.error) {
      saveError = res.error.error || 'Could not save.';
      switchOn = card.bot_block === true;
      return;
    }
    card.bot_block = block;
    if (addSearchEngines) card.search_engines_missing = [];
    switchOn = block === true;
    toast.success('The agent applies it with its next configuration bundle.', 'Bad bot setting saved');
  }

  /** For a save whose button leaves the page: the focus goes to the text that says what holds now. */
  async function saveAndSayState(block: boolean | null, addSearchEngines?: boolean) {
    await save(block, addSearchEngines);
    if (saveError) return;
    await tick();
    stateText?.focus();
  }

  async function endExempt() {
    if (!card || !ending || endingBusy) return;
    const my = epoch;
    const network = ending;
    endingBusy = true;
    endError = '';
    const res = await endBotExempt(projectId, appId, network);
    if (my !== epoch) return;
    endingBusy = false;
    ending = '';
    // 404: it has ended already.
    if (res.error && res.error.status !== 404) {
      endError = res.error.error || 'Could not end it.';
      return;
    }
    card.bot_exempt = card.bot_exempt.filter((entry) => entry.network !== network);
    toast.success('The agent applies it with its next configuration bundle.', 'Exemption ended');
    await tick();
    (exemptTitle?.isConnected ? exemptTitle : stateText)?.focus();
  }

  function askToBlock() {
    addEngines = true;
    confirmOpen = true;
  }

  function flip(on: boolean) {
    if (on) askToBlock();
    else void save(false);
  }

  function cancelConfirm() {
    if (saving) return;
    confirmOpen = false;
    switchOn = card?.bot_block === true;
  }

  const current = $derived(botState(card?.bot_block));
  const rows = $derived(card ? botNumberRows(card, mode) : []);
  const blocking = $derived(card ? scoreBlocks(card, mode) : false);
  const anyNumber = $derived(card ? Object.values(card.numbers).some((n) => n.total > 0) : false);
  const programs = $derived(card ? (showAll ? card.programs : card.programs.slice(0, FIRST_PROGRAMS)) : []);
  const sight = $derived(sightWarnings(proxyWarnings));
  const engines = $derived(searchEngineNames(card?.search_engines_missing));

  const signsOf = (p: BotProgram) => botSignLines(parseBotSigns(p.signs), p.user_agent);
</script>

{#if !unsupported}
  <section class="bots" aria-labelledby="bots-title">
    <header>
      <h2 id="bots-title">Bad bots</h2>
      <p class="muted">Numbers and programs of the last 7 days.</p>
    </header>

    {#if loading && !card}
      <Spinner layout="block" tone="accent" label="Loading bad bot protection" />
    {:else if !card}
      <InlineError message={error} onretry={() => void load()} />
    {:else}
      {#if card.agent_bot_score === false}
        <Alert tone="warning" title="This agent does not score requests" message="The agent is older, or its engine is not built into it: an engine loaded as a separate library gives no bot score. Update the WAF agent of this application to the current official build, which has the engine built in. Until then no request gets a score and the score refuses nobody." />
      {/if}
      {#if sight.length}
        <Alert tone="warning" title="The agent may not see your visitors' addresses or HTTPS">
          <p>Bad bot protection counts by visitor address and judges browsers by what they send over HTTPS.</p>
          <ul>{#each sight as warning (warning.code)}<li>{warning.message}</li>{/each}</ul>
          {#snippet actions()}<Button variant="secondary" size="sm" href={routingHref}>Open the Routing tab</Button>{/snippet}
        </Alert>
      {/if}
      {#if mode === 'monitor'}
        <Alert tone="info" message="This application is in monitor mode: the score and the browser check only record, whatever is set here." />
      {/if}

      <div class="setting">
        {#if current === 'records'}
          <p class="state" tabindex="-1" bind:this={stateText}><Badge tone="neutral">Records only</Badge> {botStateText(card)}</p>
          <Button variant="primary" disabled={!canConfigure} loading={saving} onclick={askToBlock}>Start blocking bots</Button>
        {:else}
          <p class="state" tabindex="-1" bind:this={stateText}>{botStateText(card)}</p>
          <Switch label="Block bad bots" bind:checked={switchOn} onchange={flip} disabled={!canConfigure || saving} />
          {#if canConfigure}
            <Button variant="ghost" size="sm" disabled={saving} onclick={() => void saveAndSayState(null)}>Go back to records only</Button>
          {/if}
        {/if}
        {#if !canConfigure}<p class="muted">Members and owners of the project can change this.</p>{/if}
        {#if saveError}<InlineError message={saveError} />{/if}
        <details>
          <summary>What records only, off and on mean</summary>
          <dl>
            <dt>Records only</dt><dd>The score is written down. Visitors are treated as before.</dd>
            <dt>Off</dt><dd>With Challenge visitors on, the score chooses who gets the browser check. The score refuses nobody.</dd>
            <dt>On</dt><dd>A score of 100 or more is also refused, with status 403.</dd>
          </dl>
        </details>
        <p>{botChallengeText(card)} <a href={configHref}>Change on the Config tab</a></p>
        {#if card.login_protection_paths.length}
          <p>Login protection is on for {card.login_protection_paths.join(', ')}.</p>
        {:else}
          <Alert tone="warning" compact message="No path has login protection: guessing one account's password is not stopped. Turn it on under Path rules on the Config tab." />
        {/if}
        <p class="muted">The score does not stop a disguised browser or a patient scraper. It makes them slower and visible. The limit for pages is the flood limit, and the limit for passwords is login protection.</p>
      </div>

      {#if anyNumber}
        <div class="numbers">
          {#each rows as row (row.kind)}
            {@const n = card.numbers[row.kind]!}
            <section class="number" aria-labelledby="bots-{row.kind}">
              <h3 id="bots-{row.kind}">{row.title}</h3>
              <p class="total">
                {#if n.total}<a href={decisionsHref({ bot: row.kind })} aria-label="{n.total} requests, {row.title}: show them">{n.total.toLocaleString()}</a>{:else}0{/if}
              </p>
              <p class="muted">{row.note}</p>
              {#if n.total}
                <p class="split">
                  <a href={decisionsHref({ bot: row.kind, signedIn: 'true' })}>{n.signed_in.toLocaleString()} signed in</a>
                  <a href={decisionsHref({ bot: row.kind, signedIn: 'false' })}>{(n.total - n.signed_in).toLocaleString()} not signed in</a>
                </p>
                <ul class="signs">
                  {#each botSignRows(n.signs) as s (s.sign)}
                    <li>
                      <a href={decisionsHref({ bot: row.kind, sign: s.sign })}>{botSignText(s.sign)}</a>
                      <span>{s.total.toLocaleString()}{s.atLeast ? ' or more' : ''}{#if s.signed_in} <small>{s.signed_in.toLocaleString()}{s.atLeast ? ' or more' : ''} signed in</small>{/if}</span>
                    </li>
                  {/each}
                </ul>
              {/if}
            </section>
          {/each}
        </div>
        <p class="muted">A request with two signs is counted under both.</p>
      {:else}
        <p class="muted">No request reached a score of 50 and the browser check refused none in the last 7 days.</p>
      {/if}

      {#if card.bot_exempt.length}
        <div class="exempt">
          <h3 tabindex="-1" bind:this={exemptTitle}>Let in for now</h3>
          {#if endError}<InlineError message={endError} />{/if}
          <ul>
            {#each card.bot_exempt as entry, i (i)}
              <li>
                <span><code>{entry.network}</code> until <DateTime value={entry.until} /></span>
                {#if canConfigure}
                  <Button variant="ghost" size="sm" disabled={endingBusy} onclick={() => (ending = entry.network)}>End now<span class="sr-only">: {entry.network}</span></Button>
                {/if}
              </li>
            {/each}
          </ul>
        </div>
      {/if}

      <div class="programs">
        <h3>Programs</h3>
        <p class="muted">{blocking ? 'Refused clients' : 'Clients that would be refused'}, and clients that name or act like a program. The IP allow list does not help against the score: to let a program in, add it as a good bot.</p>
        {#if card.programs.length === 0}
          <p class="muted">No program was seen in the last 7 days.</p>
        {:else}
          <ul>
            {#each programs as p (`${p.user_agent}\n${p.address}`)}
              {@const verdict = programVerdict(p)}
              <li>
                <div class="program-head">
                  <strong>{programName(p)}</strong>
                  <Badge tone={verdict.tone}>{verdict.label}</Badge>
                  {#if p.new}<Badge tone="warning">New</Badge>{/if}
                  {#if p.search_engine}<Badge tone="neutral">Says it is {p.search_engine}</Badge>{/if}
                  {#if p.good_bot}<Badge tone="info">Good bot: {p.good_bot}</Badge>{/if}
                </div>
                <p class="mono">{p.address || 'No address'} · {p.method} {p.path}</p>
                <p class="mono muted">{p.user_agent || 'No User-Agent'}</p>
                {#if p.signs}<p>{signsOf(p).join('. ')}</p>{/if}
                <p class="muted">Last seen <DateTime value={p.last_seen} /></p>
                {#if canConfigure && !p.good_bot}
                  <Button variant="secondary" size="sm" onclick={() => onaddgoodbot(p)}>Add as good bot<span class="sr-only">: {programName(p)} at {p.address}</span></Button>
                {/if}
              </li>
            {/each}
          </ul>
          {#if card.programs.length > FIRST_PROGRAMS}
            <Button variant="ghost" size="sm" aria-expanded={showAll} onclick={() => (showAll = !showAll)}>{showAll ? 'Show fewer' : `Show all ${card.programs.length} programs`}</Button>
          {/if}
        {/if}
      </div>
    {/if}
  </section>
{/if}

<ConfirmModal
  open={confirmOpen}
  tone="warning"
  title="Block bad bots?"
  confirmLabel="Start blocking"
  loading={saving}
  onconfirm={() => void saveAndSayState(true, engines.length ? addEngines : undefined)}
  onclose={cancelConfirm}
>
  <p class="confirm">Requests with a score of 100 or more are refused with status 403{card?.challenge.enabled ? ', and the browser check refuses a browser that says a program drives it' : ''}. Look at the numbers of what would be blocked first. You can turn this off again here.</p>
  {#if engines.length}
    <label class="engines">
      <input type="checkbox" bind:checked={addEngines} disabled={saving} aria-describedby="bots-engines-note" />
      <span>Let search engines through: {engines.join(', ')}</span>
    </label>
    <p class="confirm" id="bots-engines-note" aria-live="polite">{addEngines ? 'They are added to Good bots of the policy this application uses and are recognised by their published addresses, not by name.' : 'A search engine that reads many pages of this site can then be refused.'}</p>
  {/if}
</ConfirmModal>

<ConfirmModal
  open={ending !== ''}
  tone="warning"
  title="End this exemption?"
  confirmLabel="End now"
  loading={endingBusy}
  onconfirm={() => void endExempt()}
  onclose={() => (ending = '')}
>
  <p class="confirm">Requests from {ending} are judged like all others again, as soon as the agent has its next configuration bundle.</p>
</ConfirmModal>

<style>
  .bots { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-lg); padding: var(--sp-4); display: flex; flex-direction: column; gap: var(--sp-4); min-width: 0; font-size: var(--fs-sm); color: var(--text-primary); overflow-wrap: anywhere; }
  h2 { margin: 0; font-size: var(--fs-md); }
  h3 { margin: 0; font-size: var(--fs-base); }
  p { margin: 0; line-height: 1.5; }
  a { color: var(--accent); }
  .muted { color: var(--text-muted); }
  .mono, code { font-family: var(--font-mono); font-size: var(--fs-xs); }
  .setting { display: flex; flex-direction: column; align-items: flex-start; gap: var(--sp-2); max-width: 75ch; }
  .setting > :global(.sw) { align-self: stretch; }
  .state:focus-visible, .exempt h3:focus-visible { outline: var(--ring-width) solid var(--ring-color); outline-offset: 2px; }
  .exempt { display: flex; flex-direction: column; gap: var(--sp-1); max-width: 75ch; }
  .exempt ul { list-style: none; margin: 0; padding: 0; }
  .exempt li { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: var(--sp-1) var(--sp-3); border-top: 1px solid var(--border); padding: var(--sp-1) 0; }
  summary { cursor: pointer; padding: var(--sp-2) 0; color: var(--text-secondary); }
  dl { margin: var(--sp-1) 0 0; }
  dt { font-weight: var(--fw-medium); }
  dd { margin: 0 0 var(--sp-2); color: var(--text-secondary); }
  .numbers { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(22rem, 100%), 1fr)); gap: var(--sp-4); }
  .number { display: flex; flex-direction: column; gap: var(--sp-1); border-top: 1px solid var(--border); padding-top: var(--sp-3); min-width: 0; }
  .total { font-size: var(--fs-xl); font-weight: var(--fw-medium); font-variant-numeric: tabular-nums; }
  .split { display: flex; flex-wrap: wrap; gap: var(--sp-1) var(--sp-3); }
  .signs { list-style: none; margin: var(--sp-1) 0 0; padding: 0; }
  .signs li { display: flex; justify-content: space-between; gap: var(--sp-3); padding: var(--sp-1) 0; border-top: 1px solid var(--border); }
  .signs span { flex: none; white-space: nowrap; text-align: right; font-variant-numeric: tabular-nums; color: var(--text-secondary); }
  .signs small { display: block; font-size: var(--fs-xs); }
  .programs { display: flex; flex-direction: column; align-items: flex-start; gap: var(--sp-2); }
  .programs ul { list-style: none; margin: 0; padding: 0; align-self: stretch; }
  .programs li { display: flex; flex-direction: column; align-items: flex-start; gap: var(--sp-1); border-top: 1px solid var(--border); padding: var(--sp-3) 0; }
  .program-head { display: flex; flex-wrap: wrap; align-items: center; gap: var(--sp-2); }
  .confirm { color: var(--text-secondary); }
  .engines { display: flex; align-items: center; gap: var(--sp-2); margin-top: var(--sp-2); min-height: 2.75rem; color: var(--text-primary); cursor: pointer; }
  .engines input { flex: none; width: 1.125rem; height: 1.125rem; }
  @media (max-width: 640px) {
    .bots :global(.btn) { min-height: 2.75rem; }
    summary, .split a, .signs a, .setting a { padding: var(--sp-3) 0; }
  }
</style>
