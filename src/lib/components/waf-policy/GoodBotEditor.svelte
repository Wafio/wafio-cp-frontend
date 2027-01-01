<!--
  GoodBotEditor: edits one good bot on a copy. "Add" or "Apply" writes it into the policy draft (it is saved with the
  policy). A secret is hashed here; only the hash enters the draft, and the typed value goes back to the caller once.
-->
<script lang="ts">
  import { tick, untrack } from 'svelte';
  import Alert from '#lib/components/ui/Alert.svelte';
  import Button from '#lib/components/ui/Button.svelte';
  import Field from '#lib/components/ui/Field.svelte';
  import InlineError from '#lib/components/ui/InlineError.svelte';
  import Modal from '#lib/components/ui/Modal.svelte';
  import Switch from '#lib/components/ui/Switch.svelte';
  import SecretInput from './SecretInput.svelte';
  import { MIN_SECRET_CHARS, goodBotIssues, isNameOnly, isSecretFieldName, orderSkips, secretProblem, sha256Hex, type GoodBotDraft, type GoodBotField, type GoodBotIssue } from './model';

  let {
    bot,
    isNew = false,
    readonly = false,
    page = undefined,
    refused = null,
    onapply,
    onclose
  }: {
    /** Entry to edit (copied on open). */
    bot: GoodBotDraft;
    isNew?: boolean;
    readonly?: boolean;
    /** The operator's page of a ready list entry. */
    page?: string;
    /** What the server said about this entry at the last save, and the field it named. */
    refused?: { field?: GoodBotField; message: string } | null;
    /** `secret` is what was typed or generated, '' when the stored one stays. */
    onapply: (bot: GoodBotDraft, secret: string) => void;
    onclose: () => void;
  } = $props();

  const uid = $props.id();
  let edit = $state<GoodBotDraft>(untrack(() => JSON.parse(JSON.stringify(bot))));
  let secret = $state('');
  let attempted = $state(false);
  let modal = $state<ReturnType<typeof Modal>>();
  const initial = untrack(() => JSON.stringify(bot));

  /** The entry as it would be applied. */
  function build(): GoodBotDraft {
    const headerName = edit.headerName.trim();
    const value = secret.trim();
    const next: GoodBotDraft = {
      ...edit,
      name: edit.name.trim(),
      userAgent: edit.userAgent.trim(),
      headerName,
      headerSha256: value ? sha256Hex(value) : headerName ? edit.headerSha256 : ''
    };
    if (isNameOnly(next)) next.skip = next.skip.filter((skip) => skip !== 'rate_limits');
    if (!isNameOnly(next) || !next.skip.includes('score')) next.skipPageLimits = false;
    return next;
  }

  const candidate = $derived(build());
  const nameOnly = $derived(isNameOnly(candidate));
  const dirty = $derived(secret !== '' || JSON.stringify(edit) !== initial);
  const issues = $derived.by((): GoodBotIssue[] => {
    const problem = secret.trim() ? secretProblem(secret) : null;
    const found: GoodBotIssue[] = [...(problem ? [{ field: 'secret' as const, message: problem }] : []), ...goodBotIssues(candidate)];
    // A stored name is left to the control plane, which has taken it; an entry that keeps it blocks no save here.
    if (candidate.headerName && candidate.headerName !== bot.headerName && !isSecretFieldName(candidate.headerName)) {
      found.push({ field: 'headerName', message: 'Events would show the value of this header. Use a name with "token" or "secret" in it, such as X-Bot-Token.' });
    }
    return found;
  });
  const err = (field: GoodBotField) =>
    (attempted ? issues.find((issue) => issue.field === field)?.message : undefined) ??
    (refused?.field === field && JSON.stringify(edit) === initial && !secret ? refused.message : undefined);

  function setSkip(value: string, on: boolean) {
    edit.skip = orderSkips(on ? [...edit.skip, value] : edit.skip.filter((skip) => skip !== value));
  }

  async function apply() {
    attempted = true;
    if (issues.length) {
      await tick();
      const form = document.getElementById(`${uid}-form`);
      const invalid = form?.querySelector<HTMLElement>('[aria-invalid="true"]') ?? form?.querySelector<HTMLElement>('[data-form-error]');
      invalid?.focus();
      return;
    }
    onapply(candidate, secret.trim());
  }
</script>

<Modal bind:this={modal} open={true} size="lg" title={isNew ? 'Add your own good bot' : `Good bot: ${bot.name}`} dirty={dirty && !readonly} {onclose}>
  <form id="{uid}-form" class="wp-stack" novalidate onsubmit={(event) => { event.preventDefault(); void apply(); }}>
    <Field label="Name" hint="Decisions record it as the good bot." error={err('name')} required>
      {#snippet children(c)}<input {...c} type="text" maxlength="100" data-autofocus bind:value={edit.name} disabled={readonly} />{/snippet}
    </Field>

    {#if edit.known}
      <p class="wp-note">
        Recognised by the addresses its operator publishes.
        {#if page}<a href={page} target="_blank" rel="noopener noreferrer">Operator's page</a>{/if}
      </p>
    {:else}
      <p class="wp-note">Fill in what the program can prove. A request is this program only when everything filled in holds.</p>
      <Field label="Address ranges" hint="One IP address or CIDR range per line." error={err('cidrs')} optional>
        {#snippet children(c)}<textarea {...c} class="wp-textarea is-short" rows="3" spellcheck="false" placeholder={'203.0.113.7\n198.51.100.0/24'} bind:value={edit.cidrs} disabled={readonly}></textarea>{/snippet}
      </Field>
      <div class="wp-grid">
        <Field label="Secret header name" hint="A name whose value events hide, on older agents too, such as X-Bot-Token. It counts only over HTTPS." error={err('headerName')} optional>
          {#snippet children(c)}<input {...c} type="text" class="wp-mono" spellcheck="false" autocomplete="off" placeholder="X-Bot-Token" bind:value={edit.headerName} disabled={readonly} />{/snippet}
        </Field>
        <Field
          label="Secret"
          hint={bot.headerSha256 ? 'A secret is set. Leave this empty to keep it, or set a new one.' : `At least ${MIN_SECRET_CHARS} characters, pasted or generated. Only its SHA-256 hash is saved.`}
          error={err('secret')}
          optional
        >
          {#snippet children(c)}<SecretInput {...c} label="secret" generate bind:value={secret} disabled={readonly} />{/snippet}
        </Field>
      </div>
      <Field label="User-Agent text" hint="Part of the User-Agent, letter case ignored. No pattern." error={err('userAgent')} optional>
        {#snippet children(c)}<input {...c} type="text" spellcheck="false" autocomplete="off" placeholder="SemrushBot" bind:value={edit.userAgent} disabled={readonly} />{/snippet}
      </Field>
      {#if nameOnly && candidate.userAgent}
        <Alert tone="warning" compact title="Anybody can send this User-Agent." message="A name alone never skips rate limits, and the bot score still counts {candidate.skipPageLimits ? 'logins and scans' : 'logins, scans, scraping and request volume'}." />
      {/if}
    {/if}
    <InlineError message={err('entry')} />

    <fieldset class="gb-skips">
      <legend>What it skips</legend>
      <Switch bind:checked={() => edit.skip.includes('score'), (on) => setSkip('score', on)} disabled={readonly}
        label="Bot score" hint={nameOnly ? 'Only the signs from identity and headers, because anybody can send a name.' : 'No bot score blocks it.'} />
      <Switch bind:checked={() => edit.skip.includes('challenge'), (on) => setSkip('challenge', on)} disabled={readonly}
        label="Challenge" hint={nameOnly ? 'Skips only the challenge for every visitor and the one for header signs.' : 'It gets no challenge page.'} />
      <Switch bind:checked={() => !nameOnly && edit.skip.includes('rate_limits'), (on) => setSkip('rate_limits', on)} disabled={readonly} locked={nameOnly}
        label="Rate limits" hint={nameOnly ? 'Needs address ranges or a secret header.' : 'No rate limit stops it.'} />
      {#if nameOnly && candidate.userAgent}
        {@const scoreSkipped = edit.skip.includes('score')}
        <Switch bind:checked={() => scoreSkipped && edit.skipPageLimits, (on) => (edit.skipPageLimits = on)} disabled={readonly} locked={!scoreSkipped}
          label="Also skip the page limits" hint={scoreSkipped ? 'The limits on request volume and page scraping.' : 'Needs “Bot score” above.'} />
        {#if candidate.skipPageLimits}
          <Alert tone="warning" compact message="Every program that sends this User-Agent then passes the page limits, whoever runs it." />
        {/if}
      {/if}
      <InlineError message={err('skip')} />
    </fieldset>
  </form>

  {#snippet footer()}
    <Button variant="secondary" onclick={() => (readonly ? onclose() : modal?.requestClose())}>{readonly ? 'Close' : 'Cancel'}</Button>
    {#if !readonly}<Button type="submit" form="{uid}-form">{isNew ? 'Add good bot' : 'Apply'}</Button>{/if}
  {/snippet}
</Modal>

<style>
  .gb-skips { margin: 0; padding: 0; border: 0; min-width: 0; display: flex; flex-direction: column; gap: var(--sp-2); }
  .gb-skips legend { padding: 0; font-size: var(--fs-sm); font-weight: var(--fw-semibold); color: var(--text-primary); }
</style>
