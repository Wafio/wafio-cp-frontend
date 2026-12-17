<!--
  OverviewSetup: the Get started checklist of the project overview. It follows the project's live state; the
  install command of the credential step is shown while no agent has connected yet.
-->
<script lang="ts">
  import type { SetupState, SetupStep } from '#lib/overview.js';
  import Button from '#lib/components/ui/Button.svelte';
  import Select from '#lib/components/ui/Select.svelte';

  const INSTALL_KINDS: { value: 'waf' | 'host'; label: string }[] = [
    { value: 'waf', label: 'WAF agent' },
    { value: 'host', label: 'Host agent' },
  ];

  let {
    checklist,
    nextStep,
    setup,
    command,
    copied,
    forceSetup,
    readOnly,
    installKind = $bindable(),
    onhide,
    oncopy,
  }: {
    checklist: { steps: SetupStep[]; complete: boolean; remaining: number };
    nextStep: SetupStep | null;
    setup: SetupState | null;
    command: string;
    copied: boolean;
    forceSetup: boolean;
    readOnly: boolean;
    installKind: 'waf' | 'host';
    onhide: () => void;
    oncopy: () => void;
  } = $props();
</script>

<section class="setup" id="get-started" aria-labelledby="setup-title">
  <div class="setup-head">
    <div>
      <h2 id="setup-title">Get started</h2>
      <p>{checklist.complete ? 'Every setup step is done.' : `${checklist.steps.length - checklist.remaining} of ${checklist.steps.length} steps done. The list follows the project's live state and disappears when every step is done.`}</p>
      {#if readOnly}
        <p class="setup-role">Your role is read-only: a project member or owner completes these steps.</p>
      {/if}
    </div>
    {#if forceSetup}<Button variant="ghost" size="sm" onclick={onhide}>Hide checklist</Button>{/if}
  </div>
  <ol class="steps">
    {#each checklist.steps as step, i (step.id)}
      <li class="step" class:done={step.done === true} class:current={nextStep?.id === step.id}>
        <span class="step-mark" aria-hidden="true">{step.done === true ? '✓' : i + 1}</span>
        <div class="step-body">
          <p class="step-title">{step.title} <span class="step-state">{step.done === true ? 'Done' : step.done === null ? 'Unknown: status could not be read' : step.waitingFor ? `Waiting for ${step.waitingFor}` : 'To do'}</span></p>
          {#if step.done !== true}
            <p class="step-desc">{step.description}</p>
            {#if step.action}<a class="step-link" href={step.action.href}>{step.action.label}</a>{/if}
          {/if}
          {#if step.id === 'credential' && setup?.credentials && !setup.agentsSeen}
            <div class="install">
              <div class="install-head">
                <p>Install command for credential <strong>{setup.credentialName ?? 'agent'}</strong></p>
                <label class="sr-only" for="overview-install-kind">Agent type</label>
                <Select id="overview-install-kind" size="sm" options={INSTALL_KINDS} bind:value={installKind} />
                <Button size="sm" variant="secondary" onclick={oncopy}>{copied ? 'Copied' : 'Copy'}</Button>
              </div>
              <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
              <pre class="command" tabindex="0" aria-label="Install command"><code>{command}</code></pre>
              <p class="install-note">Run it in the unpacked agent release, next to the bundle you downloaded when the credential was issued. The private key is shown only once: if the bundle is lost, issue a new credential. The installer also asks for the control plane address.</p>
            </div>
          {/if}
        </div>
      </li>
    {/each}
  </ol>
</section>

<style>
  .setup { border: 1px solid var(--border); border-left: 3px solid var(--accent); border-radius: var(--radius-lg); background: var(--bg-card); padding: var(--sp-4) var(--sp-5); }
  .setup-head { display: flex; justify-content: space-between; gap: var(--sp-4); align-items: flex-start; }
  .setup h2 { margin: 0 0 var(--sp-1); font-size: var(--fs-md); font-weight: var(--fw-semibold); }
  .setup-head p { margin: 0; font-size: var(--fs-sm); color: var(--text-secondary); }
  .setup-head .setup-role { margin-top: var(--sp-1); color: var(--text-muted); font-size: var(--fs-xs); }
  .steps { list-style: none; margin: var(--sp-4) 0 0; padding: 0; display: grid; gap: var(--sp-1); }
  .step { display: grid; grid-template-columns: 1.75rem minmax(0, 1fr); gap: var(--sp-3); padding: var(--sp-3) 0; border-top: 1px solid var(--border); }
  .step-mark {
    width: 1.75rem;
    height: 1.75rem;
    display: grid;
    place-items: center;
    border-radius: 50%;
    border: 1px solid var(--border-strong);
    font-size: var(--fs-xs);
    color: var(--text-secondary);
  }
  .step.done .step-mark { background: var(--success-tint); border-color: var(--success); color: var(--success); }
  .step.current .step-mark { border-color: var(--accent); color: var(--accent-dim); }
  .step-body { min-width: 0; }
  .step-title { margin: 0; font-weight: var(--fw-medium); display: flex; flex-wrap: wrap; gap: var(--sp-2); align-items: baseline; }
  .step.done .step-title { color: var(--text-secondary); font-weight: 400; }
  .step-state { font-size: var(--fs-xs); color: var(--text-muted); font-weight: 400; }
  .step-desc { margin: var(--sp-1) 0 var(--sp-2); font-size: var(--fs-sm); color: var(--text-secondary); line-height: 1.55; max-width: 76ch; }
  .step-link { font-size: var(--fs-sm); color: var(--accent-dim); }
  .install { margin-top: var(--sp-3); border: 1px solid var(--border); border-radius: var(--radius); background: var(--bg-tertiary); padding: var(--sp-3); }
  .install-head { display: flex; flex-wrap: wrap; align-items: center; gap: var(--sp-2); }
  .install-head p { margin: 0 auto 0 0; font-size: var(--fs-sm); color: var(--text-secondary); }
  .command { margin: var(--sp-2) 0; padding: var(--sp-3); background: var(--bg-code); border: 1px solid var(--border); border-radius: var(--radius); overflow-x: auto; font-size: var(--fs-xs); line-height: 1.6; }
  .install-note { margin: 0; font-size: var(--fs-xs); color: var(--text-muted); }
  @media (max-width: 760px) {
    .setup { padding: var(--sp-4); }
  }
</style>
