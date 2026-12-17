<!--
  PathUpstreamsEditor: the paths that go to a backend of their own (proxy_config.path_upstreams), one row for each.
  The order of the rows has no meaning, so rows cannot be moved: the longest path that matches a request wins.
  A row has the path, the type and address of the backend (as the main upstream), whether the path is removed
  before the request is forwarded, and for FastCGI the document root, the index and keep-open settings.
  Validation stays with the form model; `errors` holds what it found, by field.
-->
<script lang="ts">
  import { tick } from 'svelte';
  import { Button, Field, InlineError, Switch } from '#lib/components/ui/index.js';
  import SegmentedRadio from '../rules/SegmentedRadio.svelte';
  import {
    DEFAULT_FCGI_INDEX,
    FCGI_INDEX_HINT,
    FCGI_KEEP_CONN_HINT,
    PATH_UPSTREAMS_MAX,
    emptyPathUpstream,
    pathRowField,
    type PathRowKey,
    type PathUpstreamForm,
    type RouteErrors,
    type RouteField,
  } from './route-model';

  let {
    rows = $bindable([]),
    errors = {},
    idFor,
  }: {
    rows?: PathUpstreamForm[];
    errors?: RouteErrors;
    /** The id of the control of a field, as the form finds it to focus it. */
    idFor: (field: RouteField) => string;
  } = $props();

  const uid = $props.id();
  const hintId = `${uid}-hint`;
  const TYPES = [
    { value: 'http' as const, label: 'HTTP or unix socket' },
    { value: 'fcgi' as const, label: 'FastCGI' },
  ];

  const fieldId = (index: number, key: PathRowKey) => idFor(pathRowField(index, key));
  const fieldError = (index: number, key: PathRowKey) => errors[pathRowField(index, key)];

  async function add() {
    rows = [...rows, emptyPathUpstream()];
    await tick();
    document.getElementById(fieldId(rows.length - 1, 'path'))?.focus();
  }

  async function remove(index: number) {
    rows = rows.filter((_, i) => i !== index);
    await tick();
    document.getElementById(idFor('pathUpstreams'))?.focus();
  }
</script>

<fieldset class="paths" aria-describedby={hintId}>
  <legend>Backends by path</legend>
  <div class="paths-help" id={hintId}>
    <p>Send the requests under a path to another backend, such as a WebSocket server, a Node or Python service or a PHP site. Every other path goes to the upstream above.</p>
    <ul>
      <li>A path covers itself and everything below it: /app covers /app and /app/chat, not /apple. When two paths match, the longest one wins, so the order of the rows does not matter.</li>
      <li>WAFio still inspects the request first, under the path the visitor used, with the same rules, exceptions and rate limits.</li>
      <li>WebSocket works on a backend of the type HTTP or unix socket, also when the upstream above is FastCGI.</li>
      <li>The backend gets the full path, for example /api/users, unless you turn on Remove the path before forwarding.</li>
    </ul>
    <p>Examples: a WebSocket server on http://127.0.0.1:8080 at /app, an API on unix:/run/api.sock at /api, a PHP site on FastCGI unix:/run/php/blog.sock at /blog.</p>
  </div>

  {#if rows.length === 0}
    <p class="paths-empty">No paths. Every request goes to the upstream above.</p>
  {:else}
    <ol class="paths-list">
      {#each rows as row, index (index)}
        <li>
          <fieldset class="path-row">
            <legend>Backend {index + 1}{row.path.trim() ? `: ${row.path.trim()}` : ''}</legend>
            <div class="path-grid">
              <Field label="Path" id={fieldId(index, 'path')} required error={fieldError(index, 'path')} hint="Starts with /, such as /app.">
                {#snippet children(c)}
                  <input {...c} type="text" class="mono" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="/app" bind:value={row.path} />
                {/snippet}
              </Field>
              <div class="path-type">
                <span class="path-type-label" id={`${uid}-type-${index}`}>Backend type</span>
                <SegmentedRadio options={TYPES} bind:value={row.upstreamType} labelledby={`${uid}-type-${index}`} />
              </div>
              <div class="span-full">
                <Field
                  label={row.upstreamType === 'fcgi' ? 'FastCGI address' : 'Backend address'}
                  id={fieldId(index, 'upstreamAddr')}
                  required
                  error={fieldError(index, 'upstreamAddr')}
                  hint={row.upstreamType === 'fcgi'
                    ? 'unix:/run/php/blog.sock or 127.0.0.1:9000.'
                    : 'http:// or https:// address, or unix:/run/api.sock. Write http:// for a WebSocket server, not ws://.'}
                >
                  {#snippet children(c)}
                    <input
                      {...c}
                      type="text"
                      class="mono"
                      autocomplete="off"
                      spellcheck="false"
                      placeholder={row.upstreamType === 'fcgi' ? 'unix:/run/php/blog.sock' : 'http://127.0.0.1:8080'}
                      bind:value={row.upstreamAddr}
                    />
                  {/snippet}
                </Field>
              </div>
              <div class="span-full">
                <Switch bind:checked={row.stripPath} label="Remove the path before forwarding" hint="With /api, a request for /api/users reaches the backend as /users. Off, it gets /api/users." />
              </div>
              {#if row.upstreamType === 'fcgi'}
                <Field label="Document root" id={fieldId(index, 'fcgiDocRoot')} optional error={fieldError(index, 'fcgiDocRoot')} hint="Base path of SCRIPT_FILENAME.">
                  {#snippet children(c)}
                    <input {...c} type="text" class="mono" autocomplete="off" spellcheck="false" placeholder="/srv/blog" bind:value={row.fcgiDocRoot} />
                  {/snippet}
                </Field>
                <Field label="Index file" id={fieldId(index, 'fcgiIndex')} optional error={fieldError(index, 'fcgiIndex')} hint={FCGI_INDEX_HINT}>
                  {#snippet children(c)}
                    <input {...c} type="text" class="mono" autocomplete="off" spellcheck="false" placeholder={DEFAULT_FCGI_INDEX} bind:value={row.fcgiIndex} />
                  {/snippet}
                </Field>
                <div class="span-full">
                  <Switch bind:checked={row.fcgiKeepConn} label="Keep FastCGI connections open between requests" hint={FCGI_KEEP_CONN_HINT} />
                </div>
              {/if}
            </div>
            <div class="path-actions">
              <Button variant="ghost" size="sm" aria-label={`Remove backend ${index + 1}${row.path.trim() ? `, ${row.path.trim()}` : ''}`} onclick={() => void remove(index)}>Remove</Button>
            </div>
          </fieldset>
        </li>
      {/each}
    </ol>
  {/if}

  <div class="paths-add">
    <Button variant="secondary" size="sm" id={idFor('pathUpstreams')} disabled={rows.length >= PATH_UPSTREAMS_MAX} onclick={() => void add()}>Add a backend by path</Button>
    <span class="paths-count">{rows.length} / {PATH_UPSTREAMS_MAX}</span>
  </div>
  <InlineError id={`${uid}-error`} message={errors.pathUpstreams ?? ''} />
</fieldset>

<style>
  .paths { border: 0; padding: 0; margin: 0; min-width: 0; display: flex; flex-direction: column; gap: var(--sp-3); }
  legend { padding: 0; font-size: var(--fs-sm); font-weight: var(--fw-semibold); color: var(--text-primary); }
  .paths-help { display: flex; flex-direction: column; gap: var(--sp-2); font-size: var(--fs-sm); color: var(--text-muted); line-height: 1.5; }
  .paths-help p, .paths-help ul, .paths-empty { margin: 0; }
  .paths-help ul { padding-left: var(--sp-5); display: flex; flex-direction: column; gap: var(--sp-1); }
  .paths-empty { font-size: var(--fs-sm); color: var(--text-muted); }
  .paths-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--sp-3); }
  .path-row { margin: 0; min-width: 0; padding: var(--sp-3) var(--sp-4); border: 1px solid var(--border); border-radius: var(--radius-lg); background: var(--bg-secondary); display: flex; flex-direction: column; gap: var(--sp-3); }
  .path-row legend { padding: 0 var(--sp-1); font-weight: var(--fw-medium); overflow-wrap: anywhere; }
  .path-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--sp-4); }
  .path-type { display: flex; flex-direction: column; align-items: flex-start; gap: var(--sp-1); min-width: 0; }
  .path-type-label { font-size: var(--fs-sm); font-weight: var(--fw-medium); color: var(--text-secondary); }
  .span-full { grid-column: 1 / -1; min-width: 0; }
  .path-actions { display: flex; justify-content: flex-end; }
  .paths-add { display: flex; align-items: center; gap: var(--sp-3); }
  .paths-count { font-size: var(--fs-xs); color: var(--text-muted); font-variant-numeric: tabular-nums; }
  @media (max-width: 760px) {
    .path-grid { grid-template-columns: minmax(0, 1fr); }
    .path-row { padding: var(--sp-3); }
    .paths :global(.btn), .path-type :global(.seg-opt) { min-height: 44px; }
  }
</style>
