/**
 * "Tune false positive" hand-off: the application's
 * decision drawer links to Custom rules with
 *   ?create=tuning&app=&decision=&name=&path=&method=&skip_semantic=
 *   &field=…&from=&host=&signed_in=
 * (producer: tuningRuleSearch() in $lib/components/apps/decision-actions).
 * This module turns that query into the starting values of a new Engine
 * Tuning rule. The editor validates everything before it is saved.
 */
import type { CustomRule, CustomRuleCondition } from '#lib/api.js';
import type { ReadonlyURLSearchParams } from '$app/state';
import { cleanFields } from '#lib/tuning-target.js';

/** Query keys of the hand-off; removed from the URL once the editor opened. */
export const TUNING_PREFILL_KEYS = ['create', 'decision', 'name', 'path', 'method', 'skip_semantic', 'field', 'from', 'host', 'signed_in'] as const;

/** What the operator checks before saving a rule that came from a decision. */
export interface TuningSource {
  decision: string;
  from: string;
  host: string;
  path: string;
  signedIn: boolean;
}

export function tuningPrefillSource(params: ReadonlyURLSearchParams): TuningSource {
  const text = (key: string) => (params.get(key) ?? '').trim().slice(0, 2048);
  return {
    decision: /^\d{1,20}$/.test(text('decision')) ? text('decision') : '',
    from: text('from'),
    host: text('host'),
    path: text('path').split('?')[0],
    signedIn: params.get('signed_in') === '1',
  };
}

const MAX_LIST = 50;
const METHOD = /^[A-Z]{1,16}$/;
const LIST_ITEM = /^[A-Za-z0-9_:*.-]{1,64}$/;

function list(value: string | null): string[] {
  if (!value) return [];
  const items = value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => LIST_ITEM.test(item));
  return [...new Set(items)].slice(0, MAX_LIST);
}

export function wantsTuningPrefill(params: ReadonlyURLSearchParams): boolean {
  return params.get('create') === 'tuning';
}

/**
 * Starting values of the new tuning rule, as a rule the editor fills itself
 * from (open it in "create" mode), or null without `create=tuning`.
 */
export function tuningPrefillRule(params: ReadonlyURLSearchParams, appId: string): CustomRule | null {
  if (!wantsTuningPrefill(params)) return null;
  const path = (params.get('path') ?? '').trim().split('?')[0];
  const method = (params.get('method') ?? '').trim().toUpperCase();
  const decision = (params.get('decision') ?? '').trim();

  const scope: CustomRuleCondition[] = [];
  if (path.startsWith('/')) scope.push({ field: 'path', operator: 'equals', value: path.slice(0, 2048) });
  if (METHOD.test(method)) scope.push({ field: 'method', operator: 'equals', value: method });

  const name = (params.get('name') ?? '').trim().slice(0, 64) || `Tune detection on ${path || 'this application'}`.slice(0, 64);
  const description = /^\d{1,20}$/.test(decision) ? `False-positive tuning created from decision #${decision}.` : 'False-positive tuning created from a decision.';

  const fields = cleanFields(params.getAll('field'));
  const engines = list(params.get('skip_semantic'));

  return {
    id: '',
    app_id: appId,
    name,
    description,
    enabled: true,
    priority: 0,
    mode: 'tuning',
    conditions: scope,
    condition_logic: 'and',
    action: 'log',
    script: '',
    tuning: {
      scope: { logic: 'and', conditions: scope },
      target: { components: fields, match: 'exact' },
      // Without a field the editor asks what to leave unchecked before it takes these engines.
      effect: fields.length ? { skip_semantic_in_target: engines } : { skip_semantic: engines },
    },
    created_at: '',
    updated_at: '',
  };
}
