import { withPage } from './internal';
import { api, type PageMeta, type PageParams } from './client';

export interface CustomRuleCondition {
  field: string;
  operator: string;
  value: string;
  negate?: boolean;
  case_sensitive?: boolean;
  transforms?: string[];
  body_scope?: 'all' | 'key' | 'value'; // json fields only
  /** The condition also holds for any one value of its target. Absent = false; an update without it keeps the stored value. */
  each_value?: boolean;
}

export interface CustomRuleTuningEffect {
  skip_semantic?: string[]; // engine names or "*"
  /** Engines that do not read the value of the fields in `target.components`. Excludes the other keys. No "*". */
  skip_semantic_in_target?: string[];
  /** A stored `crs_only` or `semantic_only` (version 1) is read as `default`; the editor never writes them. */
  scan_mode?: 'default' | 'both' | 'disabled' | 'semantic_only' | 'crs_only';
  /** `log`: a detection that would block is recorded as LOG and the request goes on. */
  action?: 'log';
  /** Version 1 key, read and never written: the control plane turns it into `action` or drops it. */
  weaken?: {
    score_multiplier?: number;
    threshold_delta?: { block?: number; log?: number };
  };
}

export interface CustomRuleTuning {
  scope: { logic: 'and' | 'or'; conditions: CustomRuleCondition[] };
  /** Read only with `effect.skip_semantic_in_target`; otherwise the effect covers the whole request. */
  target: { components: string[]; match: 'exact' | 'prefix' | 'regex' | 'any' };
  effect: CustomRuleTuningEffect;
}

export interface CustomRuleDryRunSample {
  method: string;
  path: string;
  query: string;
  ip: string;
  country: string;
  user_agent: string;
  body: string;
  headers: Record<string, string>;
  cookies: Record<string, string>;
  content_type: string;
}

export interface CustomRuleDryRunResult {
  matched: boolean;
  action: string;
  trace?: string[];
  uncertain?: boolean; // the agent may skip a condition the server read
}

export type CustomRuleMode = 'gui' | 'script' | 'tuning';

export interface CustomRule {
  id: string;
  app_id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  mode: CustomRuleMode;
  conditions: CustomRuleCondition[];
  condition_logic: 'and' | 'or';
  action: 'block' | 'allow' | 'challenge' | 'log';
  script: string;
  tuning?: CustomRuleTuning;
  created_at: string;
  updated_at: string;
  /**
   * Computed per response: why a regex of the rule (condition or
   * tuning target) is invalid or too complex; "" or absent when usable.
   * Agents drop such a rule at bundle load.
   */
  regex_error?: string;
  /**
   * Computed per response: which condition has a field, operator or transform
   * name that agents do not know; "" or absent when none. A save that sends the
   * conditions corrects an operator or transform that differs in case or spaces.
   */
  spelling_error?: string;
  /** Update answer only: the operator and transform names the save corrected. */
  spelling_corrected?: string;
  /** Update answer only: which conditions lost each_value because the request did not send it. */
  each_value_note?: string;
}

export interface CreateCustomRuleBody {
  name: string;
  description?: string;
  enabled?: boolean;
  priority?: number;
  mode: CustomRuleMode;
  conditions?: CustomRuleCondition[];
  condition_logic?: 'and' | 'or';
  action: 'block' | 'allow' | 'challenge' | 'log';
  script?: string;
  tuning?: CustomRuleTuning;
}

export function listCustomRules(projectId: string, appId: string, page?: PageParams) {
  return api<{ rules: CustomRule[] } & PageMeta>(withPage(`/api/projects/${projectId}/apps/${appId}/custom-rules`, page));
}

export function createCustomRule(projectId: string, appId: string, body: CreateCustomRuleBody) {
  return api<CustomRule>(`/api/projects/${projectId}/apps/${appId}/custom-rules`, {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function updateCustomRule(projectId: string, appId: string, ruleId: string, body: Partial<CreateCustomRuleBody>) {
  return api<CustomRule>(`/api/projects/${projectId}/apps/${appId}/custom-rules/${ruleId}`, {
    method: 'PUT',
    body: JSON.stringify(body),
  });
}

export function deleteCustomRule(projectId: string, appId: string, ruleId: string) {
  return api<{ ok: boolean }>(`/api/projects/${projectId}/apps/${appId}/custom-rules/${ruleId}`, {
    method: 'DELETE',
  });
}

export function validateCustomScript(projectId: string, appId: string, script: string) {
  return api<{ ok: boolean; error?: string }>(`/api/projects/${projectId}/apps/${appId}/custom-rules/validate`, {
    method: 'POST',
    body: JSON.stringify({ script }),
  });
}

export function validateCustomGUIRule(
  projectId: string,
  appId: string,
  conditions: CustomRuleCondition[],
  condition_logic: string,
  action: string,
  sample_request?: Record<string, unknown>,
  /** The stored rule being edited. */
  rule_id?: string
) {
  return api<CustomRuleDryRunResult>(
    `/api/projects/${projectId}/apps/${appId}/custom-rules/validate-gui`,
    {
      method: 'POST',
      body: JSON.stringify({ conditions, condition_logic, action, sample_request, rule_id }),
    }
  );
}

export function validateTuningRule(
  projectId: string,
  appId: string,
  tuning: CustomRuleTuning,
  sample_request?: Record<string, unknown>
) {
  return api<CustomRuleDryRunResult>(
    `/api/projects/${projectId}/apps/${appId}/custom-rules/validate-gui`,
    {
      method: 'POST',
      body: JSON.stringify({ mode: 'tuning', tuning, sample_request }),
    }
  );
}
