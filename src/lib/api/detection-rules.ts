import { withPage } from './internal';
import { api, type PageMeta, type PageParams } from './client';

export interface RuleCondition {
  field: string;
  op: string;
  value: string | number | boolean | (string | number | boolean)[];
}

export interface DetectionRule {
  id: string;
  project_id: string;
  name: string;
  description: string;
  enabled: boolean;
  built_in: boolean;
  action: 'suppress' | 'escalate' | 'downgrade' | 'tag';
  conditions: RuleCondition[];
  severity_override?: number;
  priority: number;
  tags: string[];
  hit_count: number;
  last_hit_at?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateDetectionRuleBody {
  host_id: string;
  name: string;
  description?: string;
  enabled?: boolean;
  action: 'suppress' | 'escalate' | 'downgrade' | 'tag';
  conditions: RuleCondition[];
  severity_override?: number;
  priority?: number;
  tags?: string[];
}

export function listDetectionRules(projectId: string, hostId: string, page?: PageParams) {
  return api<{ rules: DetectionRule[] } & PageMeta>(
    withPage(`/api/projects/${projectId}/host/trace/rules?host_id=${encodeURIComponent(hostId)}`, page)
  );
}

export function createDetectionRule(projectId: string, hostId: string, body: Omit<CreateDetectionRuleBody, 'host_id'>) {
  return api<DetectionRule>(`/api/projects/${projectId}/host/trace/rules`, {
    method: 'POST',
    body: JSON.stringify({ ...body, host_id: hostId }),
  });
}

export function updateDetectionRule(projectId: string, hostId: string, ruleId: string, body: Partial<Omit<CreateDetectionRuleBody, 'host_id'>> & { enabled?: boolean }) {
  return api<DetectionRule>(
    `/api/projects/${projectId}/host/trace/rules/${ruleId}?host_id=${encodeURIComponent(hostId)}`,
    { method: 'PUT', body: JSON.stringify(body) }
  );
}

export function toggleDetectionRule(projectId: string, hostId: string, ruleId: string) {
  return api<{ ok: boolean; enabled: boolean }>(
    `/api/projects/${projectId}/host/trace/rules/${ruleId}/toggle?host_id=${encodeURIComponent(hostId)}`,
    { method: 'POST', body: JSON.stringify({}) }
  );
}

export function deleteDetectionRule(projectId: string, hostId: string, ruleId: string) {
  return api<{ ok: boolean }>(
    `/api/projects/${projectId}/host/trace/rules/${ruleId}?host_id=${encodeURIComponent(hostId)}`,
    { method: 'DELETE' }
  );
}

// Correlation rules: multi-stage attack chains.
export interface CorrelationCondition {
  field: string;
  op: string;
  value: unknown;
}

// within/max_span are Go time.Duration values serialized as nanoseconds.
export interface CorrelationStage {
  within?: number;
  conditions: CorrelationCondition[];
}

export interface StoredCorrelationRule {
  id: string;
  project_id: string;
  name: string;
  description: string;
  enabled: boolean;
  built_in: boolean;
  rule: {
    id: string;
    name: string;
    entity: 'process' | 'cgroup';
    max_span: number;
    stages: CorrelationStage[];
    /** escalate (absent on older control planes) or kill: host agents stop the chain. */
    action?: CorrelationAction;
  };
  created_at: string;
  updated_at: string;
}

export type CorrelationAction = 'escalate' | 'kill';

export interface CorrelationRuleBody {
  name: string;
  description?: string;
  enabled?: boolean;
  entity?: string;
  max_span_ms?: number;
  stages: CorrelationStage[];
  action?: CorrelationAction;
}

export function listCorrelationRules(projectId: string, page?: PageParams) {
  return api<{ rules: StoredCorrelationRule[] } & PageMeta>(
    withPage(`/api/projects/${projectId}/correlation-rules`, page)
  );
}

export function createCorrelationRule(projectId: string, body: CorrelationRuleBody) {
  return api<StoredCorrelationRule>(`/api/projects/${projectId}/correlation-rules`, {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function updateCorrelationRule(projectId: string, ruleId: string, body: Partial<CorrelationRuleBody>) {
  return api<StoredCorrelationRule>(`/api/projects/${projectId}/correlation-rules/${ruleId}`, {
    method: 'PUT',
    body: JSON.stringify(body),
  });
}

export function deleteCorrelationRule(projectId: string, ruleId: string) {
  return api<{ ok: boolean }>(`/api/projects/${projectId}/correlation-rules/${ruleId}`, {
    method: 'DELETE',
  });
}
