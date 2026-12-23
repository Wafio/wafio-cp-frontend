import { aq, aqs } from './internal';
import { api } from './client';
import type { TraceEvent } from './trace';

/**
 * How a match_comm term compares with the process name: the whole name,
 * a whole word (delimited by a non-letter; default for new policies), or any
 * substring (policies saved before the field existed).
 */
export type CommMatchMode = 'exact' | 'word' | 'substring';

export interface EnforcementPolicy {
  id: number;
  name: string;
  description: string;
  enabled: boolean;
  event_types: string[];
  min_severity: string;
  match_comm: string;
  // Absent from older servers and agents: substring.
  match_comm_mode?: CommMatchMode;
  match_filename: string;
  match_uid: number | null;
  match_dest_port: string;
  match_dest_ip?: string;
  action: string;
  // Required for a kill policy with no narrowing match (comm, filename, uid,
  // dest port, dest IP; UID 0, "/", bare system directories and terms under 3 characters do not
  // narrow); the server rejects such a policy without it.
  kill_acknowledged?: boolean;
  kernel_enforce: boolean;
  kernel_enforce_requested?: boolean;
  auto_downgraded?: boolean;
  enforcement_mode?: 'kernel' | 'userspace' | 'deferred_outcome' | 'downgraded';
  mitre_technique_id?: string;
  mitre_technique_name?: string;
  mitre_tactic?: string;
  severity?: string;
  tags?: string[];
  /** How far the policy reaches. Absent = standard; older control planes never send it. */
  enforcement_coverage?: 'standard' | 'full';
  /** On a create or update answer only. */
  warnings?: { code: string; message: string }[];
  created_at: string;
  updated_at: string;
  hit_count: number;
}

export interface EnforcementLogEntry {
  timestamp: string;
  recorded_at: string;
  policy_id: number;
  policy_name: string;
  action: string;
  success: boolean;
  failure_reason?: string;
  /** deferred: a kernel request; deferred_outcome: the outcome of an earlier request, not a new action. */
  mode?: 'kernel' | 'userspace' | 'deferred' | 'deferred_outcome' | 'correlation';
  event: TraceEvent;
}

export async function listPolicies(projectId: string, agentId?: string, hostId?: string) {
  return api<EnforcementPolicy[]>(`/api/projects/${projectId}/host/trace/policies${aq(agentId, hostId)}`);
}

export async function createPolicy(projectId: string, policy: Partial<EnforcementPolicy>, agentId?: string, hostId?: string) {
  return api<EnforcementPolicy>(`/api/projects/${projectId}/host/trace/policies${aq(agentId, hostId)}`, {
    method: 'POST',
    body: JSON.stringify(policy),
  });
}

export async function updatePolicy(projectId: string, id: number, policy: Partial<EnforcementPolicy>, agentId?: string, hostId?: string) {
  return api<EnforcementPolicy>(`/api/projects/${projectId}/host/trace/policies/${id}${aq(agentId, hostId)}`, {
    method: 'PUT',
    body: JSON.stringify(policy),
  });
}

export async function deletePolicy(projectId: string, id: number, agentId?: string, hostId?: string) {
  return api<{ status: string; policy_id: number }>(`/api/projects/${projectId}/host/trace/policies/${id}${aq(agentId, hostId)}`, {
    method: 'DELETE',
  });
}

export async function getEnforcementLog(projectId: string, limit = 200, agentId?: string, hostId?: string, sinceMinutes?: number, signal?: AbortSignal) {
  let url = aqs(`/api/projects/${projectId}/host/trace/enforcement?limit=${limit}`, agentId, hostId);
  if (sinceMinutes && sinceMinutes > 0) url += `&since_minutes=${sinceMinutes}`;
  return api<EnforcementLogEntry[]>(url, { signal });
}

export async function clearEnforcementLog(projectId: string, agentId?: string, hostId?: string) {
  return api<{ status: string; cleared_at: string }>(`/api/projects/${projectId}/host/trace/enforcement-log${aq(agentId, hostId)}`, {
    method: 'DELETE',
  });
}
