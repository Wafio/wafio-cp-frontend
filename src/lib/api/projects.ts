import { stringFields } from './internal';
import { api, type OkResponse } from './client';
import type { EBPFEvent, EBPFMetrics } from './firewall';
import type { FleetAgent } from './fleet';
import type { Host } from './hosts';
import type { HostAggregateStatus, TraceEvent, TraceStats } from './trace';
import type { WAFEventSummary, WAFEventTimelineBucket, WAFEventTopRow } from './waf-events';

/** Project role, lowest to highest: viewer (read) < member (configure) < owner (destructive, members). */
export type ProjectRole = 'viewer' | 'member' | 'owner';

/** Mirrors projectPermissions() in internal/adapter/http/handlers/projects.go. */
export interface ProjectPermissions {
  read: boolean;
  configure: boolean;
  manage_members: boolean;
  delete_project: boolean;
}

export interface Project {
  /** Present on GET /projects and GET /projects/:id, absent on create. */
  effective_role?: ProjectRole;
  permissions?: ProjectPermissions;
  id: string;
  name: string;
  code: string;
  description: string;
  created_at: string;
  /** Never returned by the API; kept optional for older callers. */
  updated_at?: string;
  /** Close open incidents after 14 days without a new event. A control plane without the setting does not send it. */
  incident_auto_close?: boolean;
  /** Open incidents when a service behaves unlike itself. A control plane without the setting does not send it. */
  behaviour_alerts?: boolean;
}

// Projects
export async function listProjects(limit = 20, offset = 0) {
  return api<{ projects: Project[]; total: number }>(`/api/projects?limit=${limit}&offset=${offset}`);
}

// Selectors need the complete set; follow the server's total instead of raising a cap.
export async function listAllProjects() {
  const projects: Project[] = [];
  for (;;) {
    const result = await listProjects(100, projects.length);
    if (result.error) return { error: result.error };
    if (!result.data || !Array.isArray(result.data.projects)) return { error: { kind: 'protocol' as const, error: 'Invalid project list' } };
    projects.push(...result.data.projects);
    if (projects.length >= result.data.total) return { data: { projects, total: result.data.total } };
    if (!result.data.projects.length) return { error: { kind: 'protocol' as const, error: 'Incomplete project list' } };
  }
}

export async function getServerVersion() {
  return api<{ version: string }>('/api/version');
}

export async function getCountryCodes() {
  return api<{ codes: string[]; list: { code: string; name: string }[] }>('/api/country-codes');
}

export async function getDefaultUABlocklist() {
  return api<{ source: string; items: string[] }>('/api/bot-defaults/ua-blocklist');
}

export async function getDefaultJA4Blocklist() {
  return api<{ source: string; items: { fingerprint: string; comment?: string }[] }>('/api/bot-defaults/ja4-blocklist');
}

export async function getDefaultJA4Allowlist() {
  return api<{ source: string; items: { fingerprint: string; comment?: string }[] }>('/api/bot-defaults/ja4-allowlist');
}

export async function getProject(id: string) {
  return api<Project>(`/api/projects/${id}`);
}

export interface ProjectOverview {
  waf_window_start: string;
  waf_window_end: string;
  generated_at: string;
  widgets: Record<string, { state: "ok" | "empty" | "stale" | "unavailable"; message?: string }>;
  waf_summary:          WAFEventSummary | null;
  waf_summary_prev:     WAFEventSummary | null;
  waf_timeline:         { buckets: WAFEventTimelineBucket[] } | null;
  waf_top_ips:          { dimension: string; rows: WAFEventTopRow[] } | null;
  waf_top_categories:   { dimension: string; rows: WAFEventTopRow[] } | null;
  waf_top_countries:    { dimension: string; rows: { label: string; code: string; count: number }[] } | null;
  waf_agents:           { agents: FleetAgent[]; count: number } | null;
  host_agg_status:      HostAggregateStatus | null;
  host_agg_metrics:     EBPFMetrics | null;
  host_fw_drops_windowed: number;
  host_fw_drop_reasons: Record<string, number> | null;
  host_firewall_events: { events: EBPFEvent[]; count: number } | null;
  host_trace_stats:     TraceStats | null;
  host_trace_events:    TraceEvent[] | null;
  hosts:                { hosts: Host[]; count: number } | null;
}

export async function getProjectOverview(
  projectId: string,
  opts: { minutes?: number; bucketSeconds?: number; hostId?: string; wafAgentId?: string; limit?: number } = {}
) {
  const q = new URLSearchParams();
  if (opts.minutes)       q.set('minutes',        String(opts.minutes));
  if (opts.bucketSeconds) q.set('bucket_seconds',  String(opts.bucketSeconds));
  if (opts.hostId)        q.set('host_id',         opts.hostId);
  if (opts.wafAgentId)    q.set('waf_agent_id',    opts.wafAgentId);
  if (opts.limit)         q.set('limit',           String(opts.limit));
  return api<ProjectOverview>(`/api/projects/${projectId}/overview?${q.toString()}`);
}

export async function createProject(name: string, description: string) {
  return api<Project>('/api/projects', {
    method: 'POST',
    body: JSON.stringify({ name, description }),
  }, stringFields('id', 'name'));
}

/** An undefined switch is left out of the request, and the control plane keeps the stored value. */
export async function updateProject(id: string, name: string, description: string, incidentAutoClose?: boolean, behaviourAlerts?: boolean) {
  return api<OkResponse>(`/api/projects/${id}`, {
    method: 'PUT',
    body: JSON.stringify({ name, description, incident_auto_close: incidentAutoClose, behaviour_alerts: behaviourAlerts }),
  });
}

export async function deleteProject(id: string) {
  return api<OkResponse>(`/api/projects/${id}`, { method: 'DELETE' });
}

/**
 * What a WAF config read says beside the rules. `own_pages` names the templates of the challenge block that differ
 * from the control plane's built-in texts. For callers below
 * member `secrets_redacted` is true and siem.webhook_url, challenge.secret_key
 * and path-exception AES keys arrive blank; the `*_set` flags tell whether
 * one is configured.
 */
export interface ConfigSecretFlags {
  secrets_redacted?: boolean;
  webhook_url_set?: boolean;
  challenge_secret_key_set?: boolean;
  aes_keys_set?: boolean;
  own_pages?: string[];
}

export async function getProjectConfig(projectId: string) {
  return api<{ rules_json: Record<string, unknown>; config_revision: number } & ConfigSecretFlags>(
    `/api/projects/${projectId}/config`
  );
}

export async function putProjectConfig(
  projectId: string,
  rules_json: Record<string, unknown>,
  expected_revision: number
) {
  return api<{ok:boolean;config_revision:number;own_pages?:string[]}>(`/api/projects/${projectId}/config`, {
    method: 'PUT',
    body: JSON.stringify({ rules_json, expected_revision }),
  });
}

export interface OverviewEvidenceSource { state: string; observed_at: string | null; message?: string }
export interface OverviewAgentEvidence {
 id: string; name: string; kind: string; host_id: string | null; last_seen: string | null; state_at: string | null; freshness: string;
 desired_generation: string | null; applied_generation: string | null; apply_state: string; apply_observed_at: string | null;
 capabilities: Record<string, boolean | null>;
}
export interface OverviewEvidenceAction { id: string; kind: string; severity: string; target_id: string; target_name: string; observed_at: string | null; due_at: string | null; message: string }
export interface OverviewEvidence {
 snapshot_at: string; connection_observed_at: string | null; project_id: string; host_id?: string;
 sources: Record<string, OverviewEvidenceSource>; agents: OverviewAgentEvidence[]; actions: OverviewEvidenceAction[]; total: number;
}
export function getOverviewEvidence(projectId: string, hostId = '', offset = 0) {
 const query = new URLSearchParams({limit:'20', offset:String(offset)}); if(hostId)query.set('host_id',hostId);
 return api<OverviewEvidence>(`/api/projects/${projectId}/overview/evidence?${query}`);
}
