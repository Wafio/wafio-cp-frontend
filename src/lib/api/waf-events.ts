import { api } from './client';

// Dashboard / Analitik (per project, PostgreSQL/TimescaleDB)
export type DecisionStrength = 'block' | 'weak';

export interface DashboardLogEntry {
  id: number;
  project_id: string;
  ts: number;
  action: string;
  score: number;
  /** See WAFDecisionRow.strength. */
  strength?: DecisionStrength | null;
  rule_ids?: string;
  categories?: string;
  analyze_method?: string;
  message?: string;
  block_until_ts?: number;
  match_detail?: string;
  method?: string;
  uri?: string;
  host?: string;
  remote_addr?: string;
  country_code?: string;
  user_agent?: string;
  request_id?: string;
  body_injection_fields?: string; // Cuplikan body (POST/PUT/PATCH) saat deteksi; terpotong 512 byte.
  header_injection_fields?: string; // Cuplikan header mencurigakan; terpotong 512 byte.
}

export async function getDashboardLogs(
  projectId: string,
  params?: { from_ts?: number; to_ts?: number; action?: string; limit?: number; offset?: number; search?: string }
) {
  const q = new URLSearchParams();
  if (params?.from_ts != null) q.set('from_ts', String(params.from_ts));
  if (params?.to_ts != null) q.set('to_ts', String(params.to_ts));
  if (params?.action) q.set('action', params.action);
  if (params?.limit != null) q.set('limit', String(params.limit));
  if (params?.offset != null) q.set('offset', String(params.offset));
  if (params?.search) q.set('search', params.search);
  const query = q.toString();
  return api<{ total: number; logs: DashboardLogEntry[] }>(
    `/api/projects/${projectId}/dashboard/logs${query ? '?' + query : ''}`
  );
}

/** Stored WAF decisions per HTTP method over the whole project (no host filter). */
export async function getDashboardByMethod(projectId: string, params: { from_ts?: number; to_ts?: number } = {}, signal?: AbortSignal) {
  const q = new URLSearchParams();
  if (params.from_ts != null) q.set('from_ts', String(params.from_ts));
  if (params.to_ts != null) q.set('to_ts', String(params.to_ts));
  const query = q.toString();
  return api<{ by_method: { key: string; count: number }[] | null }>(
    `/api/projects/${projectId}/dashboard/stats/by-method${query ? '?' + query : ''}`,
    { signal }
  );
}

export interface GeoLocation {
  remote_addr: string;
  country_code: string;
  country_name?: string;
  count: number;
  allow: number;
  log: number;
  block: number;
  city?: string;
  lat?: number;
  lon?: number;
  isp?: string;
}

// Project-level WAF events (new Overview pipeline)
//
// These endpoints aggregate `waf_decisions` (pushed by the decomposed
// wafio-waf-agent via /api/internal/waf/ingest) and attribute traffic to a
// project via `agents.project_id`.

/**
 * KPI block shared by repository.AppWAFSummary (app) and ProjectWAFSummary
 * (project): GET …/apps/:appId/waf/summary and …/waf-events/summary.
 * WebSocket fields (scope: method='WEBSOCKET' OR match_source LIKE 'ws:%';
 * ws_messages_* count frames only, ws_handshake_rejected counts blocked
 * handshakes separately) are always present.
 */
export interface WAFSummary {
  window: string;
  requests: number;
  blocks: number;
  allows: number;
  monitors: number;
  logs: number;
  errors: number;
  /** action = 'challenge': part of `requests`, in no other bucket. */
  challenges: number;
  block_rate: number;
  avg_latency_us: number;
  unique_ips: number;
  /** Decisions made by semantic analysis. Rows an older agent stored as `rule_based` or `hybrid` are counted here. */
  semantic_triggers: number;
  other_triggers: number;
  ws_messages_blocked: number;
  ws_messages_logged: number;
  ws_handshake_rejected: number;
}

/** Project summary: the shared KPIs plus host/agent counts. */
export interface WAFEventSummary extends WAFSummary {
  unique_hosts: number;
  agents_active: number;
}

/** Values of waf_decisions.action. */
export type WAFDecisionAction = 'block' | 'allow' | 'monitor' | 'log' | 'challenge' | 'upstream_error';

/**
 * repository.WAFDecisionRow, one row of the project "recent" feed
 * (GET …/waf-events/recent) and of the app decision feed
 * (GET …/apps/:appId/waf/decisions).
 */
export interface WAFDecisionRow {
  id: number;
  agent_id: string;
  app_id: string;
  host: string;
  method: string;
  uri: string;
  remote_addr: string;
  country_code: string;
  user_agent: string;
  content_type: string;
  action: WAFDecisionAction | string;
  score: number;
  /** null when the decision matched no category. */
  categories: string[] | null;
  cwe: string;
  match_detail: string;
  analyze_method: string;
  body_size: number;
  latency_us: number;
  body_preview: string;
  event_time: string;
  recorded_at: string;
  match_source: string;
  request_headers?: Record<string, string>;
  request_body?: string;
  query_params?: string;
  payload_type?: string;
  /** HTTP status the client received. 0 or absent means not recorded: older rows and agents, and logged WebSocket handshakes. */
  status?: number;
  /** Semantic-scan coverage gap flags ("field_cap,body_binary"); "" = complete. An older control plane also lists `engine_disabled:<key>` here. */
  coverage: string;
  /** Engine keys the operator switched off for this request. Not a gap. Absent on an older control plane. */
  engines_off?: string[];
  /** Engine keys whose block was held back as a LOG decision (their action is Log only). Absent on an older control plane. */
  engines_log_only?: string[];
  /** Body fields (`json:/content`) that each engine of `tuning_engines` refuses. Absent or empty: the agent named none. */
  tuning_components?: string[];
  tuning_engines?: string[];
  /** How strong the detection behind the decision was: "block" (a block or monitor decision, or a block held back as LOG), "weak" (a LOG that would not have blocked) or null (no detection). Absent on an older control plane. */
  strength?: DecisionStrength | null;
  /** Points of the bot score; 0 = no sign counted. Absent on an older control plane, as are the four below. */
  bot_score?: number;
  /** Comma separated: `name`, `name:points` or `tls.tool:points:tool:ja4` (agent protocol). */
  bot_signs?: string;
  /** Name of the good bot entry that matched. */
  good_bot?: string;
  /** The ID on the block or check page; '' when the request got none. */
  request_id?: string;
  signed_in?: boolean;
}

/** Row of the project "recent" feed. */
export type WAFEventDecision = WAFDecisionRow;

export interface WAFEventTopRow {
  label: string;
  count: number;
}

export interface WAFEventTimelineBucket {
  bucket_start: string;
  requests: number;
  blocks: number;
  allows: number;
  monitors: number;
  errors: number;
  /** action = 'log' (not included in `monitors`). */
  logs: number;
  /** action = 'challenge'. */
  challenges: number;
}

export async function getWAFEventsRecent(
  projectId: string,
  params?: { action?: string; limit?: number }
) {
  const q = new URLSearchParams();
  if (params?.action) q.set('action', params.action);
  if (params?.limit != null) q.set('limit', String(params.limit));
  const qs = q.toString();
  return api<{ decisions: WAFEventDecision[] }>(
    `/api/projects/${projectId}/waf-events/recent${qs ? '?' + qs : ''}`
  );
}
