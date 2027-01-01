import { api } from './client';
import type { ConfigSecretFlags } from './projects';
import type { GeoLocation, WAFDecisionRow, WAFEventTimelineBucket, WAFEventTopRow, WAFSummary } from './waf-events';

export interface AppWAFAssignment {
  agent_id: string;
  mode: 'block' | 'monitor';
  /** The serving agent can run script rules: false = it cannot, null or absent = unknown. */
  script_rules?: boolean | null;
  /** The serving agent applies `each_value` of a rule condition: false = it is older, null or absent = unknown. */
  rule_each_value?: boolean | null;
  /** The serving agent writes long uploads to files and obeys `proxy_config.body_spool`: false = it is older, null or absent = unknown. */
  body_spool?: boolean | null;
  /** The serving agent obeys `proxy_config.fingerprint_headers_any_peer`: false = it is older, null or absent = unknown. */
  fingerprint_headers?: boolean | null;
  /** The serving agent obeys `proxy_config.verify_crawler_addresses`: false = it is older, null or absent = unknown. */
  crawler_addresses?: boolean | null;
  /** false: the block page leaves out what the detection found. */
  block_details?: boolean | null;
  /** The serving agent gives each request a bot score: false = it is older or has no engine built in, null or absent = unknown. */
  bot_score?: boolean | null;
}

/** A number of the bot card and how much of it is from signed-in visitors. */
export interface BotCount {
  total: number;
  signed_in: number;
}

/** A request with two signs is counted under both. */
export interface BotNumber extends BotCount {
  signs: (BotCount & { sign: string })[];
}

export type BotKind = 'blocked' | 'would_be_blocked' | 'checked' | 'refused_by_check' | 'not_shown';

/** A client that was refused, or that a sign marks as a program. */
export interface BotProgram {
  user_agent: string;
  address: string;
  /** The tool its TLS handshake belongs to, '' when the score named none. */
  tool: string;
  method: string;
  path: string;
  /** As on a decision: `bot_signs`. */
  signs: string;
  good_bot: string;
  search_engine: string;
  refused: boolean;
  /** A request of it would have been refused and was only recorded. */
  would_be_refused?: boolean;
  /** Refused, and no member has looked at it. */
  new: boolean;
  last_seen: string;
}

/** GET .../apps/:appId/bots. A control plane without the bot score answers 404. */
export interface AppBots {
  /** null: the score only records. false: it picks who gets the check. true: it also refuses from 100. */
  bot_block: boolean | null;
  challenge: { enabled: boolean; trigger: string };
  agent_bot_score: boolean | null;
  login_protection_paths: string[];
  bot_exempt: { network: string; until: string }[];
  /** Notices that no member has looked at, listed or not. Absent: only the `new` of each program says it. */
  new?: number;
  /** Ids of the ready search engines the policy has no good bot entry for. An older control plane leaves it out. */
  search_engines_missing?: string[];
  from: string;
  /** would_be_blocked: 100 points or more and not refused, whatever the switch says. An older control plane leaves it out. */
  numbers: Record<Exclude<BotKind, 'would_be_blocked'>, BotNumber> & { would_be_blocked?: BotNumber };
  programs: BotProgram[];
}

export function getAppBots(projectId: string, appId: string) {
  return api<AppBots>(`/api/projects/${projectId}/apps/${appId}/bots`);
}

export function setAppBotBlock(projectId: string, appId: string, block: boolean | null, addSearchEngines?: boolean) {
  const body = JSON.stringify({ block, add_search_engines: addSearchEngines });
  return api<{ bot_block: boolean | null }>(`/api/projects/${projectId}/apps/${appId}/bots`, { method: 'PUT', body });
}

/** The refused programs of the last 7 days stop raising a notice. */
export function markAppBotsSeen(projectId: string, appId: string) {
  return api<void>(`/api/projects/${projectId}/apps/${appId}/bots/seen`, { method: 'POST' });
}

/** "End now" of an exemption. The control plane answers 404 when it is not there any more. */
export function endBotExempt(projectId: string, appId: string, network: string) {
  const q = new URLSearchParams({ network });
  return api<void>(`/api/projects/${projectId}/apps/${appId}/bots/exempt?${q}`, { method: 'DELETE' });
}

/** "This was a real visitor": a false positive verdict, and the client address is let in until `until`. */
export function letVisitorIn(projectId: string, appId: string, decisionId: number, recordedAt: string) {
  const q = new URLSearchParams({ recorded_at: recordedAt });
  return api<{ network: string; until: string }>(`/api/projects/${projectId}/apps/${appId}/waf/decisions/${decisionId}/let-in?${q}`, { method: 'POST' });
}

/** App summary: the shared KPI block. */
export type AppWAFSummary = WAFSummary;

/** Row of the app decision feed. */
export type AppWAFDecision = WAFDecisionRow;

export async function getAppWAFAgent(projectId: string, appId: string) {
  return api<AppWAFAssignment>(`/api/projects/${projectId}/apps/${appId}/waf-agent`);
}

export async function assignAppWAFAgent(
  projectId: string,
  appId: string,
  agentId: string,
  mode: 'block' | 'monitor' = 'block'
) {
  return api<{ agent_id: string; app_id: string; mode: string }>(
    `/api/projects/${projectId}/apps/${appId}/waf-agent`,
    {
      method: 'PUT',
      body: JSON.stringify({ agent_id: agentId, mode }),
    }
  );
}

export async function unassignAppWAFAgent(projectId: string, appId: string) {
  return api<void>(`/api/projects/${projectId}/apps/${appId}/waf-agent`, {
    method: 'DELETE',
  });
}

export async function getAppWAFSummary(
  projectId: string,
  appId: string,
  minutes = 60
) {
  return api<AppWAFSummary>(
    `/api/projects/${projectId}/apps/${appId}/waf/summary?minutes=${minutes}`
  );
}

/** Query of the app decision feed. */
export interface AppWAFDecisionsQuery {
  /** RFC 3339 window start (inclusive); server default to_ts − 24 h; window ≤ 30 days. */
  from_ts?: string;
  /** RFC 3339 window end (exclusive); server default now. */
  to_ts?: string;
  /** Opaque keyset token from the previous page's next_cursor. */
  cursor?: string;
  action?: string;
  source?: '' | 'http' | 'ws';
  /** Exact client address (single IPv4/IPv6). */
  ip?: string;
  q?: string;
  method?: string;
  category?: string;
  /** 10 letters and digits. Without from_ts the server looks back 30 days. */
  request_id?: string;
  /** One of the numbers of the bot card. */
  bot?: '' | BotKind;
  /** A sign name of `bot_signs`. */
  sign?: string;
  signed_in?: '' | 'true' | 'false';
  /** 1–200 (default 50). */
  limit?: number;
  /** Legacy paging; not combined with cursor. */
  offset?: number;
}

/** Response of the app decision feed: newest first inside [from_ts, to_ts). */
export interface AppWAFDecisionsPage {
  decisions: AppWAFDecision[];
  /** Matching rows in the window, capped at 10000 (see total_capped). */
  total: number;
  total_capped: boolean;
  /** Token of the next (older) page; null on the last page. */
  next_cursor: string | null;
  limit: number;
  offset: number;
  from_ts: string;
  to_ts: string;
}

export function appWAFDecisionsQueryString(opts: AppWAFDecisionsQuery): string {
  const params = new URLSearchParams();
  if (opts.from_ts) params.set('from_ts', opts.from_ts);
  if (opts.to_ts) params.set('to_ts', opts.to_ts);
  if (opts.cursor) params.set('cursor', opts.cursor);
  if (opts.action) params.set('action', opts.action);
  if (opts.source) params.set('source', opts.source);
  if (opts.ip) params.set('ip', opts.ip);
  if (opts.q) params.set('q', opts.q);
  if (opts.method) params.set('method', opts.method);
  if (opts.category) params.set('category', opts.category);
  if (opts.request_id) params.set('request_id', opts.request_id);
  if (opts.bot) params.set('bot', opts.bot);
  if (opts.sign) params.set('sign', opts.sign);
  if (opts.signed_in) params.set('signed_in', opts.signed_in);
  if (opts.limit) params.set('limit', String(opts.limit));
  if (opts.offset && !opts.cursor) params.set('offset', String(opts.offset));
  return params.toString();
}

export async function getAppWAFDecisions(projectId: string, appId: string, opts: AppWAFDecisionsQuery = {}) {
  const qs = appWAFDecisionsQueryString(opts);
  return api<AppWAFDecisionsPage>(
    `/api/projects/${projectId}/apps/${appId}/waf/decisions${qs ? '?' + qs : ''}`
  );
}

// Per-app overview panels: timeline and top-N.
export async function getAppWAFTimeline(
  projectId: string,
  appId: string,
  params?: { minutes?: number; bucket_seconds?: number }
) {
  const q = new URLSearchParams();
  q.set('minutes', String(params?.minutes ?? 60));
  if (params?.bucket_seconds != null)
    q.set('bucket_seconds', String(params.bucket_seconds));
  return api<{ buckets: WAFEventTimelineBucket[] }>(
    `/api/projects/${projectId}/apps/${appId}/waf-events/timeline?${q.toString()}`
  );
}

export async function getAppWAFTop(
  projectId: string,
  appId: string,
  dimension: 'ips' | 'uris' | 'categories' | 'user_agents',
  params?: { minutes?: number; limit?: number; scope?: 'attackers' | 'all' }
) {
  const q = new URLSearchParams();
  q.set('minutes', String(params?.minutes ?? 60));
  q.set('limit', String(params?.limit ?? 10));
  if (params?.scope) q.set('scope', params.scope);
  return api<{ dimension: string; rows: WAFEventTopRow[] }>(
    `/api/projects/${projectId}/apps/${appId}/waf-events/top/${dimension}?${q.toString()}`
  );
}

export async function getAppWAFGeo(
  projectId: string,
  appId: string,
  params?: { from_ts?: number; to_ts?: number; limit?: number }
) {
  const q = new URLSearchParams();
  if (params?.from_ts != null) q.set('from_ts', String(params.from_ts));
  if (params?.to_ts != null) q.set('to_ts', String(params.to_ts));
  if (params?.limit != null) q.set('limit', String(params.limit));
  const qs = q.toString();
  return api<{
    locations: GeoLocation[];
    total_requests: number;
    total_locations: number;
  }>(`/api/projects/${projectId}/apps/${appId}/waf-events/geo${qs ? '?' + qs : ''}`);
}

// Per-app WAF config (rules_json).
/** Where GET …/routes/:appId/config found the rules. */
export type AppConfigSource = 'app' | 'project' | 'default';

export interface AppConfigResponse extends ConfigSecretFlags {
  rules_json: unknown;
  config_revision: number;
  /** 0 unless the app has its own config. */
  generation: number;
  /** Present when source is "app". */
  updated_at?: string;
  source: AppConfigSource;
}

export async function getAppConfig(projectId: string, agentId: string, appId: string) {
  return api<AppConfigResponse>(
    `/api/projects/${projectId}/agents/${agentId}/routes/${appId}/config`
  );
}

export async function putAppConfig(
  projectId: string,
  agentId: string,
  appId: string,
  body: { rules_json: unknown; expected_revision: number },
) {
  return api<{ ok: boolean; config_revision: number }>(
    `/api/projects/${projectId}/agents/${agentId}/routes/${appId}/config`,
    { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) },
  );
}

export function resetAppConfig(projectId:string,agentId:string,appId:string,expectedRevision:number) {return api<{ok:boolean;source:string;config_revision:number}>(`/api/projects/${projectId}/agents/${agentId}/routes/${appId}/config?expected_revision=${expectedRevision}`,{method:'DELETE'})}

export interface WAFDecisionFeedback {
  id: string;
  project_id: string;
  app_id: string;
  decision_id: number;
  decision_recorded_at: string;
  actor_user_id: string;
  verdict: 'true_positive' | 'false_positive' | 'unsure';
  note: string;
  created_at: string;
}

export function getWAFDecisionFeedback(projectId: string, appId: string, decisionId: number, recordedAt: string, offset = 0) {
  const q = new URLSearchParams({ recorded_at: recordedAt, offset: String(offset), limit: '20' });
  return api<{ feedback: WAFDecisionFeedback[]; total: number }>(`/api/projects/${projectId}/apps/${appId}/waf/decisions/${decisionId}/feedback?${q}`);
}

export function addWAFDecisionFeedback(projectId: string, appId: string, decisionId: number, recordedAt: string, verdict: WAFDecisionFeedback['verdict'], note: string) {
  const q = new URLSearchParams({ recorded_at: recordedAt });
  return api<WAFDecisionFeedback>(`/api/projects/${projectId}/apps/${appId}/waf/decisions/${decisionId}/feedback?${q}`, { method: 'POST', body: JSON.stringify({ verdict, note }) });
}

/** Windows GET …/waf/feedback/summary accepts. */
export type FeedbackSummaryRange = '24h' | '7d' | '30d';

/** Decision and assessment counters of one feedback-summary scope. */
export interface FeedbackCounters {
  blocks: number;
  logs: number;
  /** Decisions with at least one assessment. */
  reviewed: number;
  true_positive: number;
  false_positive: number;
  unsure: number;
  reviewed_blocks: number;
  false_positive_blocks: number;
  /** false_positive_blocks / reviewed_blocks (ratio); null when no block was reviewed. */
  fp_block_rate: number | null;
}

/** One breakdown row: `key` is the app id ("" = traffic no app claims, label "Unmapped host"), category or analyze method; `label` its display name. */
export interface FeedbackBreakdownRow extends FeedbackCounters {
  key: string;
  label: string;
}

export interface FeedbackSummary {
  range: FeedbackSummaryRange;
  from: string;
  to: string;
  /** The app_id filter echoed back; "" for the whole project. */
  app_id: string;
  totals: FeedbackCounters;
  by_app: FeedbackBreakdownRow[];
  by_category: FeedbackBreakdownRow[];
  by_method: FeedbackBreakdownRow[];
}

/** False-positive rate of reviewed decisions; `appId` narrows it to one application. */
export function getFeedbackSummary(projectId: string, range: FeedbackSummaryRange, opts: { appId?: string; signal?: AbortSignal } = {}) {
  const q = new URLSearchParams({ range });
  if (opts.appId) q.set('app_id', opts.appId);
  return api<FeedbackSummary>(`/api/projects/${projectId}/waf/feedback/summary?${q}`, { signal: opts.signal });
}

export interface WAFConfigHistoryEntry {
 project_revision?: number | null;
 project_rules_json?: Record<string, unknown> | null;
  revision: number;
  rules_json: unknown;
  actor_user_id: string | null;
  created_at: string;
  inherited: boolean;
}
export function getWAFConfigHistory(projectId: string, appId: string, offset = 0) {
  return api<{ history: WAFConfigHistoryEntry[]; total: number }>(`/api/projects/${projectId}/apps/${appId}/waf/config-history?limit=20&offset=${offset}`);
}
export function rollbackWAFConfig(projectId: string, appId: string, revision: number, expectedRevision: number) {
  return api<{ ok: boolean; config_revision: number }>(`/api/projects/${projectId}/apps/${appId}/waf/config-history/${revision}/rollback`, { method: 'POST', body: JSON.stringify({ expected_revision: expectedRevision }) });
}

export function getProjectConfigHistory(projectId: string, offset = 0) {
 return api<{history: WAFConfigHistoryEntry[]; total: number}>(`/api/projects/${projectId}/config-history?limit=20&offset=${offset}`);
}
export function rollbackProjectConfig(projectId: string, revision: number, expected_revision: number) {
 return api<{ok:boolean;config_revision:number}>(`/api/projects/${projectId}/config-history/${revision}/rollback`, {method:'POST', json:{expected_revision}});
}
