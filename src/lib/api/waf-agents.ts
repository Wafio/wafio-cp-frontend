import { stringFields, withPage } from './internal';
import { api, type PageMeta, type PageParams } from './client';
import type { ProxyConfig, ProxyWarning } from './apps';

// A "route" is an (app + waf_agent_apps binding) created and managed from
// the WAF Agent page. Creating a route creates the underlying app record AND
// immediately assigns it to the agent. Deleting a route removes both.

/** repository.AgentRouteRow. */
export interface AgentRoute {
  app_id: string;
  name: string;
  listen_host: string;
  listen_port: number;
  upstream: string;
  mode: 'block' | 'monitor';
  /** Read-only; the server reports the effective request body limit. */
  body_limit_bytes?: number;
  fcgi_doc_root?: string;
  fcgi_index?: string;
  fcgi_keep_conn?: boolean;
  // Per-app reverse-proxy config (migration 000061).
  proxy_config?: ProxyConfig;
  /** Read-only: present when proxy_config needs attention. */
  proxy_warnings?: ProxyWarning[];
  /** Read-only, viewer reads: header values and upstream userinfo were blanked. */
  secrets_redacted?: boolean;
  proxy_header_values_set?: boolean;
  /** Read-only: maintenance mode is on for this application (absent from older control planes). */
  maintenance_enabled?: boolean;
}

/** Writable route fields (handlers/waf_agent.go agentRouteBody). */
export type AgentRouteBody = Omit<AgentRoute, 'app_id' | 'body_limit_bytes' | 'proxy_warnings' | 'secrets_redacted' | 'proxy_header_values_set' | 'maintenance_enabled'>;

/** botNotices as on listApps. */
export async function listAgentRoutes(projectId: string, agentId: string, page?: PageParams, botNotices = false) {
  return api<{ routes: AgentRoute[] } & PageMeta>(
    withPage(`/api/projects/${projectId}/agents/${agentId}/routes${botNotices ? '?bot_notices=true' : ''}`, page)
  );
}

export async function createAgentRoute(
  projectId: string,
  agentId: string,
  body: AgentRouteBody
) {
  return api<{ route: AgentRoute }>(
    `/api/projects/${projectId}/agents/${agentId}/routes`,
    { method: 'POST', body: JSON.stringify(body) }
  );
}

export async function updateAgentRoute(
  projectId: string,
  agentId: string,
  appId: string,
  body: Partial<AgentRouteBody>
) {
  return api<{ ok: boolean }>(
    `/api/projects/${projectId}/agents/${agentId}/routes/${appId}`,
    { method: 'PUT', body: JSON.stringify(body) }
  );
}

// Agent mTLS credentials.
export interface AgentMTLSCredential {
  id: string;
  name: string;
  fingerprint: string;
  created_at: string;
  valid_until?: string;
  expired?: boolean;
  expiring?: boolean;
  /** Host-bound (enrolled) credentials only: the host and the one agent it may register. */
  host_id?: string;
  host_name?: string;
  agent_kind?: 'host' | 'waf';
  agent_name?: string;
}

export interface AgentMTLSProvisionResponse {
  id: string;
  name: string;
  ca_cert: string;
  client_cert: string;
  client_key: string;
  fingerprint: string;
  /** Suggested --server address; omitted when the server has none configured. */
  server_hint?: string;
  created_at: string;
  valid_until: string;
}

export async function listAgentMTLSCredentials(projectId: string, page?: PageParams) {
  return api<{ credentials: AgentMTLSCredential[] } & PageMeta>(
    withPage(`/api/projects/${projectId}/agent-grpc-credentials`, page)
  );
}

export async function provisionAgentMTLSCredential(projectId: string, name: string, validityDays?: number) {
  return api<AgentMTLSProvisionResponse>(
    `/api/projects/${projectId}/agent-grpc-credentials`,
    { method: 'POST', body: JSON.stringify({ name, validity_days: validityDays }) }, stringFields('client_cert', 'client_key', 'ca_cert', 'fingerprint', 'valid_until')
  );
}

/** 204 No Content: success resolves to `{ data: undefined }` without an error. */
export async function revokeAgentMTLSCredential(projectId: string, credId: string) {
  return api<void>(
    `/api/projects/${projectId}/agent-grpc-credentials/${credId}`,
    { method: 'DELETE' }
  );
}

// Block window.
export interface UnblockOperation {
 command_id:string; status: 'pending'|'applied'|'failed'|'timeout'|'superseded'; error?:string; expires_at:string;
 /** The host firewall may go on dropping the client until the block ends. */
 host_firewall?: boolean;
}

export interface BlockWindowEntry {
  unblock?: UnblockOperation;
  id: string;
  key: string;
  key_type: string;
  reason: string;
  path: string;
  expires_at: string;
  blocked_at: string;
}

export async function listBlockWindow(projectId: string, agentId: string) {
  return api<{ entries: BlockWindowEntry[] }>(
    `/api/projects/${projectId}/agents/${agentId}/block-window`
  );
}

export async function deleteBlockWindowEntry(
  projectId: string,
  agentId: string,
  entryId: string
) {
  return api<UnblockOperation>(
    `/api/projects/${projectId}/agents/${agentId}/block-window/${entryId}`,
    { method: 'DELETE' }
  );
}
