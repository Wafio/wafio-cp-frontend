import { withPage } from './internal';
import { api, type PageMeta, type PageParams } from './client';

// Apps (WAF targets)
//
// An App is a logical WAF target: `host_header → upstream_url` plus a per-app
// WAF Key the WAF agent presents when claiming authority.

export interface ProxyConfig {
  /**
   * Timeouts in milliseconds. Tri-state, mirrored from
   * internal/domain/proxyconfig.go:
   *   0  = unset, the backend default applies
   *  -1  = unlimited, no deadline is imposed
   *  >0  = that many milliseconds
   */
  timeouts?: { connect_ms?: number; upstream_ms?: number; read_ms?: number; write_ms?: number };
  max_body_bytes?: number;
  read_buf?: number;
  write_buf?: number;
  max_conns?: number;
  conn_wait_ms?: number;
  idle_conn_ms?: number;
  host_header?: { mode: 'preserve' | 'upstream' | 'custom'; value?: string };
  req_headers?: { add?: Record<string, string>; remove?: string[] };
  resp_headers?: { add?: Record<string, string>; remove?: string[] };
  /** Read X-Forwarded-For / X-Real-IP from trusted peers; absent or null = false. */
  trust_forwarded?: boolean | null;
  /** Peers allowed to send forwarded headers: IPs or CIDRs, max 64, no /0. Empty = loopback + private ranges. */
  trusted_proxies?: string[] | null;
  /** Reject paths with invalid percent-encoding (400); missing/null = true. */
  reject_invalid_path_encoding?: boolean | null;
  /** False keeps long uploads in the agent's memory; missing/null = true. A write without the key keeps the stored value. */
  body_spool?: boolean | null;
  /** false = JA4 and JA3 headers count from trusted proxies only; missing/null = true. */
  fingerprint_headers_any_peer?: boolean | null;
  /** true = a search engine named by the allowlist passes only from its published addresses; missing/null = false. */
  verify_crawler_addresses?: boolean | null;
  /** false: the block page leaves out what the detection found. */
  block_details?: boolean | null;
  /** A path the application lives under; it is removed before the request reaches the application. Absent = none. */
  strip_path_prefix?: string;
  /** Paths that go to another backend, at most 32. Absent, null or empty = none. */
  path_upstreams?: PathUpstream[] | null;
  /** Keys added by newer control planes (e.g. trusted_proxies) pass through untouched. */
  [key: string]: unknown;
}

/** One entry of proxy_config.path_upstreams (internal/domain/proxyconfig.go PathUpstream). */
export interface PathUpstream {
  path: string;
  /** http://, https://, unix:/socket, http://unix:/socket:, fcgi://host[:port] or fcgi:unix:/socket. */
  upstream_url: string;
  /** The backend sees /users for /api/users. Default false. */
  strip_path?: boolean;
  /** FastCGI backends only: absolute folder, empty for none. */
  fcgi_doc_root?: string;
  /** FastCGI backends only: empty for index.php. */
  fcgi_index?: string;
  /** FastCGI backends only: keep the connection open between requests. Default false. */
  fcgi_keep_conn?: boolean;
}

/** Derived warning about an app (client-IP trust, refused programs); never stored. */
export type ProxyWarningCode = 'TRUSTED_PROXIES_UNSET' | 'TRUSTED_PROXIES_IGNORED' | 'CHALLENGE_SKIPPED_BEHIND_PROXY' | 'CLIENTS_SHARE_ONE_ADDRESS' | 'CRAWLERS_FROM_OTHER_ADDRESSES' | 'CRAWLERS_CHALLENGED_BY_ADDRESS' | 'BOT_PROGRAMS_REFUSED' | 'BOT_SEARCH_ENGINE_REFUSED' | 'POLICY_NEEDS_NEWER_AGENT' | 'SETTINGS_REFUSED' | 'APP_NOT_SERVED';
export interface ProxyWarning {
  code: ProxyWarningCode | (string & {});
  message: string;
}

/** repository.App, routing fields are nullable pointers on the server. */
export interface App {
  id: string;
  project_id: string;
  name: string;
  // WAF-target fields
  upstream_url: string | null;
  listen_host?: string | null;
  listen_port?: number | null;
  proxy_config?: ProxyConfig;
  /** Present when proxy_config needs attention. */
  proxy_warnings?: ProxyWarning[];
  /** Viewer reads: proxy_config header values and upstream userinfo were blanked. */
  secrets_redacted?: boolean;
  /** With secrets_redacted: whether any proxy header value is configured. */
  proxy_header_values_set?: boolean;
  /** FastCGI upstream settings ('' when unused; absent from older control planes). */
  fcgi_doc_root?: string;
  fcgi_index?: string;
  /** Keep the FastCGI connection open between requests (absent from older control planes: off). */
  fcgi_keep_conn?: boolean;
  /** Maintenance mode is on: the serving agent answers with the maintenance page (absent from older control planes). */
  maintenance_enabled?: boolean;
  created_at: string;
  updated_at: string;
}

/** PUT …/apps/:appId (handlers/apps.go updateAppBody); omitted fields keep their value. */
export interface AppUpdateBody {
  name?: string;
  listen_host?: string;
  listen_port?: number;
  upstream_url?: string;
  /** Each FastCGI field is optional and patched on its own: absent keeps the stored value; an empty fcgi_index means index.php. */
  fcgi_doc_root?: string;
  fcgi_index?: string;
  /** Absent keeps the stored value. */
  fcgi_keep_conn?: boolean;
  proxy_config?: ProxyConfig;
}

/** botNotices adds the warnings of the bad bot protection, which are slow to read: for a list that shows them. */
export async function listApps(projectId: string, page?: PageParams, botNotices = false) {
  return api<{ apps: App[] } & PageMeta>(withPage(`/api/projects/${projectId}/apps${botNotices ? '?bot_notices=true' : ''}`, page));
}

export async function getApp(projectId: string, appId: string) {
  return api<{ app: App }>(`/api/projects/${projectId}/apps/${appId}`);
}

export async function createApp(projectId: string, body: Partial<App>) {
  return api<{ app: App }>(`/api/projects/${projectId}/apps`, {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export async function updateApp(projectId: string, appId: string, body: AppUpdateBody) {
  return api<{ app: App }>(`/api/projects/${projectId}/apps/${appId}`, {
    method: 'PUT',
    body: JSON.stringify(body),
  });
}

export async function deleteApp(projectId: string, appId: string) {
  return api<{ deleted: boolean }>(`/api/projects/${projectId}/apps/${appId}`, {
    method: 'DELETE',
  });
}

// Maintenance mode.
/** domain.Maintenance: what the serving WAF agent answers with while `enabled`. */
export interface Maintenance {
  enabled: boolean;
  /** Plain text; '' shows the default message. At most 500 characters. */
  message: string;
  /** '' or YYYY-MM-DDTHH:MM:SSZ (UTC). Shown to visitors and sent as Retry-After; maintenance never ends by itself. */
  end_time: string;
  /** Replaces the standard page for browsers; '' keeps the standard page. At most 65,536 bytes. */
  custom_html: string;
  /** IP addresses and CIDR ranges that still reach the site. */
  allow_ips: string[];
  /** Paths (and everything below them) that still reach the site. */
  allow_paths: string[];
  /** Set by the server when maintenance goes on; '' while off. */
  started_at: string;
}

/** PUT body: the whole object, `started_at` is set by the server. */
export type MaintenanceBody = Omit<Maintenance, 'started_at'>;

/** Answer of GET and PUT …/apps/:appId/maintenance. */
export interface MaintenanceState {
  maintenance: Maintenance;
  /** The serving agent reports maintenance mode: false = it does not, null = no agent or it never said. */
  agent_supported: boolean | null;
  /** The caller's address as the control plane sees it. */
  client_ip: string;
  default_message: string;
  stock_html: string;
}

const hasMaintenance = (body: unknown): boolean => {
  const value = (body as { maintenance?: unknown } | null)?.maintenance;
  return value !== null && typeof value === 'object';
};

export async function getAppMaintenance(projectId: string, appId: string) {
  return api<MaintenanceState>(`/api/projects/${projectId}/apps/${appId}/maintenance`, {}, hasMaintenance);
}

export async function putAppMaintenance(projectId: string, appId: string, body: MaintenanceBody) {
  return api<MaintenanceState>(
    `/api/projects/${projectId}/apps/${appId}/maintenance`,
    { method: 'PUT', body: JSON.stringify(body) },
    hasMaintenance
  );
}
