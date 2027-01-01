import { api } from './client';

export type EdgePart = 'redirects' | 'compression' | 'static_files' | 'cache';
export type StaticMissing = 'app' | 'not_found';

export interface AppCompression {
  enabled: boolean;
  /** Smallest answer that is compressed, in bytes (0 to 1 MiB). */
  min_bytes: number;
}

export interface AppStaticFiles {
  enabled: boolean;
  /** An absolute folder on the host of the agent; '' until one is chosen. */
  root: string;
  missing: StaticMissing;
  /** Browser cache time of a served file in seconds; 0 sets none. */
  max_age_s: number;
}

export interface AppCacheRule {
  prefix: string;
  action: 'cache' | 'bypass';
  ttl_s: number;
  signed_in: boolean;
}

export interface AppCache {
  enabled: boolean;
  default_ttl_s: number;
  stale_if_error_s: number;
  disk_bytes: number;
  memory_bytes: number;
  max_object_bytes: number;
  session_cookies: string[];
  rules: AppCacheRule[];
}

export type EdgeRefusalCode =
  | '' | 'invalid' | 'root_missing' | 'root_not_directory' | 'root_unreadable' | 'root_forbidden'
  | 'cache_dir_unusable' | 'disk_too_small' | 'memory_too_small' | 'listen_refused' | 'unknown';

/** What the agent reported about one part. `detail` came from the agent: show it as text, never as markup. */
export interface AppEdgeFeatureState {
  feature: EdgePart | 'unknown';
  state: 'applied' | 'refused' | 'unknown';
  code: EdgeRefusalCode;
  detail: string;
  /** For refused: the agent keeps the part it applied before (true), or the part is off (false). */
  running_previous: boolean;
}

export interface AppDeliveryAgent {
  id: string;
  name: string;
  online: boolean;
  /** true = it applies the part; false = it said Hello without it, so it is older than the part; null = it never said. */
  features: Record<EdgePart, boolean | null>;
}

export interface AppDeliveryStatus {
  agent_id: string;
  /** The bundle generation the report answers; below `AppDelivery.generation` the agent has not answered the latest bundle. */
  generation: number;
  received_at: string;
  redirects: AppEdgeFeatureState | null;
  compression: AppEdgeFeatureState | null;
  static_files: AppEdgeFeatureState | null;
  cache: AppEdgeFeatureState | null;
}

export interface AppCompressionStats {
  responses: number;
  skipped_streamed: number;
  bytes_saved: number;
}

export interface AppCacheStats {
  requests: number;
  hits_memory: number;
  hits_disk: number;
  misses: number;
  bypass: number;
  stale: number;
  stored: number;
  skipped_no_lifetime: number;
  skipped_private: number;
  skipped_too_large: number;
  skipped_streamed: number;
  skipped_disk_full: number;
  evictions: number;
  corrupt: number;
  disk_bytes: number;
  memory_bytes: number;
  objects: number;
}

export interface AppCachePurge {
  id: string;
  scope: 'url' | 'prefix' | 'app';
  url: string;
  state: 'pending' | 'done' | 'failed';
  error: string;
  by: string;
  agent: string;
  created_at: string;
  finished_at: string | null;
}

/** Answer of GET …/apps/:appId/delivery. */
export interface AppDelivery {
  compression: AppCompression;
  static_files: AppStaticFiles;
  cache: AppCache;
  /** The WAF agent that serves the application; null when none does. */
  agent: AppDeliveryAgent | null;
  /** The bundle generation of that agent; null when none serves the application. */
  generation: number | null;
  /** Its last report; null until it reported. */
  status: AppDeliveryStatus | null;
  cache_stats: AppCacheStats | null;
  compression_stats: AppCompressionStats | null;
  purges: AppCachePurge[];
}

/** Answer of a PUT: the object as stored and the bundle generation it goes out with (null without an agent). */
export interface AppCompressionSaved { compression: AppCompression; generation: number | null }
export interface AppStaticFilesSaved { static_files: AppStaticFiles; generation: number | null }
export interface AppCacheSaved { cache: AppCache; generation: number | null }
/** What a removal of stored copies names: one address, everything under a path, or everything (`url` is then left out). */
export interface AppCachePurgeInput { scope: AppCachePurge['scope']; url?: string }

const hasDelivery = (body: unknown): boolean => {
  const value = body as { compression?: unknown; static_files?: unknown; cache?: unknown } | null;
  return [value?.compression, value?.static_files, value?.cache].every((part) => part !== null && typeof part === 'object');
};

export async function getAppDelivery(projectId: string, appId: string) {
  return api<AppDelivery>(`/api/projects/${projectId}/apps/${appId}/delivery`, {}, hasDelivery);
}

/** PUT bodies are the whole object: a left-out number takes its default, an explicit 0 is kept. */
export async function putAppCompression(projectId: string, appId: string, body: AppCompression) {
  return api<AppCompressionSaved>(
    `/api/projects/${projectId}/apps/${appId}/delivery/compression`,
    { method: 'PUT', body: JSON.stringify(body) },
    (value) => typeof (value as { compression?: unknown } | null)?.compression === 'object'
  );
}

export async function putAppStaticFiles(projectId: string, appId: string, body: AppStaticFiles) {
  return api<AppStaticFilesSaved>(
    `/api/projects/${projectId}/apps/${appId}/delivery/static-files`,
    { method: 'PUT', body: JSON.stringify(body) },
    (value) => typeof (value as { static_files?: unknown } | null)?.static_files === 'object'
  );
}

export async function putAppCache(projectId: string, appId: string, body: AppCache) {
  return api<AppCacheSaved>(
    `/api/projects/${projectId}/apps/${appId}/delivery/cache`,
    { method: 'PUT', body: JSON.stringify(body) },
    (value) => typeof (value as { cache?: unknown } | null)?.cache === 'object'
  );
}

/** Queues the removal of stored copies; answers the row (state pending until the agent answers). */
export async function purgeAppCache(projectId: string, appId: string, body: AppCachePurgeInput) {
  return api<AppCachePurge>(
    `/api/projects/${projectId}/apps/${appId}/cache/purge`,
    { method: 'POST', body: JSON.stringify(body) },
    (value) => typeof (value as { id?: unknown } | null)?.id === 'string'
  );
}
