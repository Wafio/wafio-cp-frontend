import { toast } from '../stores/toast';
import { ENV_API_BASE, getBase } from './internal';
import { getToken, handleUnauthorized, isSessionExpired, parseRetryAfter } from './session';

/**
 * Absolute HTTP base of the control plane API as this browser reaches it:
 * `VITE_API_BASE_URL` when set, else the page origin (requests go to
 * `<origin>/api/…`, independent of the SvelteKit base path). Used to prefill
 * the installer's `--url`.
 */
export function apiBaseUrl(): string {
  if (ENV_API_BASE) return ENV_API_BASE;
  return typeof window !== 'undefined' ? window.location.origin : 'http://localhost:9087';
}

export interface ApiError {
  kind?: "http" | "network" | "protocol" | "aborted";
  status?: number;
  error: string;
  code?: string;
  detail?: string;
  /** Operator hint some handlers add (e.g. 409 AGENT_ONLINE → how to force). */
  hint?: string;
  retry_after_seconds?: number;
  /** 400 SCRIPT_BUILTIN_FORBIDDEN: script built-ins outside the sandbox allowlist. */
  forbidden?: string[];
  /** 400 TOO_MANY_LABELS: the hosts that would carry more than 32 labels. */
  host_ids?: string[];
  /** 400 TOO_MANY_TARGETS: hosts the label selector matched. */
  matched?: number;
  /** 400 VALIDATION_FAILED / 409 SMTP_SETTINGS_MANAGED: the request field it names. */
  field?: string;
  /** 400 INVALID_CERTIFICATE: why the upload was refused (bad_pem, key_mismatch, ...). */
  reason?: string;
  /** 400 INVALID_CERTIFICATE (names_do_not_cover), 409 CERTIFICATE_DOES_NOT_COVER: the host the certificate misses. */
  host?: string;
  /** 409 ACME_REQUEST_TOO_SOON: seconds until a new request is accepted. */
  retry_after?: number;
  /** 409 AGENT_TOO_OLD: the part the agent cannot apply (redirects, compression, static_files, cache, path_upstreams). */
  feature?: string;
  /** 409 AGENT_TOO_OLD, FEATURE_UNSUPPORTED: the name of the WAF agent. */
  agent?: string;
  /** 409 FEATURE_UNSUPPORTED: the parts the agent cannot run. */
  parts?: string[];
  /** 400 INVALID_CONNECTION_LIMIT: the range the server accepts. */
  min?: number;
  max?: number;
}

/** Result shape of every call in this module. */
export type ApiResult<T> = { data?: T; error?: ApiError };

/** `{"ok": true}` action acknowledgement. */
export interface OkResponse { ok: boolean }

/** ?limit=&offset= of a paged list (handlers/helpers.go parsePage). An
 *  omitted limit returns up to the endpoint maximum (100; blocklists 1000;
 *  custom rules 200); a larger limit is clamped. */
export interface PageParams { limit?: number; offset?: number }

/** Paging fields every paged list response carries: `total` counts all rows,
 *  `limit`/`offset` describe the returned window. */
export interface PageMeta { total: number; limit: number; offset: number }

/** The error of a non-2xx JSON response: every field the server may add, kept only when it has the right type. */
function httpError(res: Response, body: any, code: string | undefined): ApiError {
  return {
    kind: "http",
    status: res.status,
    error: typeof body?.error === 'string' ? body.error : 'Request failed',
    code,
    detail: body?.detail,
    hint: typeof body?.hint === 'string' ? body.hint : undefined,
    retry_after_seconds: typeof body?.retry_after_seconds === 'number'
      ? body.retry_after_seconds
      : parseRetryAfter(res.headers?.get?.('Retry-After')),
    forbidden: Array.isArray(body?.forbidden)
      ? body.forbidden.filter((name: unknown): name is string => typeof name === 'string')
      : undefined,
    host_ids: Array.isArray(body?.host_ids)
      ? body.host_ids.filter((id: unknown): id is string => typeof id === 'string')
      : undefined,
    matched: typeof body?.matched === 'number' ? body.matched : undefined,
    field: typeof body?.field === 'string' ? body.field : undefined,
    reason: typeof body?.reason === 'string' ? body.reason : undefined,
    host: typeof body?.host === 'string' ? body.host : undefined,
    retry_after: typeof body?.retry_after === 'number' ? body.retry_after : undefined,
    feature: typeof body?.feature === 'string' ? body.feature : undefined,
    agent: typeof body?.agent === 'string' ? body.agent : undefined,
    parts: Array.isArray(body?.parts) ? body.parts.filter((part: unknown): part is string => typeof part === 'string') : undefined,
    min: typeof body?.min === 'number' ? body.min : undefined,
    max: typeof body?.max === 'number' ? body.max : undefined,
  };
}

let bundleToast = '';

/** A save that leaves a WAF agent over its size limit is still a success, so every caller would only say "Saved". */
function showBundleWarning(body: { bundle_warning?: unknown } | null) {
  if (typeof body?.bundle_warning !== 'string') return;
  toast.dismiss(bundleToast);
  bundleToast = toast.warning(body.bundle_warning, 'Agent gets no changes', 0);
  delete body.bundle_warning;
}

export async function api<T>(
  path: string,
  options: RequestInit & { json?: unknown } = {},
  validateResponse?: (body: unknown) => boolean
): Promise<{ data?: T; error?: ApiError }> {
  const base = getBase();
  const token = getToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const { json, ...fetchOptions } = options;
  if (json !== undefined) {
    fetchOptions.body = JSON.stringify(json);
  }

  let res: Response;
  try {
    res = await fetch(`${base}${path}`, { ...fetchOptions, headers });
  } catch (cause) {
    const aborted = cause instanceof Error && cause.name === 'AbortError';
    return { error: { kind: aborted ? 'aborted' : 'network', error: aborted ? 'Request cancelled' : 'Unable to reach the server. Please retry.' } };
  }
  if (res.status === 204 && !validateResponse) return {data: undefined};
  let body: any;
  try {
    body = await res.json();
    if (typeof body !== 'object') throw new Error('Invalid response');
  } catch {
    if (isSessionExpired(path, res.status)) handleUnauthorized();
    return { error: { kind: res.ok ? 'protocol' : 'http', status: res.status, error: res.ok ? 'Invalid response from server' : `Request failed (${res.status})` } };
  }

  if (!res.ok) {
    const code = typeof body?.code === 'string' ? body.code : undefined;
    if (isSessionExpired(path, res.status, code)) handleUnauthorized();
    return { error: httpError(res, body, code) };
  }
  if (validateResponse && !validateResponse(body)) return {error:{kind:"protocol",status:res.status,error:"Server response does not match the operation"}};
  const method = (options.method ?? 'GET').toUpperCase();
  if (!['GET', 'HEAD'].includes(method) && (!body || Array.isArray(body) || Object.keys(body).length === 0)) {
    return { error: { kind: 'protocol', status: res.status, error: 'Server did not confirm the operation' } };
  }
  showBundleWarning(body);
  return { data: body as T };
}
