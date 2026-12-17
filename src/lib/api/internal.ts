import type { PageParams } from './client';

export const normalizeBase = (base: string) => base.replace(/\/+$/, '');
export const ENV_API_BASE = normalizeBase((import.meta.env.VITE_API_BASE_URL ?? '').trim());

export const getBase = () => {
  if (ENV_API_BASE) return ENV_API_BASE;
  return typeof window !== 'undefined' ? '' : 'http://localhost:9087';
};

/** Appends limit/offset to `path` (which may already have a query string). */
export function withPage(path: string, page?: PageParams): string {
  const params = new URLSearchParams();
  if (page?.limit !== undefined) params.set('limit', String(page.limit));
  if (page?.offset !== undefined) params.set('offset', String(page.offset));
  const qs = params.toString();
  if (!qs) return path;
  return `${path}${path.includes('?') ? '&' : '?'}${qs}`;
}

export const stringFields = (...names:string[]) => (body:unknown):boolean => body !== null && typeof body === 'object' && names.every(name => typeof (body as Record<string,unknown>)[name] === 'string' && (body as Record<string,string>)[name].length > 0);

/** Optional query suffix: `?agent_id=<id>`, else `?host_id=<id>`, else empty. */
export function aq(agentId?: string, hostId?: string): string {
  if (agentId) return `?agent_id=${encodeURIComponent(agentId)}`;
  if (hostId) return `?host_id=${encodeURIComponent(hostId)}`;
  return '';
}
/** Same as `aq` for a URL that already has a query string. */
export function aqs(url: string, agentId?: string, hostId?: string): string {
  if (agentId) return `${url}&agent_id=${encodeURIComponent(agentId)}`;
  if (hostId) return `${url}&host_id=${encodeURIComponent(hostId)}`;
  return url;
}
