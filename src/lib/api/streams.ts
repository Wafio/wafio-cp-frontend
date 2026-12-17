import { getBase, stringFields } from './internal';
import { api, type ApiError } from './client';

// EventSource cannot send an Authorization header, so an SSE URL carries its
// credential in the query string. A stream ticket is valid for one stream of
// one project, for 60 s, once, request a new one for every (re)connect.

export type ProjectStreamName = 'host' | 'waf' | 'agent-decisions';

export interface StreamTicket {
  ticket: string;
  stream: ProjectStreamName;
  expires_at: string;
  expires_in: number;
}

export function createStreamTicket(projectId: string, stream: ProjectStreamName) {
  return api<StreamTicket>(
    `/api/projects/${encodeURIComponent(projectId)}/stream-ticket`,
    { method: 'POST', json: { stream } },
    stringFields('ticket'),
  );
}

/** URL of a project SSE endpoint authenticated by `ticket`. */
export function projectStreamURL(
  projectId: string,
  stream: ProjectStreamName,
  ticket: string,
  params: Record<string, string | undefined> = {},
  base: string = getBase(),
): string {
  const q = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') q.set(key, value);
  }
  q.set('ticket', ticket);
  return `${base}/api/projects/${encodeURIComponent(projectId)}/${stream}/stream?${q}`;
}

/**
 * Requests a ticket and returns the stream URL for one connection, e.g.
 * `const r = await openProjectStreamURL(id, 'waf'); if (r.url) es = new EventSource(r.url)`.
 * Call it again for every reconnect: a ticket is spent by the first request.
 * A 401/403/404 error means the stream will not open, stop retrying.
 */
export async function openProjectStreamURL(
  projectId: string,
  stream: ProjectStreamName,
  params: Record<string, string | undefined> = {},
): Promise<{ url?: string; error?: ApiError }> {
  const res = await createStreamTicket(projectId, stream);
  if (res.error || !res.data) return { error: res.error ?? { kind: 'protocol', error: 'No stream ticket issued' } };
  return { url: projectStreamURL(projectId, stream, res.data.ticket, params) };
}
