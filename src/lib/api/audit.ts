import { api, type PageParams } from './client';

/** repository.AuditEvent as GET /projects/:id/audit-log returns it; omitempty fields are optional. */
export interface AuditLogEvent {
  id: string;
  project_id: string;
  actor_user_id?: string;
  actor_name?: string;
  actor_email?: string;
  action: string;
  target_type: string;
  target_id?: string;
  target_name?: string;
  ip?: string;
  user_agent?: string;
  metadata?: Record<string, unknown>;
  created_at: string;
}

/** limit/offset and the older page/per_page describe the same window. */
export interface AuditLogPage { events: AuditLogEvent[]; total: number; limit: number; offset: number; page: number; per_page: number }

function auditLogQuery(opts: { action?: string; page?: number; per_page?: number } & PageParams): string {
  const params = new URLSearchParams();
  if (opts.action) params.set('action', opts.action);
  // limit/offset win over page/per_page on the server when both are sent.
  if (opts.limit !== undefined) params.set('limit', String(opts.limit));
  if (opts.offset !== undefined) params.set('offset', String(opts.offset));
  if (opts.page) params.set('page', String(opts.page));
  if (opts.per_page) params.set('per_page', String(opts.per_page));
  const qs = params.toString();
  return qs ? '?' + qs : '';
}

/** Project audit log, typed as the handler answers (string ids, optional fields). */
export async function listProjectAuditEvents(
  projectId: string,
  opts: { action?: string; page?: number; per_page?: number } & PageParams = {}
) {
  return api<AuditLogPage>(`/api/projects/${projectId}/audit-log${auditLogQuery(opts)}`);
}

export interface SystemAuditEvent { id:string; actor_user_id:string; actor_email:string; action:string; target_type:string; target_id:string; outcome:'success'|'failure'; http_status:number; ip:string; user_agent:string; metadata?: Record<string, unknown>; created_at:string }
/** Global audit log (admin). `limit` defaults to 20; the server allows up to 100. */
export function listSystemAudit(page: PageParams = {}) {
  const params = new URLSearchParams({ limit: String(page.limit ?? 20), offset: String(page.offset ?? 0) });
  return api<{ events: SystemAuditEvent[]; total: number }>(`/api/admin/audit-log?${params}`);
}
