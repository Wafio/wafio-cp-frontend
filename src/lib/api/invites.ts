import { stringFields, withPage } from './internal';
import { api, type OkResponse, type PageMeta, type PageParams } from './client';

/**
 * An invite as the invite endpoints return it. Admin list rows carry
 * created_at/created_by/used_at but no invite_url; project list rows and
 * create responses carry invite_url.
 */
export interface InviteToken {
  token: string;
  role?: string;
  email: string;
  invite_url?: string;
  expires_at: string;
  used_at?: string | null;
  created_at?: string;
  created_by?: string;
  project_id?: string;
}

/** POST /admin/invites and POST /projects/:id/members/invite. */
export interface CreatedInvite { token: string; invite_url: string; email: string; expires_at: string }

/** GET /projects/:id/members/invites row. */
export interface ProjectInvite { token: string; email: string; role: string; expires_at: string; invite_url: string }

export function adminListInvites(page?: PageParams) {
  return api<{ invites: InviteToken[] } & PageMeta>(withPage('/api/admin/invites', page));
}

export function adminCreateInvite(email?: string) {
  return api<CreatedInvite>('/api/admin/invites', { method: 'POST', body: JSON.stringify({ email: email ?? '' }) });
}

export function adminDeleteInvite(token: string) {
  return api<OkResponse>(`/api/admin/invites/${encodeURIComponent(token)}`, { method: 'DELETE' });
}

export interface InviteInfo {
  email: string;
  expires_at: string;
  project_id?: string;
  project_name?: string;
  role: string;
  user_exists: boolean;
}

export function getInviteInfo(token: string) {
  return api<InviteInfo>(`/api/invite/${encodeURIComponent(token)}`);
}

export function createProjectInvite(projectId: string, email: string, role: string) {
  return api<CreatedInvite>(
    `/api/projects/${projectId}/members/invite`,
    { method: 'POST', body: JSON.stringify({ email, role }) }, stringFields('token', 'invite_url', 'expires_at')
  );
}

export function acceptInvite(token: string) {
  return api<{ project_id: string; role: string; ok: boolean }>(
    `/api/invite/${encodeURIComponent(token)}/accept`,
    { method: 'POST' }
  );
}

export function listProjectInvites(projectId: string, offset = 0) {
 return api<{invites: ProjectInvite[]; total:number}>(`/api/projects/${projectId}/members/invites?limit=20&offset=${offset}`);
}
export function revokeProjectInvite(projectId: string, token:string) {
 return api<{ok:boolean}>(`/api/projects/${projectId}/members/invites/${encodeURIComponent(token)}`,{method:'DELETE'});
}
