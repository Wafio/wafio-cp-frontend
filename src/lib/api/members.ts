import { withPage } from './internal';
import { api, type OkResponse, type PageMeta, type PageParams } from './client';
import type { ProjectRole } from './projects';

export interface ProjectMember {
  id: string;
  project_id: string;
  user_id: string;
  user_email: string;
  user_name: string;
  role: ProjectRole | string;
  created_at: string;
}

export function listProjectMembers(projectId: string, page?: PageParams) {
  return api<{ members: ProjectMember[] } & PageMeta>(withPage(`/api/projects/${projectId}/members`, page));
}

/** 201 `{"ok": true}`, reload the member list for the new row. */
export function addProjectMember(projectId: string, userId: string, role: string) {
  return api<OkResponse>(`/api/projects/${projectId}/members`, {
    method: 'POST',
    body: JSON.stringify({ user_id: userId, role }),
  });
}

export function updateProjectMemberRole(projectId: string, userId: string, role: string) {
  return api<OkResponse>(`/api/projects/${projectId}/members/${userId}`, {
    method: 'PUT',
    body: JSON.stringify({ role }),
  });
}

export function removeProjectMember(projectId: string, userId: string) {
  return api<OkResponse>(`/api/projects/${projectId}/members/${userId}`, {
    method: 'DELETE',
  });
}
