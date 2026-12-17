import { stringFields } from './internal';
import { api } from './client';

export interface AdminUser {
  id: string;
  email: string;
  name: string;
  role: string;
  created_at: string;
}

export function adminListUsers(limit = 100, offset = 0) {
  return api<{ users: AdminUser[]; total: number }>(
    `/api/admin/users?limit=${limit}&offset=${offset}`
  );
}

export function adminCreateUser(data: { email: string; name: string; password: string; role: string }) {
  return api<AdminUser>('/api/admin/users', { method: 'POST', json: data }, stringFields('id', 'email', 'role'));
}

export function adminUpdateUser(userId: string, data: { name?: string; role?: string }) {
  return api<AdminUser>(`/api/admin/users/${userId}`, { method: 'PUT', json: data });
}

export function adminDeleteUser(userId: string) {
  return api<{ ok: boolean }>(`/api/admin/users/${userId}`, { method: 'DELETE' });
}

export function adminResetPassword(userId: string, password: string) {
  return api<{ ok: boolean }>(`/api/admin/users/${userId}/reset-password`, {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
}
