import { stringFields } from './internal';
import { storeSessionToken } from './session';
import { api, type ApiResult, type OkResponse } from './client';

/** System role of a user account. */
export type SystemRole = 'admin' | 'user';

export interface User {
  id: string;
  email: string;
  name: string;
  role: SystemRole | string;
  totp_enabled?: boolean;
  backup_codes_remaining?: number;
  /** GET /api/me, administrators only: requests arrive through a proxy that server.trusted_proxies does not name. */
  proxy_not_trusted?: boolean;
}

// Shapes mirror internal/adapter/http/handlers/auth.go.

/** `user` object of a session response (no 2FA fields). */
export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: SystemRole | string;
}

/** POST /api/login (no 2FA), /api/login/2fa, /api/register/invite. */
export interface AuthSession {
  token: string;
  user: AuthUser;
  requires_2fa?: undefined;
  temp_token?: undefined;
}

/** POST /api/login when the account has 2FA: finish with login2fa(temp_token, code). */
export interface TwoFactorChallenge {
  requires_2fa: true;
  temp_token: string;
  token?: undefined;
  user?: undefined;
}

export type LoginResponse = AuthSession | TwoFactorChallenge;

export function isTwoFactorChallenge(value: LoginResponse | null | undefined): value is TwoFactorChallenge {
  return value?.requires_2fa === true;
}

export interface TwoFactorSetup { secret: string; otpauth: string }
/** POST /api/profile/2fa/enable; `token` replaces the session token. */
export interface TwoFactorEnabled { message: string; backup_codes: string[]; backup_codes_warning?: string; token: string }
/** A response that revoked every earlier token and carries this session's replacement. */
export interface TokenReplacedResponse { message: string; token: string }
export interface BackupCodes { backup_codes: string[] }
/** PUT /api/me answers without the role; merge it into the stored user. */
export interface ProfileUpdate { id: string; email: string; name: string }

function isAuthSession(body: unknown): boolean {
  if (!stringFields('token')(body)) return false;
  const user = (body as Record<string, unknown>).user;
  return stringFields('id', 'email', 'role')(user)
    && typeof (user as Record<string, unknown>).name === 'string';
}

function isLoginResponse(body: unknown): boolean {
  return isAuthSession(body) || (stringFields('temp_token')(body)
    && (body as Record<string, unknown>).requires_2fa === true);
}

export async function login(email: string, password: string): Promise<ApiResult<LoginResponse>> {
  return api<LoginResponse>('/api/login', {
    method: 'POST',
    body: JSON.stringify({ email, password })
  }, isLoginResponse);
}

export async function login2fa(temp_token: string, code: string): Promise<ApiResult<AuthSession>> {
  return api<AuthSession>('/api/login/2fa', {
    method: 'POST',
    body: JSON.stringify({ temp_token, code })
  }, isAuthSession);
}

// Password recovery by email.
/** Whether this server can send reset emails (mail server and base URL set). Nothing per account. */
export interface RecoveryInfo { email_recovery: boolean }

export async function getRecoveryInfo(): Promise<ApiResult<RecoveryInfo>> {
  return api<RecoveryInfo>('/api/auth/recovery', {}, (body) =>
    body !== null && typeof body === 'object' && typeof (body as Record<string, unknown>).email_recovery === 'boolean');
}

/**
 * Asks for a reset email. The answer is the same `{"ok": true}` for every
 * well-formed address, registered or not (no account enumeration); 400
 * VALIDATION_FAILED for a malformed one, 429 RATE_LIMIT_EXCEEDED.
 */
export async function requestPasswordReset(email: string): Promise<ApiResult<OkResponse>> {
  return api<OkResponse>('/api/auth/forgot-password', {
    method: 'POST',
    body: JSON.stringify({ email }),
  });
}

/**
 * Sets a new password with the token of a reset link. 400
 * RESET_TOKEN_INVALID (unknown, expired, used or replaced link) or
 * VALIDATION_FAILED (password policy). Every session of the account ends;
 * no session is returned.
 */
export async function resetPassword(token: string, newPassword: string): Promise<ApiResult<OkResponse>> {
  return api<OkResponse>('/api/auth/reset-password', {
    method: 'POST',
    body: JSON.stringify({ token, new_password: newPassword }),
  });
}

/** Issues a new pending TOTP secret (POST, no body). 409 TOTP_ALREADY_ENABLED. */
export async function setup2fa(): Promise<ApiResult<TwoFactorSetup>> {
  return api<TwoFactorSetup>('/api/profile/2fa/setup', { method: 'POST' }, stringFields('secret', 'otpauth'));
}

/** Stores the replacement token of a successful response before the caller sees it. */
async function withReplacementToken<T extends { token?: string }>(res: Promise<ApiResult<T>>): Promise<ApiResult<T>> {
  const out = await res;
  if (out.data) storeSessionToken(out.data.token);
  return out;
}

/**
 * Confirms the pending secret with a code and the current password.
 * 400 VALIDATION_FAILED / TOTP_SETUP_REQUIRED / INVALID_TOTP_CODE,
 * 401 INVALID_PASSWORD (session stays), 409 TOTP_ALREADY_ENABLED,
 * 429 TOTP_TOO_MANY_ATTEMPTS. The replacement token is stored.
 */
export async function enable2fa(code: string, password: string): Promise<ApiResult<TwoFactorEnabled>> {
  return withReplacementToken(api<TwoFactorEnabled>('/api/profile/2fa/enable', {
    method: 'POST',
    body: JSON.stringify({ code, password })
  }, stringFields('token')));
}

/**
 * code: from the authenticator, or a backup code. 400 INVALID_TOTP_CODE, 401 INVALID_PASSWORD (session stays),
 * 429 TOTP_TOO_MANY_ATTEMPTS. The replacement token is stored.
 */
export async function disable2fa(code: string, password: string): Promise<ApiResult<TokenReplacedResponse>> {
  return withReplacementToken(api<TokenReplacedResponse>('/api/profile/2fa/disable', {
    method: 'POST',
    body: JSON.stringify({ code, password })
  }, stringFields('token')));
}

/**
 * Logs out every session of the user, this one included. The caller
 * clears the session and goes to the login page. 503 AUTH_UNAVAILABLE is
 * retryable and leaves the session alone.
 */
export async function logoutAll(): Promise<ApiResult<OkResponse>> {
  return api<OkResponse>('/api/account/logout-all', { method: 'POST' });
}

export async function regenerateBackupCodes(code: string): Promise<ApiResult<BackupCodes>> {
  return api<BackupCodes>('/api/profile/2fa/backup-codes/regenerate', {
    method: 'POST',
    body: JSON.stringify({ code })
  });
}
// Profile.
export async function getMe() {
  return api<User>('/api/me');
}

/** Resolves to id/email/name only, use auth.updateUser() (or setAuth) to keep the role. */
export async function updateProfile(name: string) {
  return api<ProfileUpdate>('/api/me', {
    method: 'PUT',
    body: JSON.stringify({ name }),
  });
}

/** 401 INVALID_PASSWORD leaves the session; on success the replacement token is stored. */
export async function changePassword(currentPassword: string, newPassword: string) {
  return withReplacementToken(api<TokenReplacedResponse>('/api/me/password', {
    method: 'PUT',
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  }, stringFields('token')));
}

// Registration with an invite.
export function registerWithInvite(data: { token: string; email: string; name: string; password: string }) {
  return api<{ token: string; user: User }>('/api/register/invite', {
    method: 'POST',
    body: JSON.stringify(data),
  }, isAuthSession);
}

// No user search: GET /api/users/search listed accounts across tenants.
