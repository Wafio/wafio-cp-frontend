import { normalizeBase } from './internal';

/** localStorage key of the session token, the only definition (stores/auth.ts imports it). */
export const TOKEN_KEY = 'wafio_token';
/** localStorage key of the signed-in user record. */
export const USER_KEY = 'wafio_user';

export function getToken(): string | null {
  if (typeof window === 'undefined' || typeof localStorage === 'undefined') return null;
  return localStorage.getItem(TOKEN_KEY);
}

/**
 * Stores the replacement session token some responses carry (2FA enable and
 * disable, password change): the server revokes every earlier token on those
 * actions, so the next request with the old one would be 401
 * TOKEN_REVOKED. Called by the API functions themselves; the auth store
 * mirrors it with auth.replaceToken().
 */
export function storeSessionToken(token: unknown): token is string {
  if (typeof token !== 'string' || token.length === 0) return false;
  if (typeof localStorage === 'undefined') return false;
  localStorage.setItem(TOKEN_KEY, token);
  return true;
}

/** Seconds from a Retry-After header (delta-seconds or HTTP date); undefined when absent or invalid. */
export function parseRetryAfter(value: string | null | undefined, now = Date.now()): number | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) return Number(trimmed);
  const at = Date.parse(trimmed);
  if (Number.isNaN(at)) return undefined;
  return Math.max(0, Math.ceil((at - now) / 1000));
}

// Session expiry
//
// One place decides what a 401 means. Any 401 from our API ends the session
// (token and user removed, full reload of base + /login?next=<current page>),
// except where 401 is an ordinary answer: the sign-in endpoints themselves
// and a wrong current password on the password-change form.

/** Endpoints whose 401 means "wrong credentials", not "session over". */
const CREDENTIAL_ENDPOINTS = new Set(['/api/login', '/api/login/2fa', '/api/register/invite']);
/** Error codes that come with a 401 but leave the session valid. */
const NON_SESSION_401_CODES = new Set(['INVALID_PASSWORD']);

/**
 * True when a response to `path` (an API path such as "/api/projects/1")
 * means the session is no longer valid.
 */
export function isSessionExpired(path: string, status: number | undefined, code?: string): boolean {
  if (status !== 401) return false;
  const pathname = path.split(/[?#]/)[0].replace(/\/+$/, '');
  if (CREDENTIAL_ENDPOINTS.has(pathname)) return false;
  return !(code && NON_SESSION_401_CODES.has(code));
}

/** Removes the stored token and user. */
export function clearSession(): void {
  if (typeof localStorage === 'undefined') return;
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

/**
 * Login URL that returns to `current` after sign-in:
 * `${base}/login?next=${encodeURIComponent(path + search + hash)}`.
 * No `next` when `current` is the login page itself.
 */
export function loginRedirectPath(base: string, current: { pathname: string; search?: string; hash?: string }): string {
  const prefix = normalizeBase(base);
  const login = `${prefix}/login`;
  if (current.pathname === login || current.pathname === `${login}/`) return login;
  const next = `${current.pathname}${current.search ?? ''}${current.hash ?? ''}`;
  return `${login}?next=${encodeURIComponent(next)}`;
}

/**
 * Validates a `?next=` value before navigating to it after sign-in: only a
 * same-origin absolute path inside the app (under `base`), never a scheme,
 * a protocol-relative "//host", a backslash trick or the login page.
 * Returns the path, or null when it must be ignored.
 */
export function safeNextPath(next: string | null | undefined, base = ''): string | null {
  if (!next) return null;
  const value = next;
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\') || /[\u0000-\u001f]/.test(value)) return null;
  let url: URL;
  try {
    url = new URL(value, 'http://wafio.invalid');
  } catch {
    return null;
  }
  if (url.origin !== 'http://wafio.invalid') return null;
  const prefix = normalizeBase(base);
  if (prefix && url.pathname !== prefix && !url.pathname.startsWith(`${prefix}/`)) return null;
  const appPath = prefix ? url.pathname.slice(prefix.length) || '/' : url.pathname;
  if (appPath === '/login' || appPath.startsWith('/login/')) return null;
  return `${url.pathname}${url.search}${url.hash}`;
}

let sessionRedirectStarted = false;

async function appBasePath(): Promise<string> {
  try {
    const paths: { base?: string } = await import('../paths.js');
    return typeof paths.base === 'string' ? paths.base : '';
  } catch {
    return '';
  }
}

/**
 * Ends the session after a 401: clears the token and user, then reloads the
 * login page with a return path. Repeated calls (parallel requests failing
 * together) redirect once. Also used by stream helpers that see a 401.
 */
export function handleUnauthorized(): void {
  clearSession();
  if (typeof window === 'undefined' || sessionRedirectStarted) return;
  sessionRedirectStarted = true;
  void appBasePath().then((base) => {
    const { pathname, search, hash } = window.location;
    const target = loginRedirectPath(base, { pathname, search, hash });
    if (pathname === target) return;
    if (pathname === `${normalizeBase(base)}/login`) return;
    window.location.assign(target);
  });
}

/** Test hook: allow another redirect in the same JS realm. */
export function resetSessionRedirectForTests(): void {
  sessionRedirectStarted = false;
}
