import { getBase } from './internal';
import { getToken, handleUnauthorized, isSessionExpired } from './session';
import { api, type OkResponse } from './client';

export interface MalwareCredentialStatus {
  configured: boolean;
  source: 'none' | 'saved' | 'environment';
  editable: boolean;
}

export const getMalwareCredentials = () => api<MalwareCredentialStatus>('/api/admin/security-data/malware-credentials', { cache: 'no-store' }, (body) => {
  const value = body as MalwareCredentialStatus;
  return typeof value?.configured === 'boolean' && typeof value.editable === 'boolean' && ['none', 'saved', 'environment'].includes(value.source);
});
export const saveMalwareCredentials = (authKey: string) => api<{ ok: boolean }>('/api/admin/security-data/malware-credentials', { method: 'PUT', json: { auth_key: authKey } }, (body) => (body as { ok?: boolean })?.ok === true);
export const removeMalwareCredentials = () => api<{ ok: boolean }>('/api/admin/security-data/malware-credentials', { method: 'DELETE' }, (body) => (body as { ok?: boolean })?.ok === true);

// Email (SMTP) settings, handlers/mail_settings.go.
export type SmtpSecurity = 'auto' | 'starttls' | 'tls' | 'none';
/** config = config.yaml / WAFIO_* (read-only here); saved = set on this page. */
export type SmtpSettingSource = 'config' | 'saved' | 'default' | 'none';
export type SmtpField = 'host' | 'port' | 'security' | 'username' | 'password' | 'from_address' | 'from_name' | 'base_url';

/** Effective settings with a source per field. The password is never sent back, only password_set. */
export interface SmtpSettings {
  host: string;
  port: number;
  security: SmtpSecurity | string;
  username: string;
  password_set: boolean;
  from_address: string;
  from_name: string;
  base_url: string;
  sources: Partial<Record<SmtpField, SmtpSettingSource>>;
  smtp_managed_by_config: boolean;
  base_url_managed_by_config: boolean;
  editable: boolean;
  mail_configured: boolean;
  recovery_available: boolean;
  base_url_problem?: string;
}

/** Partial update: omitted = keep; empty password = keep; clear_password removes it. */
export interface SmtpSettingsUpdate {
  host?: string;
  port?: number;
  security?: SmtpSecurity;
  username?: string;
  password?: string;
  clear_password?: boolean;
  from_address?: string;
  from_name?: string;
  base_url?: string;
}

function isSmtpSettings(body: unknown): boolean {
  const v = body as SmtpSettings;
  return !!v && typeof v === 'object' && typeof v.host === 'string' && typeof v.port === 'number'
    && typeof v.password_set === 'boolean' && typeof v.editable === 'boolean'
    && typeof v.sources === 'object' && v.sources !== null;
}

export const getSmtpSettings = () =>
  api<SmtpSettings>('/api/admin/smtp-settings', { cache: 'no-store' }, isSmtpSettings);
/** 400 VALIDATION_FAILED (with `field`), 409 SMTP_SETTINGS_MANAGED, 503 SMTP_SETTINGS_UNAVAILABLE. */
export const updateSmtpSettings = (update: SmtpSettingsUpdate) =>
  api<SmtpSettings>('/api/admin/smtp-settings', { method: 'PUT', json: update }, isSmtpSettings);
export const clearSmtpSettings = () =>
  api<OkResponse>('/api/admin/smtp-settings', { method: 'DELETE' }, (body) => (body as { ok?: boolean })?.ok === true);
/**
 * Sends a test email with the settings in force, by default to the caller.
 * 409 SMTP_NOT_CONFIGURED; 502 SMTP_TEST_FAILED with a sanitized `error`;
 * 429 after three tests a minute.
 */
export const sendSmtpTest = (to?: string) =>
  api<{ ok: boolean; to: string }>('/api/admin/smtp-settings/test', { method: 'POST', json: to ? { to } : {} },
    (body) => (body as { ok?: boolean })?.ok === true);

// Data retention and database size, GET/PUT /api/admin/storage.
/** Tables with an operator-set retention. */
export type RetentionTable = 'waf_decisions' | 'host_security_events' | 'host_fw_features' | 'host_sec_features' | 'host_enforcement_events';
/** policy = TimescaleDB retention policy; drop_chunks / delete = the control plane removes old data; none = nothing removes it. */
export type RetentionMode = 'policy' | 'drop_chunks' | 'delete' | 'none';
export type StorageLevel = 'none' | 'ok' | 'warning' | 'critical';
/** budget = size against the configured budget; filesystem = the disk holding the database. */
export type StorageLevelReason = 'budget' | 'filesystem' | '';

export interface StorageCompression {
  enabled: boolean;
  compress_after_days: number | null;
  compressed_chunks: number;
  total_chunks: number;
  before_bytes: number | null;
  after_bytes: number | null;
  ratio: number | null;
}

export interface StorageTable {
  table: RetentionTable | (string & {});
  label: string;
  time_column: string;
  retention_days: number;
  default_days: number;
  min_days: number;
  max_days: number;
  /** A value saved on the Data retention page (else the default applies). */
  saved: boolean;
  live_days: number | null;
  mode: RetentionMode | (string & {});
  active: boolean;
  inactive_reason: string;
  last_run_at: string | null;
  last_run_deleted: number | null;
  hypertable: boolean;
  total_bytes: number | null;
  compression: StorageCompression | null;
  chunk_count: number | null;
  oldest_at: string | null;
  oldest_kind: 'chunk' | 'row' | '';
  ingest_bytes_per_day: number | null;
}

export interface StorageFilesystem {
  known: boolean;
  free_bytes: number | null;
  total_bytes: number | null;
  used_ratio: number | null;
  /** Why the filesystem is unknown, when it is. */
  reason: string;
}

export interface StorageDatabase {
  size_bytes: number | null;
  budget_bytes: number | null;
  used_ratio: number | null;
  level: StorageLevel;
  level_reason: StorageLevelReason;
  warning_ratio: number;
  critical_ratio: number;
  ingest_bytes_per_day: number | null;
  growth_bytes_per_day: number | null;
  growth_source: 'chunks' | 'observed' | 'unknown';
  projected_size_bytes: number | null;
  days_until_full: number | null;
  projection: 'fills' | 'stable' | 'unknown';
  filesystem: StorageFilesystem;
  checked_at: string | null;
}

export interface StorageStatus {
  checked_at: string;
  timescaledb: { installed: boolean; version: string; license: string; policies_supported: boolean; note: string };
  tables: StorageTable[];
  database: StorageDatabase;
}

/** GET /api/admin/storage/alert: what the shell banner and header indicator need. */
export interface StorageAlert {
  level: StorageLevel;
  level_reason: StorageLevelReason;
  size_bytes: number | null;
  budget_bytes: number | null;
  used_ratio: number | null;
  filesystem_used_ratio: number | null;
  days_until_full: number | null;
  checked_at: string | null;
}

/** Retention update: days per table, null = back to the default. */
export interface RetentionUpdate { tables: Partial<Record<RetentionTable | (string & {}), number | null>> }

function isStorageStatus(body: unknown): boolean {
  const v = body as StorageStatus;
  return !!v && typeof v === 'object' && Array.isArray(v.tables)
    && !!v.database && typeof v.database === 'object' && typeof v.database.level === 'string'
    && !!v.timescaledb && typeof v.timescaledb === 'object';
}

function isStorageAlert(body: unknown): boolean {
  const v = body as StorageAlert;
  return !!v && typeof v === 'object' && typeof v.level === 'string';
}

export const getStorageStatus = () =>
  api<StorageStatus>('/api/admin/storage', { cache: 'no-store' }, isStorageStatus);
/** 400 VALIDATION_FAILED / RETENTION_BELOW_COMPRESSION with `field` "tables.<table>"; 503 STORAGE_UNAVAILABLE. */
export const updateRetention = (update: RetentionUpdate) =>
  api<StorageStatus>('/api/admin/storage/retention', { method: 'PUT', json: update }, isStorageStatus);
/** budget_gb null removes the budget. 400 VALIDATION_FAILED with `field` "budget_gb". */
export const updateStorageBudget = (budgetGb: number | null) =>
  api<StorageStatus>('/api/admin/storage/budget', { method: 'PUT', json: { budget_gb: budgetGb } }, isStorageStatus);
export const getStorageAlert = (signal?: AbortSignal) =>
  api<StorageAlert>('/api/admin/storage/alert', { cache: 'no-store', signal }, isStorageAlert);

// GET /api/admin/security-data/status (handlers/security_data.go).
export interface SecurityDataComponent {
  component: string;
  label: string;
  /** 'control-plane' | 'agent' | 'both' */
  profile: string;
  path?: string;
  exists: boolean;
  size_bytes: number;
  modified_at?: string;
}

export interface SecurityDataAgentComponent {
  component: string;
  label: string;
  path?: string;
  exists: boolean;
  size_bytes: number;
  modified_at?: string;
}

export interface SecurityDataAgentReport {
  agent_name: string;
  credential_id: string;
  agent_kind: string;
  components: SecurityDataAgentComponent[];
}

export interface SecurityDataStatus {
  components: SecurityDataComponent[];
  agent_reports: SecurityDataAgentReport[];
}

/** Installed security data on the control plane and as reported by agents (admin). */
export const getSecurityDataStatus = () => api<SecurityDataStatus>('/api/admin/security-data/status');

export interface SecurityDataProgress {
  total?: number;
  component?: string;
  message?: string;
  size_bytes?: number;
  ok?: boolean;
  failed?: number;
}

// Use Authorization headers so the dashboard token is not put in SSE URLs.
// The update downloads and replaces data, so it is a POST (the GET form is
// refused with 405); progress still arrives as server-sent events.
export async function streamSecurityDataUpdate(
  components: string[], force: boolean,
  onEvent: (event: string, data: SecurityDataProgress) => void,
  signal?: AbortSignal,
): Promise<void> {
  const token = getToken();
  const response = await fetch(`${getBase()}/api/admin/security-data/update`, {
    method: 'POST',
    headers: {
      Accept: 'text/event-stream',
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify({ components, force }),
    signal,
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    const code = typeof body?.code === 'string' ? body.code : undefined;
    if (isSessionExpired('/api/admin/security-data/update', response.status, code)) handleUnauthorized();
    throw new Error(typeof body?.error === 'string' ? body.error : `Update request failed (${response.status})`);
  }
  if (!response.body || !response.headers.get('Content-Type')?.includes('text/event-stream')) throw new Error('Invalid update response');
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let pending = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) throw new Error('Update connection closed before completion. Refresh status before retrying.');
      pending += decoder.decode(value, { stream: true });
      let boundary: number;
      while ((boundary = pending.indexOf('\n\n')) >= 0) {
        const frame = pending.slice(0, boundary);
        pending = pending.slice(boundary + 2);
        let event = '';
        const data: string[] = [];
        for (const line of frame.split('\n')) {
          if (line.startsWith('event:')) event = line.slice(6).trim();
          if (line.startsWith('data:')) data.push(line.slice(5).trimStart());
        }
        if (!event || !data.length) continue;
        const parsed: unknown = JSON.parse(data.join('\n'));
        if (!parsed || typeof parsed !== 'object') throw new Error('Invalid update progress');
        onEvent(event, parsed as SecurityDataProgress);
        if (event === 'complete') return;
      }
      if (pending.length > 65536) throw new Error('Invalid update progress');
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
