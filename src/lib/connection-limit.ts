/** Connection limit of one WAF agent: the report in host_info, the number a user types and the sentences about them. */
import type { ApiError } from './api';
import { formatCount, formatNumber } from './format';

export const MIN_CONNECTIONS = 1000;
export const MAX_CONNECTIONS = 262_144;
export const CONNECTIONS_RANGE = `from ${formatNumber(MIN_CONNECTIONS)} to ${formatNumber(MAX_CONNECTIONS)}`;

/** host_info.connection_limit of the heartbeat. */
export interface ConnectionLimitReport {
  limit: number;
  automatic: number;
  /** 0 = not known. */
  memory_bytes: number;
  closed_total: number;
  /** Unix seconds; 0 = never. */
  full_at: number;
}

export function parseConnectionLimit(value: unknown): ConnectionLimitReport | null {
  if (!value || typeof value !== 'object') return null;
  const data = value as Record<string, unknown>;
  const count = (key: string) => (Number.isSafeInteger(data[key]) && (data[key] as number) > 0 ? (data[key] as number) : 0);
  const report = { limit: count('limit'), automatic: count('automatic'), memory_bytes: count('memory_bytes'), closed_total: count('closed_total'), full_at: count('full_at') };
  return report.limit && report.automatic ? report : null;
}

/** A whole number in range, with or without thousands separators ("12,000"); else null. */
export function parseOwnNumber(text: string): number | null {
  const typed = text.trim();
  if (!/^(\d+|\d{1,3}(,\d{3})+)$/.test(typed)) return null;
  const value = Number(typed.replaceAll(',', ''));
  return value >= MIN_CONNECTIONS && value <= MAX_CONNECTIONS ? value : null;
}

export function reachedInLastDay(report: ConnectionLimitReport, nowMs: number): boolean {
  return report.full_at > 0 && nowMs / 1000 - report.full_at <= 86_400;
}

export function automaticText(report: ConnectionLimitReport): string {
  const automatic = `Automatic: ${formatCount(report.automatic, 'connection')}`;
  // The agent rounds memory up to the next half GiB before it computes the automatic number.
  const memory = Math.ceil(report.memory_bytes / 2 ** 29) / 2;
  return memory ? `${automatic}, from ${formatNumber(memory)} GB of memory` : `${automatic}. The memory size of this server is not known.`;
}

/** What to say when a save fails. A network failure and a rate limit keep the sentence of the client or server. */
export function connectionLimitError(error: ApiError): string {
  if (error.code === 'INVALID_CONNECTION_LIMIT') {
    return `Enter a whole number from ${formatNumber(error.min ?? MIN_CONNECTIONS)} to ${formatNumber(error.max ?? MAX_CONNECTIONS)}.`;
  }
  if (error.code === 'AGENT_TOO_OLD') return 'This version of the agent does not support this setting yet. Update the agent, then try again.';
  if (error.status === 403) return 'You do not have permission to change this. Ask a project member or owner.';
  if (error.status === 404) return 'This agent was not found in this project. It may have been deleted. Reload the page.';
  return error.error || 'Could not save the connection limit. Try again.';
}
