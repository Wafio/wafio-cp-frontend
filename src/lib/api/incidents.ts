import type { BehaviourQuestion } from './behaviour';
import { api, type OkResponse } from './client';

export interface HostIncident {
  id: string;
  project_id: string;
  agent_id: string;
  technique_id: string;
  tactic: string;
  comm: string;
  /** Program path of the event the incident shows. */
  exe_path?: string;
  /** The program is the file at exe_path on the host, in the host's mount namespace, and only root can change it. */
  exe_on_host?: boolean;
  severity: number;
  severity_name: string;
  status: 'open' | 'acknowledged' | 'resolved';
  event_count: number;
  first_seen_at: string;
  last_seen_at: string;
  acknowledged_at?: string;
  acknowledged_by?: string;
  resolved_at?: string;
  resolved_by?: string;
  sample_description: string;
  /** Set when a service behaved unlike itself. 'overflow' has no list to accept. */
  behaviour?: 'one' | 'group' | 'overflow';
  behaviour_entries?: { id: string; question: BehaviourQuestion; target: string; accepted: boolean }[];
}

export interface IncidentStats {
  open: number;
  acknowledged: number;
  open_by_severity: { critical: number; high: number };
  unacknowledged: number;
  mtta_seconds: number | null;
  mttr_seconds: number | null;
}

export function listIncidents(projectId: string, status = '', limit = 50, offset = 0, hostId = '') {
  return api<{ incidents: HostIncident[]; total: number }>(
    `/api/projects/${projectId}/host/incidents?status=${encodeURIComponent(status)}&limit=${limit}&offset=${offset}&host_id=${encodeURIComponent(hostId)}`
  );
}

export function incidentStats(projectId: string, range = '30d', signal?: AbortSignal) {
  return api<IncidentStats>(
    `/api/projects/${projectId}/host/incidents/stats?range=${range}`,
    { signal }
  );
}

/** Longest incident note the server accepts (handlers/incidents.go). */
export const INCIDENT_NOTE_MAX_LENGTH = 500;

function incidentChangeBody(note?: string): string {
  const text = note?.trim() ?? '';
  return JSON.stringify(text ? { note: text.slice(0, INCIDENT_NOTE_MAX_LENGTH) } : {});
}

/** Acknowledges an incident; the optional note is stored in the audit event's metadata. */
export function ackIncident(projectId: string, incidentId: string, note?: string) {
  return api<OkResponse>(
    `/api/projects/${encodeURIComponent(projectId)}/host/incidents/${encodeURIComponent(incidentId)}/ack`,
    { method: 'POST', body: incidentChangeBody(note) }
  );
}

/** Resolves an incident; the optional note is stored in the audit event's metadata. */
export function resolveIncident(projectId: string, incidentId: string, note?: string) {
  return api<OkResponse>(
    `/api/projects/${encodeURIComponent(projectId)}/host/incidents/${encodeURIComponent(incidentId)}/resolve`,
    { method: 'POST', body: incidentChangeBody(note) }
  );
}
