import { api, type OkResponse } from './client';

/** What a service does with its target: starts a program, writes a path or connects to an address. */
export type BehaviourQuestion = 'start' | 'write' | 'connect';
export type BehaviourState = 'learned' | 'please_check' | 'new' | 'accepted';

export interface BehaviourAccept {
  id: string;
  /** null: every host of the project. */
  host_id: string | null;
  service: string;
  question: BehaviourQuestion;
  target: string;
  accepted_by: string | null;
  accepted_at: string;
}

export interface BehaviourEntry {
  id: string;
  host_id: string;
  service: string;
  question: BehaviourQuestion;
  target: string;
  state: BehaviourState;
  first_seen_at: string;
  last_seen_at: string;
  reported_at?: string;
  /** The accept that covers the entry. */
  accept?: BehaviourAccept;
}

export interface BehaviourPage {
  /** The project's switch: false records and opens no incident. */
  alerts: boolean;
  /** Entries no accept covers that are marked to check. */
  please_check: number;
  /** Entries (not incidents) no accept covers that were reported, or would have been with alerts on. */
  would_report: number;
  /** Services that did too many different things to hold a list. */
  unlisted: { host_id: string; service: string }[];
  data: BehaviourEntry[];
  total: number;
  /** Accepts that hold on every host of the project. */
  project_accepts: BehaviourAccept[];
}

const root = (projectId: string) => `/api/projects/${encodeURIComponent(projectId)}/host/behaviour`;

export function listBehaviour(
  projectId: string,
  opts: { hostId?: string; state?: BehaviourState | ''; limit?: number; offset?: number } = {},
  signal?: AbortSignal
) {
  const q = new URLSearchParams();
  if (opts.hostId) q.set('host_id', opts.hostId);
  if (opts.state) q.set('state', opts.state);
  if (opts.limit) q.set('limit', String(opts.limit));
  if (opts.offset) q.set('offset', String(opts.offset));
  return api<BehaviourPage>(`${root(projectId)}?${q}`, { signal });
}

/** Accepts entries as normal, for their host or for every host of the project. */
export function acceptBehaviour(projectId: string, entryIds: string[], allHosts: boolean) {
  return api<{ accepts: BehaviourAccept[]; resolved_incidents: string[] }>(`${root(projectId)}/accept`, {
    method: 'POST',
    body: JSON.stringify({ entry_ids: entryIds, all_hosts: allHosts })
  });
}

export function takeBackBehaviour(projectId: string, acceptId: string) {
  return api<OkResponse>(`${root(projectId)}/accepts/${encodeURIComponent(acceptId)}`, { method: 'DELETE' });
}
