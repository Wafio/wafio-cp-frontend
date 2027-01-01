import { api } from './client';

/** A program of the ready list, as the control plane serves it. */
export interface KnownGoodBot {
  /** Value of `known` in a policy entry. */
  id: string;
  name: string;
  /** The operator's page about its addresses. */
  page: string;
  /** When the control plane last fetched its addresses; null before the first fetch. */
  list_fetched_at: string | null;
}

export interface GoodBotsInfo {
  catalog: KnownGoodBot[];
  /** Time of the newest decision that names each entry, keyed by entry name (`good_bot`). */
  last_seen: Record<string, string>;
}

/** The ready list and when each good bot was last seen, for the project or one application. */
export async function getGoodBots(projectId: string, appId?: string) {
  const scope = appId ? `/apps/${appId}` : '';
  return api<GoodBotsInfo>(`/api/projects/${projectId}${scope}/waf/good-bots`);
}
