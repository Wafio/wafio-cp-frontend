/**
 * Loads every row of GET /hosts/fleet (pages of 100) plus the fleet-wide
 * fields of the last page (control-plane version, unlinked host agents).
 */
import { listFleetAgents, listHostFleet, type FleetAgent, type FleetHost } from '#lib/api.js';
import { HOST_PAGE_SIZE, fetchAllHosts } from '#lib/host-nav.js';

export interface FleetLoad {
  hosts: FleetHost[] | null;
  error: string | null;
  controlPlaneVersion: string;
  unlinkedHostAgents: number;
  generatedAt: string | null;
}

export async function loadFleet(projectId: string, isStale: () => boolean = () => false): Promise<FleetLoad> {
  let controlPlaneVersion = '';
  let unlinkedHostAgents = 0;
  let generatedAt: string | null = null;
  const result = await fetchAllHosts<FleetHost>(async (page) => {
    const res = await listHostFleet(projectId, page);
    if (res.data) {
      controlPlaneVersion = res.data.control_plane_version ?? '';
      unlinkedHostAgents = res.data.unlinked_host_agents ?? 0;
      generatedAt = res.data.generated_at ?? null;
    }
    return res;
  }, isStale);
  return { hosts: result.hosts, error: result.error, controlPlaneVersion, unlinkedHostAgents, generatedAt };
}

/**
 * The host agents behind `unlinkedHostAgents`. The agent list is newest first and holds linked
 * agents too, so it is read page by page until `count` of them are found or it ends.
 */
export async function loadUnlinkedHostAgents(
  projectId: string,
  count: number,
  isStale: () => boolean = () => false,
): Promise<{ agents: FleetAgent[] | null; error: string | null }> {
  const agents: FleetAgent[] = [];
  let offset = 0;
  while (agents.length < count) {
    const res = await listFleetAgents({ projectId, kind: 'host', limit: HOST_PAGE_SIZE, offset });
    if (isStale()) return { agents: null, error: null };
    if (res.error) return { agents: null, error: res.error.error };
    const batch = res.data?.agents ?? [];
    // An agent registered while the pages are read moves them by one row; the table needs unique ids.
    for (const agent of batch) if (!agent.host_id && !agents.some((a) => a.id === agent.id)) agents.push(agent);
    offset += batch.length;
    if (!batch.length || offset >= (res.data?.total ?? offset)) break;
  }
  return { agents, error: null };
}
