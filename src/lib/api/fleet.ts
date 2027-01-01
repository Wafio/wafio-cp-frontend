import { withPage } from './internal';
import { api, type OkResponse, type PageMeta, type PageParams } from './client';

/** repository.AgentWithHostInfo, GET /fleet/agents, /hosts/:hostId/agents. */
export type FleetAgent = {
  id: string;
  name: string;
  kind: 'host' | 'waf' | string;
  project_id?: string;
  host_id?: string;
  callback_url?: string;
  last_seen?: string;
  is_online: boolean;
  created_at: string;
  hostname?: string;
  version?: string;
  /** WAF agents: can run script rules; false = it reported no script engine, null or absent = unknown (an older control plane, an agent that never connected, a host agent). */
  script_rules?: boolean | null;
  /** WAF agents whose settings are larger than they accept, in bytes: they get no changes. Absent otherwise. */
  bundle_over_limit?: { size: number; limit: number };
  /** WAF agents: the stored connection limit; null or absent = automatic. */
  max_connections?: number | null;
  host_os?: string;
  host_os_version?: string;
  host_kernel?: string;
  host_arch?: string;
  host_cpu_count?: number;
  host_memory?: number;
  host_virt?: string;
  host_boot_time?: string;
  host_updated_at?: string;
  // WAF inspection-health counters from the latest heartbeat (WAF agents
  // only; cumulative since agent start). Absent = agent never reported them.
  analyze_panics_total?: number;
  engine_panics_total?: number;
  partial_coverage_total?: number;
  parse_budget_exhausted_total?: number;
  // Heartbeat fields 11-19: script-rule and recovered-panic
  // counters, and analyze latency over the agent's last 5 minutes in
  // microseconds (percentiles omitted when there were no analyses).
  script_incomplete_total?: number;
  script_errors_total?: number;
  script_rules_rejected_total?: number;
  script_runs_in_flight?: number;
  agent_panics_total?: number;
  analyze_latency_p50_us?: number;
  analyze_latency_p95_us?: number;
  analyze_latency_p99_us?: number;
  analyze_latency_samples?: number;
  /** Heartbeat field 20: custom rules dropped at bundle load for an invalid or oversized regex. */
  regex_rules_dropped_total?: number;
  waf_health_updated_at?: string;
  binary_path?: string;
  install_dir?: string;
  service_name?: string;
  service_user?: string;
  host_info?: {
    siem_delivery?: unknown;
    connection_limit?: unknown;
    hostname?: string;
    os?: string;
    os_version?: string;
    kernel_name?: string;
    kernel_release?: string;
    arch?: string;
    cpu_count?: number;
    cpu_model?: string;
    memory_total_bytes?: number;
    memory_used_bytes?: number;
    load_avg_1?: number;
    load_avg_5?: number;
    load_avg_15?: number;
    uptime_seconds?: number;
    boot_time?: number;
    agent_version?: string;
    agent_kind?: string;
    distro?: string;
    virt_type?: string;
  };
};

export async function listFleetAgents(opts: { kind?: 'host' | 'waf'; projectId?: string } & PageParams = {}) {
  const params = new URLSearchParams();
  if (opts.kind) params.set('kind', opts.kind);
  if (opts.projectId) params.set('project', opts.projectId);
  const qs = params.toString();
  // count = agents in this response; total = all matching agents.
  return api<{ agents: FleetAgent[]; count: number } & PageMeta>(
    withPage(`/api/fleet/agents${qs ? `?${qs}` : ''}`, opts)
  );
}

export async function registerFleetAgent(projectId: string, name: string, kind: 'host' | 'waf') {
  return api<{ agent: FleetAgent; api_key: string; kind: string }>(
    `/api/projects/${projectId}/agents`,
    {
      method: 'POST',
      body: JSON.stringify({ name, kind }),
    }
  );
}

/**
 * DELETE /api/projects/:id/agents/:agentId, any agent kind of the project;
 * project member or owner. An online agent answers 409 AGENT_ONLINE with
 * `error.hint`; retry with `{ force: true }` after the user confirms.
 */
export async function deleteProjectAgent(projectId: string, agentId: string, opts: { force?: boolean } = {}) {
  const qs = opts.force ? '?force=1' : '';
  return api<{ status: string } & OkResponse>(
    `/api/projects/${encodeURIComponent(projectId)}/agents/${encodeURIComponent(agentId)}${qs}`,
    { method: 'DELETE' }
  );
}

export interface AgentConnectInfo {
  /** null when the control plane has no server.grpc_domain. */
  grpc_endpoint: string | null;
  grpc_server_name: string;
  grpc_domain_configured: boolean;
  /** null = no agent CA yet: one-command enrollment is not available. */
  ca_sha256: string | null;
  control_plane_version: string;
  /** Host-key enrollment limits; absent on servers older than enrollment. */
  enrollment?: AgentEnrollmentLimits;
}

export interface AgentEnrollmentLimits {
  /** Hours a host key can enroll after the host is created or its key rotated. */
  window_hours: number;
  /** Active enrolled credentials per host (one per agent name). */
  max_credentials_per_host: number;
  /** Validity of an enrolled certificate. */
  cert_validity_days: number;
}

/** GET /agent-connect-info, values the host-agent installer asks for. */
export async function getAgentConnectInfo(projectId: string) {
  return api<AgentConnectInfo>(`/api/projects/${projectId}/agent-connect-info`);
}

// No SSH setup endpoint: it dialled arbitrary hosts from the control plane with SSH credentials; agents are installed on the host.
export async function getAgent(agentId: string) {
  return api<FleetAgent>(`/api/fleet/agents/${agentId}`);
}

/** PUT …/connection-limit; null = automatic. Project member or owner. */
export async function setAgentConnectionLimit(projectId: string, agentId: string, maxConnections: number | null) {
  return api<OkResponse & { max_connections: number | null; exceeds_memory: boolean; automatic: number | null }>(
    `/api/projects/${encodeURIComponent(projectId)}/agents/${encodeURIComponent(agentId)}/connection-limit`,
    { method: 'PUT', json: { max_connections: maxConnections } }
  );
}

export interface AgentComponentInfo {
  exists: boolean;
  path: string;
  size_bytes: number;
  modified_at: string;
}

export interface AgentSecurityDataStatus {
  /** Absent when the control plane cannot see agent reports. */
  agent_name?: string;
  credential_id?: string;
  components: Record<string, AgentComponentInfo>;
  online: boolean;
}

export async function getAgentSecurityData(projectId: string, agentId: string) {
  return api<AgentSecurityDataStatus>(
    `/api/projects/${projectId}/agents/${agentId}/security-data`
  );
}
