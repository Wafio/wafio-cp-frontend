import { withPage } from './internal';
import { api, type PageMeta, type PageParams } from './client';
import type { CreateDetectionRuleBody } from './detection-rules';
import type { EnforcementPolicy } from './enforcement';
import type { EBPFPortScope } from './firewall';
import type { FleetAgent } from './fleet';

/**
 * Delivery state of one host policy bundle. `refused`: the agent's lockout
 * guard rejected the state before changing anything (code = guard code);
 * ebpf_state also carries which policy runs (source saved|default|live), the
 * restored generation and dns_relaxed.
 */
export interface HostBundleStatus {
  command_id: string;
  desired_generation: string;
  applied_generation: string;
  status: 'pending' | 'failed' | 'applied' | 'refused';
  code?: string;
  source?: 'saved' | 'default' | 'live' | (string & {});
  saved_generation?: string;
  dns_relaxed?: boolean;
  error?: string;
  updated_at: string;
}

// A Host is the customer-side machine running `wafio-ebpf-agent` +
// (optionally) one or more `wafio-waf-agent` processes. Keys are issued
// once; the server never stores the plain secret.

/** repository.Host, omitempty fields are optional. */
export interface Host {
  id: string;
  project_id: string;
  user_id: string;
  name: string;
  labels?: Record<string, string>;
  status: 'pending' | 'online' | 'offline' | 'revoked';
  host_key_prefix: string;
  host_info?: Record<string, unknown> | null;
  host_os?: string;
  host_os_version?: string;
  host_kernel?: string;
  host_arch?: string;
  host_cpu_count?: number;
  host_memory?: number;
  host_virt?: string;
  host_boot_time?: string;
  last_seen?: string | null;
  created_at: string;
  revoked_at?: string | null;
  /** End of the host key's enrollment window (UTC); null/absent = closed or never opened. */
  enroll_expires_at?: string | null;
}

export async function listHosts(projectId: string, page?: PageParams) {
  return api<{ hosts: Host[] } & PageMeta>(withPage(`/api/projects/${projectId}/hosts`, page));
}

export async function getHost(projectId: string, hostId: string) {
  return api<{ host: Host }>(`/api/projects/${projectId}/hosts/${hostId}`);
}

export async function createHost(
  projectId: string,
  body: { name: string; labels?: Record<string, string> }
) {
  return api<{ host: Host; host_key: string; warning: string; enroll_expires_at?: string | null }>(
    `/api/projects/${projectId}/hosts`,
    { method: 'POST', body: JSON.stringify(body) }
  );
}

export async function rotateHostKey(projectId: string, hostId: string) {
  return api<{ host_key: string; warning: string; enroll_expires_at?: string | null }>(
    `/api/projects/${projectId}/hosts/${hostId}/rotate-key`,
    { method: 'POST' }
  );
}

export async function revokeHost(projectId: string, hostId: string) {
  // credentials_revoked: host-bound (enrolled) credentials revoked with the host.
  return api<{ revoked: boolean; credentials_revoked?: number }>(
    `/api/projects/${projectId}/hosts/${hostId}/revoke`,
    { method: 'POST' }
  );
}

export async function deleteHost(projectId: string, hostId: string) {
  return api<{ deleted: boolean; credentials_revoked?: number }>(
    `/api/projects/${projectId}/hosts/${hostId}`,
    { method: 'DELETE' }
  );
}

export async function listHostAgents(projectId: string, hostId: string, page?: PageParams) {
  return api<{ agents: FleetAgent[] } & PageMeta>(
    withPage(`/api/projects/${projectId}/hosts/${hostId}/agents`, page)
  );
}

export type FleetFirewallState = 'enforce' | 'monitor' | 'off' | 'not_running' | 'no_agent' | 'unknown';
export type FleetRuntimeState = 'on' | 'off' | 'no_agent' | 'unknown';
export type FleetAttention =
  | 'host_offline'
  | 'no_host_agent'
  | 'host_agent_offline'
  | 'firewall_not_running'
  | 'firewall_degraded'
  | 'incidents_critical'
  | 'incidents_high'
  | 'agent_outdated';

export interface FleetAgentRef {
  id: string;
  name: string;
  version: string | null;
  online: boolean;
  last_seen?: string | null;
  /** null: either version is unparseable (`dev`, empty). */
  outdated: boolean | null;
}

export interface HostProtection {
  firewall: {
    state: FleetFirewallState;
    attached: boolean;
    xdp_mode: string | null;
    features: string[];
    degraded: boolean;
    degraded_reasons: string[];
    reported_at: string | null;
  };
  runtime: {
    state: FleetRuntimeState;
    enforcing_policies: number;
    enabled_policies: number;
    missing_probes: number;
    reported_at: string | null;
  };
  incidents: { open_critical: number; open_high: number; acknowledged: number };
  agents: {
    host: FleetAgentRef | null;
    waf: {
      count: number;
      online: number;
      oldest_version: string | null;
      outdated: boolean | null;
      agents: Omit<FleetAgentRef, 'last_seen' | 'outdated'>[];
    };
  };
  attention: FleetAttention[];
}

/** One row of GET /hosts/fleet; field names match `Host` so $lib/host-nav works on it. */
export interface FleetHost {
  id: string;
  name: string;
  labels: Record<string, string>;
  status: Host['status'];
  host_key_prefix: string;
  hostname: string;
  host_os: string;
  host_os_version: string;
  host_kernel: string;
  host_arch: string;
  last_seen: string | null;
  created_at: string;
  revoked_at: string | null;
  protection: HostProtection;
}

export interface HostFleetPage extends PageMeta {
  hosts: FleetHost[];
  control_plane_version: string;
  unlinked_host_agents: number;
  generated_at: string;
}

export type HostTargets = { host_ids: string[] } | { label: { key: string; value: string } };

export type FirewallApplyOp =
  | 'blocklist.add'
  | 'blocklist.remove'
  | 'allowlist.add'
  | 'allowlist.remove'
  | 'egress_blocklist.add'
  | 'egress_blocklist.remove'
  | 'port_policies.add'
  | 'port_policies.remove';

export type HostApplyStatus = 'applied' | 'would_apply' | 'unchanged' | 'failed' | 'skipped';

export interface HostApplyResult {
  host_id: string;
  host_name: string;
  agent_id?: string;
  agent_online?: boolean;
  status: HostApplyStatus;
  code: string;
  error: string;
  warnings?: { code: string; message: string }[];
  count?: number;
  created?: number;
  replaced?: number;
  existing?: number;
}

export interface HostApplyResponse {
  apply_id: string | null;
  op: string;
  dry_run: boolean;
  results: HostApplyResult[];
  summary: Record<HostApplyStatus, number>;
  total: number;
  /** Copy from a source host: digest of the source items read (dry run and apply).
   *  Send it back with the real apply; 409 `SOURCE_CHANGED` when the source changed since. */
  source_digest?: string;
}

/** Item of a firewall apply: an IP-list entry (add carries ttl/ports) or a port rule. */
export interface FirewallApplyEntry { ip: string; ttl_ms?: number; ports?: EBPFPortScope[] }
export interface FirewallApplyPortPolicy { port: number; proto: string; direction: string; action?: string; ttl_ms?: number }

export interface FirewallApplyBody {
  targets: HostTargets;
  op: FirewallApplyOp;
  entries?: FirewallApplyEntry[];
  policies?: FirewallApplyPortPolicy[];
  dry_run?: boolean;
}

export type CopyConflict = 'skip' | 'replace';

export interface TracePoliciesApplyBody {
  targets: HostTargets;
  source?: { host_id: string; policy_ids: number[] };
  policies?: Partial<EnforcementPolicy>[];
  on_conflict?: CopyConflict;
  dry_run?: boolean;
  /** `source_digest` of the dry run this apply was previewed with. */
  source_digest?: string;
}

export interface DetectionRulesApplyBody {
  targets: HostTargets;
  source?: { host_id: string; rule_ids: string[] };
  rules?: Omit<CreateDetectionRuleBody, 'host_id'>[];
  on_conflict?: CopyConflict;
  dry_run?: boolean;
  /** `source_digest` of the dry run this apply was previewed with. */
  source_digest?: string;
}

/** GET /hosts/fleet, one page of fleet rows (limit ≤ 100); `hostId` narrows to one host. */
export async function listHostFleet(projectId: string, page?: PageParams, hostId?: string) {
  const path = hostId ? `/api/projects/${projectId}/hosts/fleet?host_id=${encodeURIComponent(hostId)}` : `/api/projects/${projectId}/hosts/fleet`;
  return api<HostFleetPage>(withPage(path, page));
}

/** POST /hosts/labels, all or nothing; one audit row per changed host. */
export async function updateHostLabels(projectId: string, body: { host_ids: string[]; set?: Record<string, string>; remove?: string[] }) {
  return api<{ ok: boolean; updated: number; unchanged: number; hosts: { id: string; name: string; labels: Record<string, string> }[] }>(
    `/api/projects/${projectId}/hosts/labels`,
    { method: 'POST', body: JSON.stringify(body) }
  );
}

/** POST /hosts/apply/firewall, 200 with one result per host (also when every host failed). */
export async function applyFirewallToHosts(projectId: string, body: FirewallApplyBody) {
  return api<HostApplyResponse>(`/api/projects/${projectId}/hosts/apply/firewall`, { method: 'POST', body: JSON.stringify(body) });
}

/** POST /hosts/apply/trace-policies, copy from a source host or inline bodies. */
export async function applyTracePoliciesToHosts(projectId: string, body: TracePoliciesApplyBody) {
  return api<HostApplyResponse>(`/api/projects/${projectId}/hosts/apply/trace-policies`, { method: 'POST', body: JSON.stringify(body) });
}

/** POST /hosts/apply/detection-rules, copy from a source host or inline bodies. */
export async function applyDetectionRulesToHosts(projectId: string, body: DetectionRulesApplyBody) {
  return api<HostApplyResponse>(`/api/projects/${projectId}/hosts/apply/detection-rules`, { method: 'POST', body: JSON.stringify(body) });
}
