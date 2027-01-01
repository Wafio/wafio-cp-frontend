import { aq, aqs } from './internal';
import { api } from './client';
import type { EBPFStatus, IngestionStatus, MapSizing, TelemetryDelivery } from './firewall';

export interface TraceEvent {
  parent_comm?: string;
  grandparent_comm?: string;
  is_container?: boolean;
  is_privileged?: boolean;
  container_name?: string;
  container_image?: string;
  container_id?: string;
  k8s_pod?: string;
  k8s_namespace?: string;
  /** blocked: BPF-LSM refused the step that completed a kill chain and the process exited before the kill. */
  signal_outcome?: 'requested' | 'accepted' | 'blocked' | 'failed' | 'expired' | 'unknown';
  event_id?: string;
  process_start_ns?: string;
  signal_error?: number;
  activity_outcome?: 'attempt' | 'success' | 'failure' | 'unknown';
  timestamp: string;
  timestamp_ns: number;
  cgroup_id: number;
  pid: number;
  tid: number;
  ppid: number;
  uid: number;
  gid: number;
  event_type: number;
  event_name: string;
  category: string;
  severity: number;
  severity_name: string;
  comm: string;
  /** Path of the program the process runs. */
  exe_path?: string;
  /** The program is the file at exe_path on the host, in the host's mount namespace, and only root can change it. */
  exe_on_host?: boolean;
  filename?: string;
  args?: string;
  flags?: number;
  ret_val?: number;
  detail?: number;
  port?: number;
  addr_family?: number;
  addr?: string;
  description?: string;
  action: number;
  action_name: string;
  policy_id?: number;
}

export interface TraceStatus {
 ingestion?:IngestionStatus;
  map_sizing?: MapSizing;
  /** The connected agent applies full coverage. Null with the agent offline, absent on older control planes. */
  enforcement_coverage_supported?: boolean | null;
  /** Stored settings the agent does not apply, as the control plane words them. */
  coverage_warnings?: string[];
 telemetry_delivery?:TelemetryDelivery;
 telemetry_send_failures?:number;
  bundle_status?: EBPFStatus["bundle_status"];
  agent_online?: boolean;
  agent_last_seen?: string;
  expected_probes?: number;
  missing_probes?: Record<string, string>;
  kernel_events_dropped?: number;
  /** Events below MEDIUM the kernel shed to keep ring headroom for MEDIUM+ events while the reader was behind (absent on older agents). */
  kernel_events_shed?: number;
  /** Syscall hooks attached as kprobes because this kernel's syscall tracepoints copy user memory (Linux 6.19+). */
  kprobe_probes?: string[];
  enforcement_dropped?: number;
  /** Events the agent's send queue dropped since it started: queue_dropped_noise + queue_dropped_significant. */
  queue_dropped?: number;
  queue_depth?: number;
  /**
   * Loss accounting by send-queue class (absent on older agents), dropped in this order:
   * noise = observed file/network events below MEDIUM; watched = such accesses of sensitive or policy files;
   * significant = process, security, MEDIUM+ or enforced events. delivery_lost_* = trace events in telemetry
   * batches discarded without a control plane receipt. *_watched is absent on agents before the watched class.
   */
  queue_dropped_noise?: number;
  queue_dropped_watched?: number;
  queue_dropped_significant?: number;
  delivery_lost_noise?: number;
  delivery_lost_watched?: number;
  delivery_lost_significant?: number;
  /** Window of the recent_lost_* counts in seconds (3600). Kernel loss counts as significant. */
  loss_window_sec?: number;
  recent_lost_noise?: number;
  recent_lost_watched?: number;
  recent_lost_significant?: number;
  /** Last time the agent observed any loss (UTC ISO 8601); "" = none since it started. */
  last_loss_at?: string;
  userspace_kill_supported?: boolean;
  running: boolean;
  probes: number;
  probe_names: string[];
  events_total: number;
  events_dropped: number;
  uptime_ms: number;
  ringbuf_size_mb: number;
  enforcement: boolean;
  policies_total: number;
  /** The loaded object has trace_protected_tgids (kernel kill paths skip protected processes). */
  protected_kernel_set?: boolean;
  /** Processes currently in trace_protected_tgids. */
  protected_tgids?: number;
  /** Forked children of protected processes the kernel did not insert since load; omitted when 0. */
  protected_fork_refused?: number;
  /**
   * Kill blocking (BPF-LSM): active | unverified (kernel LSM list unreadable) | off (not switched on) |
   * kernel_lacks_bpf (not in the boot list) | kernel_unsupported (no BPF-LSM) | missing_object | failed |
   * "" (tracing stopped). Absent on older agents.
   */
  lsm_state?: 'active' | 'unverified' | 'off' | 'kernel_lacks_bpf' | 'kernel_unsupported' | 'missing_object' | 'failed' | '' | (string & {});
  /** The dashboard's choice for Kill blocking; null = nobody chose, the host's own setting holds. */
  kill_blocking?: boolean | null;
  /** Why Kill blocking cannot be turned on; "" = it can. Added by the control plane. */
  kill_blocking_unavailable?: '' | 'not_connected' | 'agent_too_old' | 'tracing_stopped' | 'kernel_unsupported' | 'kernel_lacks_bpf' | 'host_off';
  /** Enabled Kill policies the kernel tables can hold, also while blocking is off. */
  lsm_candidate_ids?: number[];
  /** Set while the agent has not reported runtime tracing. */
  never_reported?: boolean;
  /** Kill policies that block on this host, and their ids. */
  lsm_policies?: number;
  lsm_policy_ids?: number[];
  /** Operations those policies blocked since the agent started. */
  lsm_denied?: number;
  /** Operations blocked because the process already had SIGKILL pending. */
  lsm_denied_killed?: number;
  /** Last steps of correlation chains the kernel blocked. */
  lsm_denied_armed?: number;
  /** Operations not blocked because the kernel could not check a condition. Absent on older agents. */
  lsm_unsure?: number;
  /** Kill chains the agent runs, processes they killed and last steps they armed. Absent on older agents. */
  correlation_rules?: number;
  correlation_kills?: number;
  correlation_arms?: number;
  /** Kill-candidate priority ring is read; counters below are absent on older agents. */
  priority_ring?: boolean;
  priority_events_routed?: number;
  priority_events_full?: number;
  priority_events_lost?: number;
  /** Trace forwarding filter: off | active | too_large | revision_mismatch | invalid; absent on older agents. */
  forward_filter?: 'off' | 'active' | 'too_large' | 'revision_mismatch' | 'invalid' | (string & {});
  forward_filter_digest?: string;
  /** Events the filter kept on the host since the agent started: dropped by a suppress rule … */
  forward_filtered_suppressed?: number;
  /** … or matching no stage and not stored by ingest. */
  forward_filtered_unstored?: number;
}

export interface TraceConfig {
  enabled: boolean;
  event_types: string[];
  min_severity: string;
  filter_self: boolean;
  filtered_pids: number[];
}

export interface TraceStats {
  total_events: number;
  event_counts: Record<string, number>;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  buffer_used: number;
  buffer_total: number;
  uptime_ms: number;
}

export interface TraceEventTypeInfo {
  id: number;
  name: string;
  category: string;
  description: string;
}

export async function getTraceStatus(projectId: string, agentId?: string, hostId?: string) {
  return api<TraceStatus>(`/api/projects/${projectId}/host/trace/status${aq(agentId, hostId)}`);
}

export async function getTraceConfig(projectId: string, agentId?: string, hostId?: string) {
  return api<TraceConfig>(`/api/projects/${projectId}/host/trace/config${aq(agentId, hostId)}`);
}

/** Resolves to the stored trace configuration. */
export async function updateTraceConfig(projectId: string, config: Partial<TraceConfig>, agentId?: string, hostId?: string) {
  return api<TraceConfig>(`/api/projects/${projectId}/host/trace/config${aq(agentId, hostId)}`, {
    method: 'PUT',
    body: JSON.stringify(config),
  });
}

/** Turns Kill blocking of a host on (owner) or off (member). 409 KILL_BLOCKING_UNAVAILABLE: the host cannot be switched on. */
export async function updateKillBlocking(projectId: string, on: boolean, agentId?: string, hostId?: string) {
  return api<{ kill_blocking: boolean }>(`/api/projects/${projectId}/host/trace/kill-blocking${aq(agentId, hostId)}`, {
    method: 'PUT',
    body: JSON.stringify({ kill_blocking: on }),
  });
}

export async function getTraceEvents(projectId: string, limit = 200, minSeverity?: string, agentId?: string, hostId?: string, sinceMinutes?: number) {
  let url = aqs(`/api/projects/${projectId}/host/trace/events?limit=${limit}`, agentId, hostId);
  if (minSeverity) url += `&min_severity=${minSeverity}`;
  if (sinceMinutes && sinceMinutes > 0) url += `&since_minutes=${sinceMinutes}`;
  return api<TraceEvent[]>(url);
}

export async function getTraceStats(projectId: string, agentId?: string, hostId?: string) {
  return api<TraceStats>(`/api/projects/${projectId}/host/trace/stats${aq(agentId, hostId)}`);
}

export async function getTraceEventTypes(projectId: string, agentId?: string, hostId?: string) {
  return api<TraceEventTypeInfo[]>(`/api/projects/${projectId}/host/trace/types${aq(agentId, hostId)}`);
}

// Project-wide aggregates.
export interface HostAgentSummary {
  id: string;
  name: string;
  online: boolean;
  firewall_running: boolean;
  firewall_capable: boolean;
  trace_running: boolean;
  trace_capable: boolean;
  last_seen?: string;
}

export interface HostAggregateStatus {
  total_agents: number;
  agents_online: number;
  firewall_running: number;
  firewall_capable: number;
  trace_running: number;
  trace_capable: number;
  agents: HostAgentSummary[];
}
