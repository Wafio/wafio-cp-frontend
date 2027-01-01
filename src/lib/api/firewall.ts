import { aq, aqs } from './internal';
import { api, type PageMeta } from './client';
import type { HostBundleStatus } from './hosts';

// eBPF Kernel Firewall

export interface TelemetryDelivery {
 pending_batches:number;pending_bytes:number;process_accepted_batches:number;dropped_batches:number;dropped_events:number;persisted_acknowledgements:false;
  /** Batches sent again because no receipt came within 2 s (v1.9.0+). */
  resent_batches?: number;
  /** Gzip members padded to the control plane's ratio cap; omitted while the stream sends plain JSON. */
  padded_batches?: number;
  /** Compression of the open stream; absent on the HTTP push path and older agents. */
  compression?: 'gzip' | 'none' | (string & {});
}
export interface IngestionStatus {
 acceptance:'process_accepted';durable:false;accepted_events:number;rejected_events:number;db_write_failures:number;
}
/** One BPF map the host agent sizes from the host memory. */
export interface MapCapacity {
  name: string;
  /** Entries the map holds; for the trace ring, its size in bytes. */
  max_entries: number;
  /** Size without scaling, the most the agent allocates. */
  default_max_entries?: number;
  /** Live count, sampled every 30 s; absent for the ring. */
  entries?: number;
  /** Inserts refused since the agent started; absent for maps that evict the oldest entry. */
  full_count?: number;
  /** Last time full_count grew; for a map that evicts, the last sample close to full (UTC ISO 8601). */
  last_full_at?: string;
}
/** Map sizes of the firewall (`EBPFStatus`) or of tracing (`TraceStatus`); absent on older agents. */
export interface MapSizing {
  /** Share of the largest sizes, above 0 and at most 1. */
  scale: number;
  /** 'auto' when the agent computed the scale from memory, anything else when WAFIO_EBPF_MAP_SCALE or the flag set it. */
  source: 'auto' | (string & {});
  memory_bytes?: number;
  memory_source?: string;
  sampled_at?: string;
  maps: MapCapacity[];
}
export interface EBPFStatus {
 ingestion?:IngestionStatus;
  map_sizing?: MapSizing;
 telemetry_delivery?:TelemetryDelivery;
 telemetry_send_failures?:number;
  bundle_status?: Record<string, HostBundleStatus>;
  coverage_warnings?: string[];
  egress_ipv6_supported?: boolean;
  /** Addresses the WAF agent jailed at XDP, latest expiry first, at most 100; read-only. */
  jail?: EBPFIPListEntry[];
  /** Every live jail entry on the host. */
  jail_count?: number;
  /** Live geo mode and, when the desired geo policy is not enforced, why
   * (GEO_ALLOW_UNSUPPORTED, GEO_ALLOW_NO_DATASET, ...). Every other rule
   * is applied; the previous geo state stays. */
  geo_mode?: string;
  geo_degraded_code?: string;
  /** What the host enforces instead: kept (previous geo state),
   * ranges_cleared (block mode without the country ranges), mixed (a failed
   * change could not be rolled back). */
  geo_degraded_state?: string;
  geo_degraded_message?: string;
  running: boolean;
  /** Why the firewall, or a part of it, is not in place; absent on older agents. */
  down_reason?: string;
  /** When the agent tries again (RFC 3339); absent when unknown. */
  next_retry_at?: string;
  interface?: string;
  interface_idx?: number;
  xdp_attached: boolean;
  tc_ingress_attached: boolean;
  tc_egress_attached: boolean;
  xdp_mode?: string;
  started_at?: string;
  uptime_seconds?: number;
  pin_path?: string;
  kernel_version?: string;
  // Liveness fields injected by the server. These let the UI tell the
  // difference between "agent not connected / never reported" and
  // "agent online but firewall is stopped".
  agent_online?: boolean;
  agent_last_seen?: string;
  agent_name?: string;
  never_reported?: boolean;
  // Live config snapshot pushed by the agent alongside status. Used by the
  // overview banner to surface monitor-only mode without having to load the
  // full /config endpoint first.
  config?: {
    global?: EBPFGlobalConfig;
    rate?: unknown;
    anomaly?: unknown;
    port_scan?: EBPFPortScanConfig;
  };
}

export interface EBPFMetrics {
  would_drop_packets?: number;
  would_drop_bytes?: number;
  state_table_full?: number;
  packet_parse_failures?: number;
  rx_packets: number;
  rx_bytes: number;
  tx_packets: number;
  tx_bytes: number;
  dropped_packets: number;
  dropped_bytes: number;
  ratelimited_packets: number;
  synflood_drops: number;
  blocklist_drops: number;
  allowlist_passes: number;
  geoblock_drops: number;
  /** Connection-tracking entries created since the agent started (both families, ingress and egress; cumulative, not the live table size). */
  conntrack_entries: number;
  port_scan_drops: number;
  port_policy_drops: number;
  egress_ip_drops: number;
  pps: number;
  bps: number;
  drop_rate_pct: number;
  timestamp: string;
}

export interface EBPFGlobalConfig {
  enabled: boolean;
  monitor_only: boolean;
  log_allowed: boolean;
  log_blocked: boolean;
  enable_conntrack: boolean;
  enable_synflood: boolean;
  enable_ratelimit: boolean;
  enable_geoblock: boolean;
  max_payload_bytes: number;
}

export interface EBPFRateConfig {
  window_ms: number;
  max_pps: number;
  max_bps: number;
  max_syn_pps: number;
  burst_pps: number;
  burst_syn: number;
  drop_on_limit: boolean;
}

export interface EBPFAnomalyConfig {
  detect_xmas: boolean;
  detect_null: boolean;
  detect_fin_only: boolean;
  drop_on_detect: boolean;
}

export interface EBPFPortScanConfig {
  enabled: boolean;
  window_ms: number;
  max_unique_ports: number;
  drop_on_detect: boolean;
}

export interface EBPFFullConfig {
  global: EBPFGlobalConfig;
  rate: EBPFRateConfig;
  anomaly: EBPFAnomalyConfig;
  port_scan: EBPFPortScanConfig;
}

/** Entry of the block, allow and egress block lists (ebpf.BlocklistEntry). */
export interface EBPFIPListEntry {
  ip: string;
  added_at: string;
  /** Absent = permanent. */
  expires_at?: string;
  hit_count: number;
}
export type EBPFBlocklistEntry = EBPFIPListEntry;

/**
 * Port scope of an allowlist entry: `to` omitted
 * or 0 = the single port `from`; "any" = TCP and UDP.
 */
export interface EBPFPortScope { proto: 'tcp' | 'udp' | 'any'; from: number; to?: number }

/** Allowlist entry: `ports` empty or absent = every port and protocol, ICMP included. */
export interface EBPFAllowlistEntry extends EBPFIPListEntry {
  ports?: EBPFPortScope[];
  /**
   * Server-computed: permanent and either unscoped or covering an SSH port
   * over TCP, counts as the management escape hatch for wildcard blocks.
   */
  lockout_escape?: boolean;
}

/** Body of an IP list add: `ttl_ms` absent or 0 = permanent; `ports` only on the allowlist. */
export interface EBPFIPListAdd { ip: string; ttl_ms?: number; ports?: EBPFPortScope[] }

/** Answer of every host desired-state list mutation: the new list size. */
export interface HostStateMutation { status: string; count: number; warnings?: { code: string; message: string }[] }

export interface EBPFEvent {
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  proto: string;
  action: string;
  reason: string;
  tcp_flags?: string;
  pkt_len: number;
  rule_id?: number;
  /** Geo drops: "allow" when the host runs geo allow mode. */
  geo_mode?: string;
  /** ICMP and ICMPv6 events only, 0 (echo reply) included; absent from older agents. */
  icmp_type?: number;
}

export interface FirewallTopIPRow {
  src_ip: string;
  country_code: string;
  country_name: string;
  blocklist: number;
  rate_limit: number;
  syn_flood: number;
  geo_block: number;
  port_scan: number;
  port_policy: number;
  other: number;
  total: number;
}

export interface EBPFConnection {
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  proto: string;
  state: string;
  first_seen: string;
  last_seen: string;
  packets: number;
  bytes: number;
}

export interface EBPFBandwidthEntry {
  ip: string;
  ingress_bytes: number;
  egress_bytes: number;
  ingress_packets: number;
  egress_packets: number;
  ingress_bps: number;
  egress_bps: number;
}

export async function getEBPFStatus(projectId: string, agentId?: string, hostId?: string) {
  return api<EBPFStatus>(`/api/projects/${projectId}/host/status${aq(agentId, hostId)}`);
}

export async function getEBPFMetrics(projectId: string, agentId?: string, hostId?: string) {
  return api<EBPFMetrics>(`/api/projects/${projectId}/host/metrics${aq(agentId, hostId)}`);
}

export async function getEBPFConfig(projectId: string, agentId?: string, hostId?: string) {
  return api<EBPFFullConfig>(`/api/projects/${projectId}/host/config${aq(agentId, hostId)}`);
}

/** Resolves to the stored configuration. */
export async function updateEBPFConfig(projectId: string, config: EBPFFullConfig, agentId?: string, hostId?: string) {
  return api<EBPFFullConfig>(`/api/projects/${projectId}/host/config${aq(agentId, hostId)}`, {
    method: 'PUT',
    body: JSON.stringify(config),
  });
}

export async function getEBPFBlocklist(projectId: string, limit = 1000, agentId?: string, hostId?: string, offset = 0, signal?: AbortSignal) {
  // count = entries in this response; total = all unexpired entries.
  return api<{ entries: EBPFBlocklistEntry[]; count: number } & PageMeta>(
    aqs(`/api/projects/${projectId}/host/blocklist?limit=${limit}&offset=${offset}`, agentId, hostId),
    { signal }
  );
}

export async function addEBPFBlocklist(projectId: string, entries: EBPFIPListAdd[], agentId?: string, hostId?: string) {
  return api<HostStateMutation>(`/api/projects/${projectId}/host/blocklist${aq(agentId, hostId)}`, {
    method: 'POST',
    body: JSON.stringify({ entries }),
  });
}

export async function deleteEBPFBlocklist(projectId: string, entries: { ip: string }[], agentId?: string, hostId?: string) {
  return api<HostStateMutation>(`/api/projects/${projectId}/host/blocklist${aq(agentId, hostId)}`, {
    method: 'DELETE',
    body: JSON.stringify({ entries }),
  });
}

export async function getEBPFAllowlist(projectId: string, limit = 1000, agentId?: string, hostId?: string, offset = 0, signal?: AbortSignal) {
  // count = entries in this response; total = all unexpired entries.
  // allowlist_ports_supported: the host enforces port-scoped entries.
  return api<{ entries: EBPFAllowlistEntry[]; count: number; allowlist_ports_supported?: boolean } & PageMeta>(
    aqs(`/api/projects/${projectId}/host/allowlist?limit=${limit}&offset=${offset}`, agentId, hostId),
    { signal }
  );
}

export async function addEBPFAllowlist(projectId: string, entries: EBPFIPListAdd[], agentId?: string, hostId?: string) {
  return api<HostStateMutation>(`/api/projects/${projectId}/host/allowlist${aq(agentId, hostId)}`, {
    method: 'POST',
    body: JSON.stringify({ entries }),
  });
}

export async function deleteEBPFAllowlist(projectId: string, entries: { ip: string }[], agentId?: string, hostId?: string) {
  return api<HostStateMutation>(`/api/projects/${projectId}/host/allowlist${aq(agentId, hostId)}`, {
    method: 'DELETE',
    body: JSON.stringify({ entries }),
  });
}

/** Geo policy of a host: `block` drops the listed countries, `allow` drops every country not listed. */
export type EBPFGeoMode = 'block' | 'allow';

export interface EBPFGeoPolicy {
  /** Block list (kept while in allow mode). */
  countries: { code: string; blocked: boolean }[];
  count: number;
  /** Absent on older control planes = block. */
  mode?: EBPFGeoMode;
  /** Allow list, sorted codes (kept while in block mode). */
  allowed_countries?: string[];
  allow_acknowledged?: boolean;
  /** The host agent reported allow-mode support (dataplane + GeoIP database). */
  allow_supported?: boolean;
}

/** PUT body of the geo policy; every field optional, lists are deltas. */
export interface EBPFGeoPolicyUpdate {
  countries?: { code: string; blocked: boolean }[];
  mode?: EBPFGeoMode;
  allowed_countries?: { code: string; allowed: boolean }[];
  /** Required when the result is allow mode and the request switches to it or removes an allowed country. */
  allow_acknowledged?: boolean;
}

export interface EBPFGeoPolicyMutation extends HostStateMutation {
  mode?: EBPFGeoMode;
  allowed_count?: number;
  warnings?: { code: string; message: string }[];
}

export async function getEBPFGeoBlocked(projectId: string, agentId?: string, hostId?: string, signal?: AbortSignal) {
  return api<EBPFGeoPolicy>(`/api/projects/${projectId}/host/geo/blocked${aq(agentId, hostId)}`, { signal });
}

export async function updateEBPFGeoBlocked(projectId: string, countries: { code: string; blocked: boolean }[], agentId?: string, hostId?: string) {
  return api<HostStateMutation>(`/api/projects/${projectId}/host/geo/blocked${aq(agentId, hostId)}`, {
    method: 'PUT',
    body: JSON.stringify({ countries }),
  });
}

export async function updateEBPFGeoPolicy(projectId: string, body: EBPFGeoPolicyUpdate, agentId?: string, hostId?: string) {
  return api<EBPFGeoPolicyMutation>(`/api/projects/${projectId}/host/geo/blocked${aq(agentId, hostId)}`, {
    method: 'PUT',
    body: JSON.stringify(body),
  });
}

export async function getEBPFConnections(projectId: string, limit = 100, agentId?: string, hostId?: string, signal?: AbortSignal) {
  return api<{ connections: EBPFConnection[]; count: number }>(
    aqs(`/api/projects/${projectId}/host/connections?limit=${limit}`, agentId, hostId),
    { signal }
  );
}

export async function getEBPFBandwidth(projectId: string, limit = 100, agentId?: string, hostId?: string, signal?: AbortSignal) {
  return api<{ entries: EBPFBandwidthEntry[]; count: number }>(
    aqs(`/api/projects/${projectId}/host/bandwidth?limit=${limit}`, agentId, hostId),
    { signal }
  );
}

export async function getEBPFEvents(projectId: string, limit = 100, agentId?: string, hostId?: string, signal?: AbortSignal) {
  return api<{ events: EBPFEvent[]; count: number }>(
    aqs(`/api/projects/${projectId}/host/events?limit=${limit}`, agentId, hostId),
    { signal }
  );
}

// Port policy: ingress and egress port firewall.
export interface EBPFPortPolicy {
  port: number;
  proto: string;   // "tcp" | "udp" | "any"
  direction: string; // "ingress" | "egress" | "both"
  action: string;  // "drop" | "log" | "allow"
  ttl_ms?: number;
  hit_count?: number;
  added_at?: string;
  expires_at?: string;
}

/** What a default deny does with protocols other than TCP and UDP. */
export type OtherProtocols = 'allow' | 'essential' | 'deny';

/** Who may open connections to the control plane's address and port past the egress policy. */
export type ControlPlaneEgress = 'any_process' | 'agents_only';

export interface EBPFPortPolicyConfig {
  enabled: boolean;
  default_ingress: string; // "allow" | "deny"
  default_egress: string;  // "allow" | "deny"
  // Absent = allow. A save without the field keeps the stored value.
  other_protocols_ingress?: OtherProtocols;
  other_protocols_egress?: OtherProtocols;
  // Absent = any_process, and nobody has chosen. A save without the field keeps the stored value.
  control_plane_egress?: ControlPlaneEgress;
}

export interface EBPFPortPoliciesSnapshot {
  config: EBPFPortPolicyConfig;
  policies: EBPFPortPolicy[];
  count: number;
  /** The host's agent applies the other-protocols settings and rules without ports. Absent on older control planes. */
  other_protocols_supported?: boolean;
  /** The host's agent applies control_plane_egress. Absent on older control planes. */
  control_plane_egress_supported?: boolean;
  /** Agent gRPC port of the control plane, which an outbound rule for it names. */
  control_plane_port?: number;
}

export async function getEBPFPortPolicies(projectId: string, agentId?: string, hostId?: string, signal?: AbortSignal) {
  return api<EBPFPortPoliciesSnapshot>(`/api/projects/${projectId}/host/port-policies${aq(agentId, hostId)}`, { signal });
}

export async function addEBPFPortPolicy(projectId: string, policy: { port: number; proto: string; direction: string; action: string; ttl_ms?: number }, agentId?: string, hostId?: string) {
  return api<HostStateMutation>(`/api/projects/${projectId}/host/port-policies${aq(agentId, hostId)}`, {
    method: 'POST',
    body: JSON.stringify(policy),
  });
}

export async function deleteEBPFPortPolicy(projectId: string, policy: { port: number; proto: string; direction: string }, agentId?: string, hostId?: string) {
  return api<HostStateMutation>(`/api/projects/${projectId}/host/port-policies${aq(agentId, hostId)}`, {
    method: 'DELETE',
    body: JSON.stringify(policy),
  });
}

/** Resolves to the stored port-policy configuration. */
export async function updateEBPFPortPolicyConfig(projectId: string, config: EBPFPortPolicyConfig, agentId?: string, hostId?: string) {
  return api<EBPFPortPolicyConfig>(`/api/projects/${projectId}/host/port-policies/config${aq(agentId, hostId)}`, {
    method: 'PUT',
    body: JSON.stringify(config),
  });
}

// Egress IP blocklist.
export async function getEBPFEgressBlocklist(projectId: string, limit = 1000, agentId?: string, hostId?: string, offset = 0, signal?: AbortSignal) {
  return api<{ entries: EBPFBlocklistEntry[]; count: number } & PageMeta>(
    aqs(`/api/projects/${projectId}/host/egress-blocklist?limit=${limit}&offset=${offset}`, agentId, hostId),
    { signal }
  );
}

export async function addEBPFEgressBlocklist(projectId: string, entries: EBPFIPListAdd[], agentId?: string, hostId?: string) {
  return api<HostStateMutation & { added: number }>(`/api/projects/${projectId}/host/egress-blocklist${aq(agentId, hostId)}`, {
    method: 'POST',
    body: JSON.stringify({ entries }),
  });
}

export async function deleteEBPFEgressBlocklist(projectId: string, entries: { ip: string }[], agentId?: string, hostId?: string) {
  return api<HostStateMutation & { removed: number }>(`/api/projects/${projectId}/host/egress-blocklist${aq(agentId, hostId)}`, {
    method: 'DELETE',
    body: JSON.stringify({ entries }),
  });
}

// Top attacker IPs.
export async function getFirewallTopIPs(projectId: string, limit = 20, agentId?: string, hostId?: string, range_?: string, signal?: AbortSignal) {
  const base = `/api/projects/${projectId}/host/firewall/top-ips?limit=${limit}${range_ ? `&range=${range_}` : ''}`;
  return api<{ ips: FirewallTopIPRow[]; count: number }>(aqs(base, agentId, hostId), { signal });
}

export interface FirewallDropsSummary {
  blocklist:   number;
  syn_flood:   number;
  rate_limit:  number;
  geo_block:   number;
  port_scan:   number;
  port_policy: number;
  egress:      number;
  other:       number;
}

export interface FirewallAnalyticsCountry {
  code: string;
  name: string;
  count: number;
  pct: number;
}

export interface FirewallAnalyticsAgent {
  id: string;
  name: string;
  online: boolean;
  last_seen: string | null;
  registered_at: string;
}

export interface FirewallAnalytics {
  range: string;
  since: string | null;
  drops_current: FirewallDropsSummary;
  drops_previous: FirewallDropsSummary;
  total_current: number;
  total_previous: number;
  unique_ips: number;
  countries_count: number;
  active_rules: number;
  attack_origins: FirewallAnalyticsCountry[];
  peak_hours: number[];
  agents: FirewallAnalyticsAgent[];
  /** When these figures were counted; absent from an older control plane. */
  generated_at?: string;
}

export async function getFirewallDropsSummary(projectId: string, range = 'all', agentId?: string, hostId?: string, signal?: AbortSignal) {
  const base = `/api/projects/${projectId}/host/firewall/drops-summary?range=${encodeURIComponent(range)}`;
  return api<{ drops: FirewallDropsSummary }>(aqs(base, agentId, hostId), { signal });
}

export async function getFirewallAnalytics(projectId: string, range: string, agentId?: string, hostId?: string, signal?: AbortSignal) {
  const base = `/api/projects/${projectId}/host/firewall/analytics?range=${encodeURIComponent(range)}`;
  return api<FirewallAnalytics>(aqs(base, agentId, hostId), { signal });
}
