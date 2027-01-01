/**
 * Lockout checks and confirmation tiers for firewall mode changes.
 *
 * Before Enforce, Deny all or Disable the Firewall page shows what the change
 * does to reachability and what evidence supports it. A failing check blocks
 * the change (the control plane rejects the same states:
 * shared/hostpolicy/firewall_validation.go); warnings need an informed confirm.
 *
 * Kernel behaviour the checks describe (internal/ebpf/bpf):
 * - allowlisted source addresses pass XDP before geo, blocklist, port rules
 *   and rate limits, on every port, or for a port-scoped entry only on its
 *   TCP/UDP ports (other ports and ICMP meet the normal path);
 * - ingress Deny all drops every new inbound flow without an ingress ALLOW
 *   port rule; the guard requires a permanent TCP ALLOW on the SSH port(s)
 *   the host agent reports (else 22) that no other rule overrides;
 * - Deny all (either direction) and 0.0.0.0/0 or ::/0 blocklist entries need
 *   connection tracking: replies are recognised through it;
 * - under egress Deny all, replies to inbound connections (SSH sessions), the
 *   agent's own control-plane connection, DHCP client requests and IPv6
 *   neighbour discovery always pass;
 * - a 0.0.0.0/0 or ::/0 blocklist entry needs a permanent allowlist entry of
 *   the same address family that is a lockout escape (no ports, or a tcp/any
 *   scope covering an SSH port);
 * - monitor-only logs would-drops and forwards every packet.
 */
import type { EBPFAllowlistEntry, EBPFIPListEntry, EBPFPortPolicy } from '#lib/api.js';
import { strictestTier, tierFor, tierForFirewallMode, tierForPortPolicyConfig, type ConfirmTier } from '#lib/confirm-tiers.js';
import {
  DEFAULT_CONTROL_PLANE_PORT,
  egressAllows,
  guardedSSHPorts,
  hasPermanentAllowlistFamily,
  isLockoutEscape,
  isExpired,
  portAlwaysAllowed,
  portEverAllowed,
  portRuleLabel,
  protocolAllowed,
  sshAllowed,
  wildcardFamilies,
} from './rules';

/** The switches that decide what the host drops. */
export interface FirewallState {
  enabled: boolean;
  monitor_only: boolean;
  enable_conntrack: boolean;
  port_policy_enabled: boolean;
  default_ingress: string;
  default_egress: string;
  /** Absent = allow; acts only with that direction's Deny all. */
  other_protocols_ingress?: string;
  other_protocols_egress?: string;
  /** Absent = any_process. Acts whenever the firewall is on. */
  control_plane_egress?: string;
}

const DIRECTIONS = ['ingress', 'egress'] as const;
type Direction = (typeof DIRECTIONS)[number];
type OtherMode = 'allow' | 'essential' | 'deny';
const STRICTNESS: Record<OtherMode, number> = { allow: 0, essential: 1, deny: 2 };

export type CheckStatus = 'pass' | 'fail' | 'warn' | 'info';

/** Where the operator can fix a failing check. */
export type CheckFix = 'rules' | 'settings' | 'overview' | 'live';

export interface LockoutCheck {
  id: string;
  status: CheckStatus;
  title: string;
  detail: string;
  fix?: CheckFix;
}

/** Lowest packet limit the control plane stores (minMaxPayloadBytes): a full Ethernet packet still fits. */
export const MIN_PACKET_LIMIT = 1500;

export interface LockoutContext {
  portRules?: readonly EBPFPortPolicy[] | null;
  allowlist?: readonly EBPFAllowlistEntry[] | null;
  /** Inbound and egress blocklists, for the 0.0.0.0/0 and ::/0 guards. */
  blocklist?: readonly EBPFIPListEntry[] | null;
  egressList?: readonly EBPFIPListEntry[] | null;
  /** sshd ports the host agent reported (host_info.ssh_ports); empty or missing = 22 assumed. */
  sshPorts?: readonly number[] | null;
  /** Agent gRPC port of the control plane; default 9090. */
  controlPlanePort?: number;
  /** The host's agent applies control_plane_egress; unknown counts as yes, as in the control plane. */
  controlPlaneSupported?: boolean;
  /** Rule counts for the impact summary. */
  counts?: { blocklist?: number; egress?: number; geo?: number; ports?: number };
  /** The limits and detections of the configuration that drop by themselves (droppingLimits). */
  limits?: readonly string[];
  /** max_payload_bytes of the configuration that would apply. */
  maxPayload?: number;
  /** Host agent liveness; undefined when unknown. */
  agentOnline?: boolean | null;
  /** Packets monitor-only mode would have dropped since the agent started. */
  wouldDropPackets?: number | null;
  now?: number;
}

export type FirewallChangeKind =
  | 'enable'
  | 'disable'
  | 'enforce'
  | 'leave-enforce'
  | 'deny-ingress'
  | 'deny-egress'
  | 'allow-ingress'
  | 'allow-egress'
  | 'port-policy-on'
  | 'port-policy-off'
  | 'conntrack-on'
  | 'conntrack-off';

const enforcing = (state: FirewallState) => state.enabled && !state.monitor_only;
const ingressDeny = (state: FirewallState) => state.port_policy_enabled && state.default_ingress === 'deny';
const egressDeny = (state: FirewallState) => state.port_policy_enabled && state.default_egress === 'deny';

/** What a state does with protocols other than TCP and UDP in one direction. */
function otherInForce(state: FirewallState, direction: Direction): OtherMode {
  const value = state[`other_protocols_${direction}`];
  return state.port_policy_enabled && state[`default_${direction}`] === 'deny' && (value === 'essential' || value === 'deny') ? value : 'allow';
}

const stricterOthers = (previous: FirewallState, next: FirewallState) =>
  DIRECTIONS.filter((direction) => STRICTNESS[otherInForce(next, direction)] > STRICTNESS[otherInForce(previous, direction)]);

/** Confirmation lines for the other-protocols choices: a changed value, or one that starts to act. */
export function otherProtocolChanges(previous: FirewallState, next: FirewallState): string[] {
  const starts = !enforcing(previous) && enforcing(next);
  return DIRECTIONS.flatMap((direction) => {
    const acting = otherInForce(next, direction);
    const stored = next[`other_protocols_${direction}`];
    const becomes = acting !== 'allow' && (starts || acting !== otherInForce(previous, direction));
    if (!becomes && stored === previous[`other_protocols_${direction}`]) return [];
    const value = becomes ? acting : (stored ?? 'allow');
    return [`${direction === 'ingress' ? 'Ingress' : 'Egress'}, protocols other than TCP and UDP: ${value[0].toUpperCase()}${value.slice(1)}`];
  });
}

const agentsOnly = (state: FirewallState) => state.control_plane_egress === 'agents_only';

/** Confirmation line for who may reach the control plane: a changed choice, or one that starts to drop. */
export function controlPlaneChanges(previous: FirewallState, next: FirewallState): string[] {
  const starts = agentsOnly(next) && !enforcing(previous) && enforcing(next);
  if (!starts && agentsOnly(previous) === agentsOnly(next)) return [];
  return [agentsOnly(next) ? 'Control plane: any process -> WAFio agents only' : 'Control plane: WAFio agents only -> any process'];
}

/** What changes between two states, in a stable order. */
export function firewallChanges(previous: FirewallState, next: FirewallState): FirewallChangeKind[] {
  const changes: FirewallChangeKind[] = [];
  if (previous.enabled && !next.enabled) changes.push('disable');
  if (!previous.enabled && next.enabled) changes.push('enable');
  if (!enforcing(previous) && enforcing(next)) changes.push('enforce');
  if (enforcing(previous) && next.enabled && next.monitor_only) changes.push('leave-enforce');
  if (!previous.port_policy_enabled && next.port_policy_enabled) changes.push('port-policy-on');
  if (previous.port_policy_enabled && !next.port_policy_enabled) changes.push('port-policy-off');
  if (!ingressDeny(previous) && ingressDeny(next)) changes.push('deny-ingress');
  if (ingressDeny(previous) && !ingressDeny(next) && next.port_policy_enabled) changes.push('allow-ingress');
  if (!egressDeny(previous) && egressDeny(next)) changes.push('deny-egress');
  if (egressDeny(previous) && !egressDeny(next) && next.port_policy_enabled) changes.push('allow-egress');
  if (!previous.enable_conntrack && next.enable_conntrack) changes.push('conntrack-on');
  if (previous.enable_conntrack && !next.enable_conntrack) changes.push('conntrack-off');
  return changes;
}

const CHANGE_TEXT: Record<FirewallChangeKind, string> = {
  enable: 'Turn the firewall on',
  disable: 'Turn the firewall off',
  enforce: 'Switch from monitor-only to enforce: matching packets are dropped',
  'leave-enforce': 'Switch to monitor-only: matching packets are logged, not dropped',
  'deny-ingress': 'Set the ingress default to Deny all',
  'deny-egress': 'Set the egress default to Deny all',
  'allow-ingress': 'Set the ingress default back to Allow all',
  'allow-egress': 'Set the egress default back to Allow all',
  'port-policy-on': 'Turn port rules on',
  'port-policy-off': 'Turn port rules off',
  'conntrack-on': 'Turn connection tracking on',
  'conntrack-off': 'Turn connection tracking off',
};

export function describeChange(kind: FirewallChangeKind): string {
  return CHANGE_TEXT[kind];
}

/** The lines of the confirmation dialog; `others` counts changed settings outside these switches. */
export function changeLines(previous: FirewallState, next: FirewallState, others = 0): string[] {
  const lines = [...firewallChanges(previous, next).map(describeChange), ...otherProtocolChanges(previous, next), ...controlPlaneChanges(previous, next)];
  if (others > 0) lines.push(`${others} other ${others === 1 ? 'setting' : 'settings'} (limits, logging, detection)`);
  return lines;
}

/**
 * Confirmation tier of a change: disabling, leaving enforce and
 * Deny all are typed; entering enforce while a Deny all default is configured
 * activates it, so it is typed too; other switches are simple.
 */
export function firewallChangeTier(previous: FirewallState, next: FirewallState): ConfirmTier {
  const changes = firewallChanges(previous, next);
  const tiers: ConfirmTier[] = [
    tierForFirewallMode(previous, next),
    tierForPortPolicyConfig(
      { enabled: previous.port_policy_enabled, default_ingress: previous.default_ingress, default_egress: previous.default_egress },
      { enabled: next.port_policy_enabled, default_ingress: next.default_ingress, default_egress: next.default_egress },
    ),
  ];
  if ((changes.includes('enforce') || changes.includes('enable')) && (ingressDeny(next) || egressDeny(next)) && enforcing(next)) {
    tiers.push(tierFor('deny-all'));
  }
  if (changes.includes('conntrack-off')) tiers.push(tierFor('lower-protection'));
  // Stricter for other protocols can cut the tunnel the operator manages the host through.
  if (stricterOthers(previous, next).length) tiers.push(tierFor('deny-all'));
  // A looser choice is confirmed too: it may replace one that someone else has just stored.
  if (DIRECTIONS.some((direction) => (previous[`other_protocols_${direction}`] ?? 'allow') !== (next[`other_protocols_${direction}`] ?? 'allow'))) tiers.push(tierFor('lower-protection'));
  // Confirmed both ways, as for the other protocols.
  if (agentsOnly(previous) !== agentsOnly(next)) tiers.push(tierFor('lower-protection'));
  return strictestTier(...tiers);
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
}

function listLabels(rules: readonly EBPFPortPolicy[], max = 4): string {
  const labels = rules.map((rule) => portRuleLabel(rule));
  const unique = [...new Set(labels)];
  return unique.length > max ? `${unique.slice(0, max).join(', ')} and ${unique.length - max} more` : unique.join(', ');
}

function impactSummary(ctx: LockoutContext): string {
  const counts = ctx.counts ?? {};
  const parts = [
    counts.blocklist !== undefined ? `blocklist (${plural(counts.blocklist, 'entry', 'entries')})` : 'blocklist',
    counts.geo !== undefined ? `geo-blocking (${plural(counts.geo, 'country', 'countries')})` : 'geo-blocking',
    counts.egress !== undefined ? `egress blocklist (${plural(counts.egress, 'entry', 'entries')})` : 'egress blocklist',
    counts.ports !== undefined ? `port rules (${plural(counts.ports, 'rule')})` : 'port rules',
    ...(ctx.limits ?? []),
  ];
  return parts.join(', ');
}

function agentChecks(agentOnline: boolean | null | undefined): LockoutCheck[] {
  if (agentOnline === false) {
    return [{
      id: 'agent-offline',
      status: 'warn',
      title: 'Host agent is offline',
      detail: 'The change is stored and reaches the host when its agent reconnects. This page cannot confirm when it takes effect.',
    }];
  }
  if (agentOnline === true) {
    return [{
      id: 'agent-online',
      status: 'pass',
      title: 'Host agent is online',
      detail: 'The agent receives the change within seconds; Configuration delivery on Overview shows when it is applied.',
    }];
  }
  return [];
}

function conntrackCheck(next: FirewallState, why: string): LockoutCheck {
  return next.enable_conntrack
    ? { id: 'conntrack', status: 'pass', title: 'Connection tracking is on', detail: 'Replies to connections this host opens and to inbound connections are recognised and let through.' }
    : { id: 'conntrack', status: 'fail', title: 'Connection tracking is off', detail: `${why} requires connection tracking: without it the replies would be dropped. Turn it on in Settings first.`, fix: 'settings' };
}

/** What ingress Deny all needs: an SSH rule that always holds and an allowlist entry that keeps management access. */
function ingressDenyChecks(ctx: LockoutContext, now: number): LockoutCheck[] {
  const checks: LockoutCheck[] = [];
  const allowlist = (ctx.allowlist ?? []).filter((entry) => !isExpired(entry.expires_at, now));
  const permanentAllowlist = allowlist.filter((entry) => !entry.expires_at);
  const reported = (ctx.sshPorts ?? []).length > 0;
  const ports = guardedSSHPorts(ctx.sshPorts);
  const portText = ports.map((p) => `${p}/tcp`).join(', ');
  checks.push(
    sshAllowed(ctx.portRules, ctx.sshPorts, now)
      ? { id: 'ssh-allow', status: 'pass', title: 'SSH stays open', detail: `A permanent ingress TCP ALLOW covers the SSH port (${portText}) and no other rule overrides it.` }
      : { id: 'ssh-allow', status: 'fail', title: 'SSH port is not always allowed', detail: `Add a permanent ingress ALLOW rule for ${portText} (TCP, or any protocol) in Access rules first. An expiring rule, or an expiring DROP on the same port, does not count. The control plane refuses the change otherwise (SSH_ALLOW_REQUIRED).`, fix: 'rules' },
  );
  if (!reported) {
    checks.push({ id: 'ssh-assumed', status: 'warn', title: 'SSH port assumed to be 22', detail: 'The host agent reported no sshd listener (socket-activated sshd, dropbear or a separate PID namespace), so 22/tcp is guarded. Make sure your real management port is allowed too.' });
  }
  const escapes = permanentAllowlist.filter((entry) => isLockoutEscape(entry, ctx.sshPorts));
  const scoped = allowlist.filter((entry) => (entry.ports ?? []).length > 0).length;
  const scopedNote = scoped ? ` ${plural(scoped, 'entry is', 'entries are')} scoped to ports and bypass Deny all only on those ports; on other ports, and for ICMP, they meet the normal checks.` : '';
  checks.push(
    escapes.length
      ? { id: 'allowlist', status: 'info', title: `${plural(escapes.length, 'permanent allowlist entry', 'permanent allowlist entries')} keep${escapes.length === 1 ? 's' : ''} management access`, detail: `Allowlisted sources pass before port rules on the ports they cover: all ports, or a scope that includes the SSH port over TCP.${scopedNote}` }
      : { id: 'allowlist', status: 'warn', title: 'No permanent allowlist entry that keeps management access', detail: `Consider allowlisting your management network, on all ports or scoped to the SSH port over TCP, so it keeps access even if a port rule is removed.${scopedNote}`, fix: 'rules' },
  );
  return checks;
}

/** "Agents only" on an agent that applies it: the agents have their pass to the control plane. */
const usesAgentsOnly = (state: FirewallState, ctx: LockoutContext) => agentsOnly(state) && ctx.controlPlaneSupported !== false;

/** A rule for the control-plane port would hand the agents' pass to every program. */
function openControlPlaneRule(ctx: LockoutContext, now: number): LockoutCheck[] {
  const cpPort = ctx.controlPlanePort ?? DEFAULT_CONTROL_PLANE_PORT;
  if (!portEverAllowed(ctx.portRules, cpPort, 'tcp', 'egress', now)) return [];
  return [{ id: 'egress-control-plane', status: 'warn', title: `Outbound rule on ${cpPort}/tcp`, detail: "This rule lets every program reach the control plane, so 'WAFio agents only' has no effect.", fix: 'rules' }];
}

/** What egress Deny all needs: the control-plane port, DNS, and some outbound rule. */
function egressDenyChecks(next: FirewallState, ctx: LockoutContext, now: number): LockoutCheck[] {
  const checks: LockoutCheck[] = [{
    id: 'egress-exempt',
    status: 'info',
    title: 'Replies and the control plane stay open',
    detail: 'Replies to inbound connections (your SSH session included), the agent\'s own control-plane connection, DHCP client requests and IPv6 neighbour discovery always pass. Other outbound TCP and UDP traffic needs an egress ALLOW rule.',
  }];
  const cpPort = ctx.controlPlanePort ?? DEFAULT_CONTROL_PLANE_PORT;
  if (usesAgentsOnly(next, ctx)) {
    checks.push(...openControlPlaneRule(ctx, now));
  } else {
    checks.push(
      portAlwaysAllowed(ctx.portRules, cpPort, 'tcp', 'egress', now)
        ? { id: 'egress-control-plane', status: 'pass', title: 'Control-plane port allowed', detail: `A permanent egress ALLOW covers ${cpPort}/tcp.` }
        : { id: 'egress-control-plane', status: 'warn', title: `No permanent egress ALLOW for ${cpPort}/tcp`, detail: 'Current agents keep their own control-plane connection open; agents with older eBPF objects refuse this policy.', fix: 'rules' },
    );
  }
  checks.push(
    portAlwaysAllowed(ctx.portRules, 53, 'udp', 'egress', now)
      ? { id: 'egress-dns', status: 'pass', title: 'DNS stays reachable', detail: 'A permanent egress ALLOW covers 53/udp.' }
      : { id: 'egress-dns', status: 'warn', title: 'No permanent egress ALLOW for DNS (53/udp)', detail: 'Name resolution stops, and with it package updates and most outbound clients. An agent that has not pinned the control-plane address yet refuses the policy (CONTROL_PLANE_UNPINNED).', fix: 'rules' },
  );
  const allows = egressAllows(ctx.portRules, now);
  checks.push(
    allows.length
      ? { id: 'egress-allow', status: 'info', title: 'Open outbound by rule', detail: listLabels(allows) + '.' }
      : { id: 'egress-allow', status: 'warn', title: 'No egress ALLOW rule', detail: 'All other outbound TCP and UDP traffic from this host would be dropped.', fix: 'rules' },
  );
  return checks;
}

const TUNNELS = [['esp', 'IPsec (ESP)'], ['gre', 'GRE'], ['ipip', 'IPIP']] as const;
const PING = [['icmp', 'ICMP', 'IPv4'], ['icmpv6', 'ICMPv6', 'IPv6']] as const;

function tunnelCheck(direction: Direction, ctx: LockoutContext): LockoutCheck[] {
  const missing = TUNNELS.filter(([proto]) => !protocolAllowed(ctx.portRules, proto, direction)).map(([, label]) => label);
  if (!missing.length) return [];
  return [{ id: `tunnels-${direction}`, status: 'warn', title: `No ${direction} ALLOW rule for ${missing.join(', ')}`, detail: 'A tunnel of this kind that ends on this host can stop. If you use one, add a permanent ALLOW rule for its protocol first.', fix: 'rules' }];
}

/**
 * Deny in either direction stops pings both ways; essential keeps ping to the host and needs an egress
 * rule only for the pings it starts. Deny both ways would say the same twice, so equal lines are one.
 */
function pingChecks(directions: readonly Direction[], next: FirewallState, ctx: LockoutContext): LockoutCheck[] {
  const found = new Map<string, { missing: Direction[]; names: string; effect: string }>();
  for (const direction of directions) {
    const mode = otherInForce(next, direction);
    if (mode !== 'deny' && direction === 'ingress') continue;
    const without = PING.filter(([proto]) => !protocolAllowed(ctx.portRules, proto, direction));
    if (!without.length) continue;
    const over = without.length === 1 ? ` over ${without[0][2]}` : '';
    const [title, effect] = mode === 'deny'
      ? [`Ping to and from this host${over} stops`, 'Monitoring that pings this host, and checks that it runs with ping, fail.']
      : [`Ping from this host${over} stops`, 'Checks that this host runs with ping fail.'];
    const same = found.get(title);
    if (same) same.missing.push(direction);
    else found.set(title, { missing: [direction], names: without.map(([, name]) => name).join(' or '), effect });
  }
  return [...found].map(([title, { missing, names, effect }]) => {
    const rule = missing.length === 1 ? `No permanent ${missing[0]} ALLOW rule for ${names}.` : `No permanent ALLOW rule for ${names} in either direction.`;
    return { id: `ping-${missing.join('-')}`, status: 'warn', title, detail: `${rule} ${effect}`, fix: 'rules' };
  });
}

/** What monitor-only recorded, and which rules start dropping, when the firewall enforces. */
function enforceChecks(ctx: LockoutContext): LockoutCheck[] {
  const wouldDrop = ctx.wouldDropPackets;
  const checks: LockoutCheck[] = [];
  if (typeof wouldDrop === 'number' && wouldDrop > 0) {
    checks.push({ id: 'would-drop', status: 'warn', title: `${plural(wouldDrop, 'packet')} would have been dropped`, detail: 'Counted in monitor-only mode since the agent started. Review Top sources of dropped traffic and Live packet events to confirm none of it is your own traffic.', fix: 'overview' });
  } else if (wouldDrop === 0) {
    checks.push({ id: 'would-drop', status: 'pass', title: 'No packet would have been dropped', detail: 'Monitor-only mode recorded no would-drop packet since the agent started.' });
  } else {
    checks.push({ id: 'would-drop', status: 'info', title: 'Would-drop count unavailable', detail: 'The agent has not reported monitor-only counters; review Live events before enforcing.', fix: 'live' });
  }
  checks.push({ id: 'impact', status: 'info', title: 'Rules that start dropping', detail: impactSummary(ctx) + '.' });
  return checks;
}

/**
 * Checks for moving from `previous` to `next`. Empty when the change touches
 * none of the switches that decide what the host drops.
 */
export function lockoutChecks(previous: FirewallState, next: FirewallState, ctx: LockoutContext = {}): LockoutCheck[] {
  const changes = firewallChanges(previous, next);
  const stricter = stricterOthers(previous, next);
  const now = ctx.now ?? Date.now();
  // Choosing "agents only" under a Deny all that is already saved has a check of its own.
  const chosen = egressDeny(next) && usesAgentsOnly(next, ctx) && !agentsOnly(previous) ? openControlPlaneRule(ctx, now) : [];
  if (!changes.length && !stricter.length) return chosen;
  const checks: LockoutCheck[] = agentChecks(ctx.agentOnline);
  const has = (kind: FirewallChangeKind) => changes.includes(kind);
  const activates = has('enforce') || has('enable') || has('port-policy-on');
  let conntrackChecked = false;

  if (ingressDeny(next) && (has('deny-ingress') || activates || has('conntrack-off'))) {
    checks.push(conntrackCheck(next, 'Ingress deny all'));
    conntrackChecked = true;
    checks.push(...ingressDenyChecks(ctx, now));
  }

  if (egressDeny(next) && (has('deny-egress') || activates || has('conntrack-off'))) {
    if (!conntrackChecked) {
      checks.push(conntrackCheck(next, 'Egress deny all'));
      conntrackChecked = true;
    }
    checks.push(...egressDenyChecks(next, ctx, now));
  } else {
    checks.push(...chosen);
  }

  const restricted = DIRECTIONS.filter((direction) => otherInForce(next, direction) !== 'allow' && (stricter.includes(direction) || activates));
  checks.push(...pingChecks(restricted, next, ctx));

  const inboundWildcards = wildcardFamilies(ctx.blocklist, now);
  const egressWildcards = wildcardFamilies(ctx.egressList, now);
  if ((inboundWildcards.length || egressWildcards.length) && has('conntrack-off') && !conntrackChecked) {
    checks.push({ id: 'conntrack', status: 'fail', title: 'A 0.0.0.0/0 or ::/0 blocklist entry needs connection tracking', detail: 'Remove the entry that blocks every address first, or keep connection tracking on (CONNTRACK_REQUIRED).', fix: 'rules' });
  }
  if (activates || has('conntrack-off')) {
    for (const family of inboundWildcards) {
      if (!hasPermanentAllowlistFamily(ctx.allowlist, family, ctx.sshPorts)) {
        checks.push({ id: `wildcard-allowlist-${family}`, status: 'fail', title: `Blocking every IPv${family} address without an IPv${family} allowlist entry`, detail: `Add a permanent IPv${family} allowlist entry for your management network first, on all ports or covering the SSH port over TCP; an entry scoped to other ports does not count (WILDCARD_BLOCK_NEEDS_ALLOWLIST).`, fix: 'rules' });
      }
    }
  }

  if ((ingressDeny(next) || egressDeny(next)) && (has('deny-ingress') || has('deny-egress') || has('port-policy-on') || stricter.length) && next.enabled && next.monitor_only) {
    checks.push({ id: 'monitor-only', status: 'info', title: 'Monitor-only mode', detail: 'Deny all is logged, not enforced, until you switch to Enforce.' });
  }

  if (has('enforce')) checks.push(...enforceChecks(ctx));
  const payload = ctx.maxPayload ?? 0;
  if (enforcing(next) && !enforcing(previous) && payload > 0 && payload < MIN_PACKET_LIMIT) {
    checks.push({ id: 'payload', status: 'fail', title: 'New SSH logins would fail', detail: `Maximum payload is ${payload} bytes. Set it to 0 (no limit) or to 1,500 or more first.`, fix: 'settings' });
  }

  if (has('disable') || has('leave-enforce')) {
    checks.push({
      id: 'impact',
      status: 'warn',
      title: has('disable') ? 'Protection stops' : 'Nothing is dropped any more',
      detail: `${impactSummary(ctx)} ${has('disable') ? 'stop filtering traffic' : 'are only logged'} on this host.`,
    });
  }

  if (has('port-policy-off')) {
    checks.push({ id: 'port-policy-off', status: 'warn', title: 'Port rules stop applying', detail: 'Drop rules no longer drop and the Deny all defaults are ignored.' });
  }

  if (has('conntrack-off') && !ingressDeny(next)) {
    checks.push({ id: 'conntrack-off', status: 'info', title: 'Connection tracking turns off', detail: 'Ingress deny all cannot be used while it is off.' });
  }

  // Tunnels lead the warnings: one of them may carry the operator's own access.
  const firstWarning = checks.findIndex((check) => check.status === 'warn');
  checks.splice(firstWarning < 0 ? checks.length : firstWarning, 0, ...restricted.flatMap((direction) => tunnelCheck(direction, ctx)));
  return checks;
}

export function hasBlockingFailure(checks: readonly LockoutCheck[]): boolean {
  return checks.some((check) => check.status === 'fail');
}

/** Firewall state from a config/port-policy pair (either may be missing). */
export function firewallState(
  global: { enabled?: boolean; monitor_only?: boolean; enable_conntrack?: boolean } | null | undefined,
  portPolicy: { enabled?: boolean; default_ingress?: string; default_egress?: string; other_protocols_ingress?: string; other_protocols_egress?: string; control_plane_egress?: string } | null | undefined,
): FirewallState {
  return {
    enabled: global?.enabled ?? false,
    monitor_only: global?.monitor_only ?? false,
    enable_conntrack: global?.enable_conntrack ?? false,
    port_policy_enabled: portPolicy?.enabled ?? false,
    default_ingress: portPolicy?.default_ingress ?? 'allow',
    default_egress: portPolicy?.default_egress ?? 'allow',
    other_protocols_ingress: portPolicy?.other_protocols_ingress,
    other_protocols_egress: portPolicy?.other_protocols_egress,
    control_plane_egress: portPolicy?.control_plane_egress,
  };
}
