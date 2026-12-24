/**
 * Firewall Settings draft.
 *
 * The Settings tab edits two desired-state documents as one draft, the
 * kernel firewall configuration and the port-policy defaults, and saves them
 * together after one confirmation. Validation mirrors the control plane
 * (shared/hostpolicy/firewall_validation.go) so errors show next to the field
 * instead of as a toast after the request.
 */
import type { ControlPlaneEgress, EBPFFullConfig, EBPFPortPolicyConfig, OtherProtocols } from '#lib/api.js';
import { changeLines, firewallChangeTier, firewallState, lockoutChecks, type FirewallState, type LockoutContext } from './lockout';

export interface SettingsDraft {
  config: EBPFFullConfig;
  portPolicy: EBPFPortPolicyConfig;
}

export const DEFAULT_PORT_SCAN = { enabled: false, window_ms: 10_000, max_unique_ports: 20, drop_on_detect: true } as const;
/** Highest port-scan threshold the XDP program can reach (MAX_SCAN_PORTS, ebpf.MaxPortScanUniquePorts). */
export const MAX_PORT_SCAN_UNIQUE_PORTS = 32;

/**
 * A complete configuration, or null when the agent has not reported one
 * (the endpoint answers {} until it does). Older agents omit port_scan.
 */
export function normalizeConfig(value: unknown): EBPFFullConfig | null {
  if (!value || typeof value !== 'object') return null;
  const config = value as Partial<EBPFFullConfig>;
  if (!config.global || !config.rate || !config.anomaly) return null;
  return {
    global: { ...config.global },
    rate: { ...config.rate },
    anomaly: { ...config.anomaly },
    port_scan: { ...DEFAULT_PORT_SCAN, ...(config.port_scan ?? {}) },
  };
}

export const OTHER_PROTOCOLS: ReadonlyArray<{ value: OtherProtocols; label: string; description: string }> = [
  { value: 'allow', label: 'Allow', description: 'Every protocol other than TCP and UDP passes, including ping and VPN tunnels.' },
  { value: 'essential', label: 'Essential', description: 'Only network error messages, ping to this server and answers to its own allowed traffic pass; VPN tunnels such as IPsec or GRE need a rule.' },
  { value: 'deny', label: 'Deny', description: 'Only what the network connection itself needs passes; ping and tunnels stop unless a rule allows them.' },
];

export const CONTROL_PLANE_EGRESS: ReadonlyArray<{ value: ControlPlaneEgress; label: string; description: string }> = [
  { value: 'any_process', label: 'Any process', description: "Every program on this server can open connections to the control plane's address and port, even when no outbound rule allows them." },
  { value: 'agents_only', label: 'WAFio agents only', description: 'Only the WAFio agents and programs run by root can. Every other program needs an outbound ALLOW rule, as for any other address.' },
];

function otherProtocols(value: unknown): OtherProtocols {
  return value === 'essential' || value === 'deny' ? value : 'allow';
}

/** `otherSupported` undefined: the control plane has no other-protocols setting, so the draft carries none. */
export function normalizePortPolicy(value: Partial<EBPFPortPolicyConfig> | null | undefined, otherSupported?: boolean): EBPFPortPolicyConfig {
  const config: EBPFPortPolicyConfig = {
    enabled: value?.enabled ?? false,
    default_ingress: value?.default_ingress === 'deny' ? 'deny' : 'allow',
    default_egress: value?.default_egress === 'deny' ? 'deny' : 'allow',
  };
  if (otherSupported !== undefined) {
    // Always explicit: the control plane keeps a value left out, so a change back to allow must be sent.
    config.other_protocols_ingress = otherProtocols(value?.other_protocols_ingress);
    config.other_protocols_egress = otherProtocols(value?.other_protocols_egress);
  }
  if (value?.control_plane_egress) config.control_plane_egress = value.control_plane_egress;
  return config;
}

/**
 * The other-protocols choice after the operator picks a default: essential when this turns a saved
 * allow into deny, otherwise what is saved.
 */
export function otherProtocolsAfterDefault(
  picked: string,
  saved: { default: string; other: OtherProtocols | undefined },
  supported: boolean,
): OtherProtocols {
  const other = otherProtocols(saved.other);
  return supported && picked === 'deny' && saved.default === 'allow' && other === 'allow' ? 'essential' : other;
}

export function draftState(draft: SettingsDraft): FirewallState {
  return firewallState(draft.config.global, draft.portPolicy);
}

const UINT32_MAX = 4_294_967_295;

function isWholeNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

/** What a save changes, for the confirmation dialog. */
export function settingsReview(baseline: SettingsDraft, draft: SettingsDraft, ctx: LockoutContext) {
  const previous = draftState(baseline);
  const next = draftState(draft);
  return {
    changes: changeLines(previous, next, countChanges(baseline, draft) - countChanges(previous, next)),
    checks: lockoutChecks(previous, next, ctx),
    tier: firewallChangeTier(previous, next),
  };
}

/** Values the operator did not change (`draft` equals `base`) follow the server; edited ones stay. */
export function rebaseDraft<T>(base: unknown, draft: T, fresh: T): T {
  if (!draft || typeof draft !== 'object') return Object.is(base, draft) ? fresh : draft;
  const before = base as Record<string, unknown> | undefined;
  const edited = draft as Record<string, unknown>;
  const current = fresh as Record<string, unknown>;
  const keys = new Set([...Object.keys(edited), ...Object.keys(current)]);
  return Object.fromEntries([...keys].map((key) => [key, rebaseDraft(before?.[key], edited[key], current[key])])) as T;
}

/**
 * The port-policy save. The control plane needs `enabled` and both defaults every time, and keeps an
 * other-protocols or control-plane choice that is left out, so only a changed one is sent.
 */
export function portPolicyBody(baseline: EBPFPortPolicyConfig, draft: EBPFPortPolicyConfig): EBPFPortPolicyConfig {
  const body = { ...draft };
  for (const key of ['other_protocols_ingress', 'other_protocols_egress', 'control_plane_egress'] as const) {
    if (body[key] === baseline[key]) delete body[key];
  }
  return body;
}

export type SettingsRequest = { part: 'config'; body: EBPFFullConfig } | { part: 'portPolicy'; body: EBPFPortPolicyConfig };

/** The writes of a save, in the order the lockout guard accepts them; an unchanged document is not sent. */
export function settingsRequests(baseline: SettingsDraft, draft: SettingsDraft): SettingsRequest[] {
  const changed = changedParts(baseline, draft);
  return saveOrder(draft)
    .filter((part) => changed[part])
    .map((part): SettingsRequest => (part === 'config' ? { part, body: draft.config } : { part, body: portPolicyBody(baseline.portPolicy, draft.portPolicy) }));
}

/**
 * A confirmed write of whole documents. The host is read first, and nothing is written when the read
 * failed or when the change now says something the operator has not seen.
 */
export async function writeAfterRead(read: () => Promise<boolean>, lines: () => readonly string[], shown: readonly string[], write: () => Promise<boolean>): Promise<'done' | 'failed' | 'unread' | 'changed'> {
  if (!(await read())) return 'unread';
  const now = lines();
  if (now.length && now.join('\n') !== shown.join('\n')) return 'changed';
  return (await write()) ? 'done' : 'failed';
}

/** The support flag of a port-policy answer, with the host it was read for. */
export interface ProtocolAnswer {
  hostId: string;
  supported: boolean | undefined;
  /** `control_plane_egress_supported` of the same answer. */
  controlPlane?: boolean;
  /** `control_plane_port` of the same answer. */
  controlPlanePort?: number;
}

/** An older control plane does not always say never_reported; its host record then has no info. */
export function neverReported(status: { never_reported?: boolean; running?: boolean } | null, host: { host_info?: unknown } | null): boolean {
  return status?.never_reported ?? (!status?.running && host !== null && !host.host_info);
}

/**
 * What the choices show. An answer read for another host says nothing. The server also answers
 * "not supported" for a host that never reported, of which nothing is known yet.
 */
export function shownProtocolSupport(answer: ProtocolAnswer | null, hostId: string, unreported: boolean, key: 'supported' | 'controlPlane' = 'supported'): boolean | undefined {
  if (answer?.hostId !== hostId) return undefined;
  const supported = answer[key];
  return supported === false && unreported ? true : supported;
}

/** Sets the choices that follow the default the operator just picked in one direction. */
export function applyDefaultPick(value: EBPFPortPolicyConfig, saved: EBPFPortPolicyConfig | null, direction: 'ingress' | 'egress', picked: 'allow' | 'deny', supported: boolean | undefined, controlPlaneSupported?: boolean): void {
  if (direction === 'egress' && controlPlaneSupported !== undefined) {
    // Preselected where essential is, and only while nobody has chosen.
    const preselect = controlPlaneSupported && picked === 'deny' && (saved?.default_egress ?? 'allow') === 'allow' && !saved?.control_plane_egress;
    value.control_plane_egress = preselect ? 'agents_only' : saved?.control_plane_egress;
  }
  if (supported === undefined) return;
  value[`other_protocols_${direction}`] = otherProtocolsAfterDefault(
    picked,
    { default: saved?.[`default_${direction}`] ?? 'allow', other: saved?.[`other_protocols_${direction}`] },
    supported,
  );
}

/** Field errors keyed by path ("rate.window_ms"); empty when the draft is valid. */
export function validateSettings(draft: SettingsDraft): Record<string, string> {
  const errors: Record<string, string> = {};
  const { global, rate, port_scan: portScan } = draft.config;

  if (!isWholeNumber(global.max_payload_bytes)) errors['global.max_payload_bytes'] = 'Enter a whole number of bytes (0 or more).';

  for (const key of ['window_ms', 'max_pps', 'max_bps', 'max_syn_pps', 'burst_pps', 'burst_syn'] as const) {
    if (!isWholeNumber(rate[key])) errors[`rate.${key}`] = 'Enter a whole number (0 or more).';
  }
  if (!errors['rate.window_ms'] && rate.window_ms !== 0 && (rate.window_ms < 10 || rate.window_ms > 60_000)) {
    errors['rate.window_ms'] = 'Use 0 for the agent default, or 10 to 60,000 ms.';
  }
  if (!errors['rate.max_pps'] && !errors['rate.burst_pps'] && rate.max_pps + rate.burst_pps > UINT32_MAX) {
    errors['rate.burst_pps'] = 'Max PPS plus burst exceeds the supported limit.';
  }
  if (!errors['rate.max_syn_pps'] && !errors['rate.burst_syn'] && rate.max_syn_pps + rate.burst_syn > UINT32_MAX) {
    errors['rate.burst_syn'] = 'Max SYN PPS plus burst exceeds the supported limit.';
  }

  if (portScan.enabled) {
    if (!isWholeNumber(portScan.window_ms) || portScan.window_ms < 10 || portScan.window_ms > 60_000) {
      errors['port_scan.window_ms'] = 'Use 10 to 60,000 ms.';
    }
    if (!isWholeNumber(portScan.max_unique_ports) || portScan.max_unique_ports < 1 || portScan.max_unique_ports > MAX_PORT_SCAN_UNIQUE_PORTS) {
      errors['port_scan.max_unique_ports'] = `Use 1 to ${MAX_PORT_SCAN_UNIQUE_PORTS} ports.`;
    }
  }
  return errors;
}

/** Number of leaf values that differ between two drafts. */
export function countChanges(a: unknown, b: unknown): number {
  if (Object.is(a, b)) return 0;
  if (a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) {
    const keys = new Set([...Object.keys(a as object), ...Object.keys(b as object)]);
    let total = 0;
    for (const key of keys) total += countChanges((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key]);
    return total;
  }
  return 1;
}

/** Which of the two documents differ from the baseline. */
export function changedParts(baseline: SettingsDraft, draft: SettingsDraft): { config: boolean; portPolicy: boolean } {
  return {
    config: countChanges(baseline.config, draft.config) > 0,
    portPolicy: countChanges(baseline.portPolicy, draft.portPolicy) > 0,
  };
}

/**
 * Save order that keeps every intermediate state valid for the control
 * plane: with ingress Deny all in the result, the configuration (connection
 * tracking) goes first; otherwise the port policy goes first so Deny all is
 * lifted before connection tracking is turned off.
 */
export function saveOrder(draft: SettingsDraft): Array<'config' | 'portPolicy'> {
  const denyIngress = draft.portPolicy.enabled && draft.portPolicy.default_ingress === 'deny';
  return denyIngress ? ['config', 'portPolicy'] : ['portPolicy', 'config'];
}
