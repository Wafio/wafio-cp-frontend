/**
 * Typed model of an application's routing: the one form behind "Add
 * application" on a WAF agent, "New application" on Applications and the
 * Routing tab of the application page.
 *
 * Wire formats mirrored here:
 * - handlers/waf_agent.go agentRouteBody (POST/PUT …/agents/:agentId/routes)
 * - handlers/apps.go updateAppBody (PUT …/apps/:appId)
 * - internal/domain/proxyconfig.go ProxyConfig + Validate()
 *
 * Timeouts keep the domain's tri-state: 0 = unset (the agent default
 * applies), -1 = unlimited, >0 = milliseconds.
 */
import type { AgentRoute, AgentRouteBody, App, AppUpdateBody, PathUpstream, ProxyConfig } from '../../api';
import { formatDate } from '../../format';
import { isIP, isIPOrCIDR, isIPv6, parseCIDR, parseList } from '../../validation';

export type UpstreamType = 'http' | 'fcgi';
export type ProtectionMode = 'block' | 'monitor';
export type HostHeaderMode = 'preserve' | 'upstream' | 'custom';

/** One path that goes to its own backend (proxy_config.path_upstreams). The address is written like the main upstream. */
export interface PathUpstreamForm {
  path: string;
  upstreamType: UpstreamType;
  /** Address without the `fcgi:` prefix. */
  upstreamAddr: string;
  /** Remove the path before the request reaches the backend. */
  stripPath: boolean;
  fcgiDocRoot: string;
  /** Empty means index.php. */
  fcgiIndex: string;
  fcgiKeepConn: boolean;
}

/** One request/response header rule: set a header, or remove one. */
export interface HeaderRule {
  action: 'set' | 'remove';
  name: string;
  value: string;
}

export interface ProxyForm {
  connectMs: number;
  upstreamMs: number;
  readMs: number;
  writeMs: number;
  maxBodyBytes: number;
  readBuf: number;
  writeBuf: number;
  maxConns: number;
  connWaitMs: number;
  idleConnMs: number;
  hostMode: HostHeaderMode;
  hostValue: string;
  /** proxy_config.strip_path_prefix: '' for none, else a path such as /shop. */
  stripPathPrefix: string;
  /** proxy_config.path_upstreams; the order of the rows has no meaning. */
  pathUpstreams: PathUpstreamForm[];
  /** proxy_config.trust_forwarded; absent or null = false. */
  trustForwarded: boolean;
  /** proxy_config.trusted_proxies as editable text, one IP or CIDR per line. */
  trustedProxies: string;
  /** proxy_config.reject_invalid_path_encoding; missing/null = true. */
  rejectInvalidPathEncoding: boolean;
  /** proxy_config.body_spool false; missing/null = false here (the agent writes long uploads to files). */
  keepUploadsInMemory: boolean;
  /** The loaded proxy_config had body_spool. */
  bodySpoolStored: boolean;
  /** proxy_config.fingerprint_headers_any_peer; missing/null = true for a stored app, a new one starts off. */
  fingerprintAnyPeer: boolean;
  /** proxy_config.verify_crawler_addresses; missing/null = false for a stored app, a new one starts on. */
  verifyCrawlers: boolean;
  /** proxy_config.block_details; missing/null = true. A new application starts with false. */
  showBlockDetails: boolean;
  reqHeaders: HeaderRule[];
  respHeaders: HeaderRule[];
  /**
   * proxy_config keys this form does not edit (e.g. trusted_proxies from a
   * newer control plane), written back unchanged so a save never drops them.
   */
  extra: Record<string, unknown>;
}

export interface RouteForm {
  name: string;
  upstreamType: UpstreamType;
  /** Address without the `fcgi:` prefix. */
  upstreamAddr: string;
  fcgiDocRoot: string;
  fcgiIndex: string;
  /** Keep the FastCGI connection open between requests (the agent closes it after each reply when off). */
  fcgiKeepConn: boolean;
  /** Bind address (IP); empty = 0.0.0.0. */
  listenHost: string;
  listenPort: number | null;
  mode: ProtectionMode;
  proxy: ProxyForm;
}

export const TIMEOUT_DEFAULT = 0;
export const TIMEOUT_UNLIMITED = -1;

/** Defaults the agent applies when a value is unset (domain/proxyconfig.go). */
export const PROXY_DEFAULTS = Object.freeze({
  upstreamMs: 30_000,
  readMs: 60_000,
  writeMs: 60_000,
  maxBodyBytes: 64 * 1024 * 1024,
  buf: 16_384,
  maxConns: 512,
  connWaitMs: 5_000,
  idleConnMs: 10_000,
});

/** Bounds enforced by ProxyConfig.Validate(). */
export const PROXY_LIMITS = Object.freeze({
  timeoutMaxMs: 600_000,
  bufMin: 1024,
  bufMax: 1_048_576,
  bodyMin: 1024,
  bodyMax: 1_073_741_824,
  connsMin: 1,
  connsMax: 65_535,
  waitMaxMs: 600_000,
  maxHeaderRules: 32,
  maxHeaderBytes: 8192,
  maxTrustedProxies: 64,
});

export const DEFAULT_LISTEN_PORT = 8080;
export const DEFAULT_FCGI_INDEX = 'index.php';

export function emptyPathUpstream(): PathUpstreamForm {
  return { path: '', upstreamType: 'http', upstreamAddr: '', stripPath: false, fcgiDocRoot: '', fcgiIndex: '', fcgiKeepConn: false };
}

export function defaultProxyForm(): ProxyForm {
  return {
    connectMs: TIMEOUT_DEFAULT,
    upstreamMs: TIMEOUT_DEFAULT,
    readMs: TIMEOUT_DEFAULT,
    writeMs: TIMEOUT_DEFAULT,
    maxBodyBytes: PROXY_DEFAULTS.maxBodyBytes,
    readBuf: PROXY_DEFAULTS.buf,
    writeBuf: PROXY_DEFAULTS.buf,
    maxConns: PROXY_DEFAULTS.maxConns,
    connWaitMs: PROXY_DEFAULTS.connWaitMs,
    idleConnMs: PROXY_DEFAULTS.idleConnMs,
    hostMode: 'preserve',
    hostValue: '',
    stripPathPrefix: '',
    pathUpstreams: [],
    // A new route trusts no forwarded header: the socket is the client.
    trustForwarded: false,
    trustedProxies: '',
    rejectInvalidPathEncoding: true,
    keepUploadsInMemory: false,
    bodySpoolStored: false,
    fingerprintAnyPeer: false,
    verifyCrawlers: true,
    showBlockDetails: false,
    reqHeaders: [],
    respHeaders: [],
    extra: {},
  };
}

export function emptyRouteForm(): RouteForm {
  return {
    name: '',
    upstreamType: 'http',
    upstreamAddr: '',
    fcgiDocRoot: '',
    fcgiIndex: DEFAULT_FCGI_INDEX,
    fcgiKeepConn: false,
    listenHost: '',
    listenPort: DEFAULT_LISTEN_PORT,
    mode: 'block',
    proxy: defaultProxyForm(),
  };
}

export function cloneRouteForm(form: RouteForm): RouteForm {
  return {
    ...form,
    proxy: {
      ...form.proxy,
      reqHeaders: form.proxy.reqHeaders.map((r) => ({ ...r })),
      respHeaders: form.proxy.respHeaders.map((r) => ({ ...r })),
      pathUpstreams: form.proxy.pathUpstreams.map((r) => ({ ...r })),
      extra: { ...form.proxy.extra },
    },
  };
}

// Wire → form

/** Splits a stored upstream (`fcgi:unix:/run/php.sock`) into type and address. */
export function parseUpstream(raw: string | null | undefined): { type: UpstreamType; addr: string } {
  const value = (raw ?? '').trim();
  if (value.startsWith('fcgi:')) return { type: 'fcgi', addr: value.slice(5).replace(/^\/\//, '') };
  return { type: 'http', addr: value };
}

function timeoutFrom(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return TIMEOUT_DEFAULT;
  if (value === TIMEOUT_UNLIMITED) return TIMEOUT_UNLIMITED;
  return value > 0 ? Math.round(value) : TIMEOUT_DEFAULT;
}

function positive(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.round(value) : fallback;
}

/** `{add, remove}` → editable rules (set rules sorted by name, then removals). */
export function headerRulesFrom(h: { add?: Record<string, string>; remove?: string[] } | null | undefined): HeaderRule[] {
  if (!h) return [];
  const set = Object.entries(h.add ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, value]) => ({ action: 'set' as const, name, value: String(value) }));
  const remove = (h.remove ?? []).map((name) => ({ action: 'remove' as const, name, value: '' }));
  return [...set, ...remove];
}

/** proxy_config keys the routing form edits; any other key is carried in `extra`. */
export const MANAGED_PROXY_KEYS: readonly string[] = Object.freeze([
  'timeouts',
  'max_body_bytes',
  'read_buf',
  'write_buf',
  'max_conns',
  'conn_wait_ms',
  'idle_conn_ms',
  'host_header',
  'strip_path_prefix',
  'path_upstreams',
  'req_headers',
  'resp_headers',
  'trust_forwarded',
  'trusted_proxies',
  'reject_invalid_path_encoding',
  'body_spool',
  'fingerprint_headers_any_peer',
  'verify_crawler_addresses',
  'block_details',
]);

/**
 * proxy_config keys dropped on save: the migration 000091 marker is replaced
 * by the explicit trust_forwarded the form writes. The Bad bots card and the
 * decision details write bot_block and bot_exempt, and a save without them
 * keeps the stored values, so a form loaded earlier cannot put old ones back.
 */
export const DROPPED_PROXY_KEYS: readonly string[] = Object.freeze(['_trust_forwarded_backfill', 'bot_block', 'bot_exempt']);

function unmanagedProxyKeys(cfg: object): Record<string, unknown> {
  const extra: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(cfg)) {
    if (!MANAGED_PROXY_KEYS.includes(key) && !DROPPED_PROXY_KEYS.includes(key)) extra[key] = value;
  }
  return extra;
}

export function pathUpstreamFormFrom(entry: PathUpstream | null | undefined): PathUpstreamForm {
  const upstream = parseUpstream(entry?.upstream_url);
  return {
    path: typeof entry?.path === 'string' ? entry.path : '',
    upstreamType: upstream.type,
    upstreamAddr: upstream.addr,
    stripPath: entry?.strip_path === true,
    fcgiDocRoot: entry?.fcgi_doc_root ?? '',
    fcgiIndex: entry?.fcgi_index ?? '',
    fcgiKeepConn: entry?.fcgi_keep_conn === true,
  };
}

export function proxyFormFrom(pc: ProxyConfig | null | undefined): ProxyForm {
  const cfg = pc && typeof pc === 'object' ? pc : {};
  const mode = cfg.host_header?.mode;
  return {
    connectMs: timeoutFrom(cfg.timeouts?.connect_ms),
    upstreamMs: timeoutFrom(cfg.timeouts?.upstream_ms),
    readMs: timeoutFrom(cfg.timeouts?.read_ms),
    writeMs: timeoutFrom(cfg.timeouts?.write_ms),
    maxBodyBytes: positive(cfg.max_body_bytes, PROXY_DEFAULTS.maxBodyBytes),
    readBuf: positive(cfg.read_buf, PROXY_DEFAULTS.buf),
    writeBuf: positive(cfg.write_buf, PROXY_DEFAULTS.buf),
    maxConns: positive(cfg.max_conns, PROXY_DEFAULTS.maxConns),
    connWaitMs: positive(cfg.conn_wait_ms, PROXY_DEFAULTS.connWaitMs),
    idleConnMs: positive(cfg.idle_conn_ms, PROXY_DEFAULTS.idleConnMs),
    hostMode: mode === 'upstream' || mode === 'custom' ? mode : 'preserve',
    hostValue: cfg.host_header?.value ?? '',
    stripPathPrefix: typeof cfg.strip_path_prefix === 'string' ? cfg.strip_path_prefix : '',
    pathUpstreams: Array.isArray(cfg.path_upstreams) ? cfg.path_upstreams.map(pathUpstreamFormFrom) : [],
    // Absent or null means not trusted; only explicit true opts in.
    trustForwarded: cfg.trust_forwarded === true,
    trustedProxies: Array.isArray(cfg.trusted_proxies) ? cfg.trusted_proxies.filter((v): v is string => typeof v === 'string').join('\n') : '',
    // Missing or null means on (the agent default); only explicit false opts out.
    rejectInvalidPathEncoding: cfg.reject_invalid_path_encoding !== false,
    keepUploadsInMemory: cfg.body_spool === false,
    bodySpoolStored: typeof cfg.body_spool === 'boolean',
    fingerprintAnyPeer: cfg.fingerprint_headers_any_peer !== false,
    verifyCrawlers: cfg.verify_crawler_addresses === true,
    showBlockDetails: cfg.block_details !== false,
    reqHeaders: headerRulesFrom(cfg.req_headers),
    respHeaders: headerRulesFrom(cfg.resp_headers),
    extra: unmanagedProxyKeys(cfg),
  };
}

export function routeFormFromAgentRoute(route: AgentRoute): RouteForm {
  const upstream = parseUpstream(route.upstream);
  return {
    name: route.name ?? '',
    upstreamType: upstream.type,
    upstreamAddr: upstream.addr,
    fcgiDocRoot: route.fcgi_doc_root ?? '',
    fcgiIndex: route.fcgi_index || DEFAULT_FCGI_INDEX,
    fcgiKeepConn: route.fcgi_keep_conn === true,
    listenHost: route.listen_host === '0.0.0.0' ? '' : (route.listen_host ?? ''),
    listenPort: route.listen_port > 0 ? route.listen_port : null,
    mode: route.mode === 'monitor' ? 'monitor' : 'block',
    proxy: proxyFormFrom(route.proxy_config),
  };
}

/**
 * The application record as a form. When the app is assigned, its agent
 * route carries the binding mode and the FastCGI fields the app record lacks.
 */
export function routeFormFromApp(app: App, route?: AgentRoute | null): RouteForm {
  if (route) return { ...routeFormFromAgentRoute(route), name: app.name || route.name };
  const upstream = parseUpstream(app.upstream_url);
  const host = app.listen_host ?? '';
  return {
    name: app.name ?? '',
    upstreamType: upstream.type,
    upstreamAddr: upstream.addr,
    fcgiDocRoot: app.fcgi_doc_root ?? '',
    fcgiIndex: app.fcgi_index || DEFAULT_FCGI_INDEX,
    fcgiKeepConn: app.fcgi_keep_conn === true,
    listenHost: host === '0.0.0.0' ? '' : host,
    listenPort: typeof app.listen_port === 'number' && app.listen_port > 0 ? app.listen_port : null,
    mode: 'block',
    proxy: proxyFormFrom(app.proxy_config),
  };
}

// Form → wire

/** Editable rules → `{add, remove}`; blank rows are skipped. */
export function headerRulesTo(rules: readonly HeaderRule[]): { add: Record<string, string>; remove: string[] } {
  const add: Record<string, string> = {};
  const remove: string[] = [];
  for (const rule of rules) {
    const name = rule.name.trim();
    if (!name) continue;
    if (rule.action === 'remove') {
      if (!remove.includes(name)) remove.push(name);
    } else {
      add[name] = rule.value.trim();
    }
  }
  return { add, remove };
}

/** The stored address of a backend. FastCGI is `fcgi:unix:/socket` or `fcgi://host:port`: agents up to v2.3.0 refuse `fcgi:host:port`. */
export function storedUpstream(row: Pick<PathUpstreamForm, 'upstreamType' | 'upstreamAddr'>): string {
  const addr = row.upstreamAddr.trim();
  if (row.upstreamType !== 'fcgi') return addr;
  const bare = addr.replace(/^fcgi:/, '').replace(/^\/\//, '');
  return bare.startsWith('unix:') ? `fcgi:${bare}` : `fcgi://${bare}`;
}

/** Rows → entries. Defaults are left out, and the FastCGI keys of an HTTP backend are never sent. */
export function pathUpstreamsTo(rows: readonly PathUpstreamForm[]): PathUpstream[] {
  return rows.map((row) => {
    const entry: PathUpstream = { path: row.path.trim(), upstream_url: storedUpstream(row) };
    if (row.stripPath) entry.strip_path = true;
    if (row.upstreamType === 'fcgi') {
      if (row.fcgiDocRoot.trim()) entry.fcgi_doc_root = row.fcgiDocRoot.trim();
      if (row.fcgiIndex.trim()) entry.fcgi_index = row.fcgiIndex.trim();
      if (row.fcgiKeepConn) entry.fcgi_keep_conn = true;
    }
    return entry;
  });
}

/** Form → proxy_config: unmanaged keys first, then every key the form edits. */
export function proxyConfigFrom(p: ProxyForm): ProxyConfig {
  return {
    ...(p.extra ?? {}),
    timeouts: {
      connect_ms: p.connectMs,
      upstream_ms: p.upstreamMs,
      read_ms: p.readMs,
      write_ms: p.writeMs,
    },
    max_body_bytes: p.maxBodyBytes,
    read_buf: p.readBuf,
    write_buf: p.writeBuf,
    max_conns: p.maxConns,
    conn_wait_ms: p.connWaitMs,
    idle_conn_ms: p.idleConnMs,
    host_header: { mode: p.hostMode, value: p.hostMode === 'custom' ? p.hostValue.trim() : '' },
    // Left out when empty: the save replaces the whole object, so a missing key is no prefix.
    ...(p.stripPathPrefix.trim() ? { strip_path_prefix: p.stripPathPrefix.trim() } : {}),
    ...(p.pathUpstreams.length > 0 ? { path_upstreams: pathUpstreamsTo(p.pathUpstreams) } : {}),
    req_headers: headerRulesTo(p.reqHeaders),
    resp_headers: headerRulesTo(p.respHeaders),
    trust_forwarded: p.trustForwarded,
    trusted_proxies: trustedProxyList(p),
    reject_invalid_path_encoding: p.rejectInvalidPathEncoding,
    // A write without one of these keys keeps the stored value, and a new app is stored with the safer one.
    fingerprint_headers_any_peer: p.fingerprintAnyPeer,
    verify_crawler_addresses: p.verifyCrawlers,
    // A write without body_spool keeps the stored value, so turning the files on again has to send true.
    ...(p.keepUploadsInMemory ? { body_spool: false } : p.bodySpoolStored ? { body_spool: true } : {}),
    block_details: p.showBlockDetails,
  };
}

/** Shortest prefix the server accepts for a trusted proxy: /8 for IPv4, /16 for IPv6. */
export const TRUSTED_PROXY_MIN_PREFIX = { 4: 8, 6: 16 } as const;

/** True when entry is a CIDR broader than the server allows (e.g. /0, 0.0.0.0/1). */
function isTooBroad(entry: string): boolean {
  const cidr = parseCIDR(entry);
  return cidr !== null && cidr.prefix < TRUSTED_PROXY_MIN_PREFIX[cidr.version];
}

/** A trusted-proxy entry the server accepts: an IP, or a CIDR of at least /8 (IPv4) or /16 (IPv6). */
export function isTrustedProxyEntry(entry: string): boolean {
  return isIPOrCIDR(entry) && !isTooBroad(entry);
}

/**
 * Entries to save. With trust off the field is locked, so only valid entries
 * are kept (the server warns TRUSTED_PROXIES_IGNORED) and a stale bad entry
 * cannot block the save.
 */
export function trustedProxyList(p: Pick<ProxyForm, 'trustForwarded' | 'trustedProxies'>): string[] {
  const entries = parseList(p.trustedProxies ?? '');
  return p.trustForwarded ? entries : entries.filter(isTrustedProxyEntry);
}

/** Problem with the trusted-proxy list, or null. */
export function validateTrustedProxies(text: string): string | null {
  const entries = parseList(text ?? '');
  if (entries.length > PROXY_LIMITS.maxTrustedProxies) return `At most ${PROXY_LIMITS.maxTrustedProxies} trusted proxies.`;
  const broad = entries.find((e) => isIPOrCIDR(e) && isTooBroad(e));
  if (broad) return `"${broad}" is too broad (at least /8 for IPv4, /16 for IPv6); list the proxies' own addresses.`;
  const bad = entries.filter((e) => !isIPOrCIDR(e));
  if (bad.length) return `Not an IP address or CIDR: ${bad.slice(0, 3).join(', ')}${bad.length > 3 ? ` and ${bad.length - 3} more` : ''}.`;
  return null;
}

/**
 * Cloudflare's ranges from https://www.cloudflare.com/ips/, copied on CLOUDFLARE_RANGES_DATE. They change rarely:
 * compare with that page before touching either.
 */
export const CLOUDFLARE_RANGES_DATE = '2026-11-24T12:00:00Z';
export const CLOUDFLARE_RANGES: readonly string[] = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '198.41.128.0/17',
  '162.158.0.0/15',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32',
];

/** A web server on the agent's host connects from here, so the preset keeps it beside Cloudflare's ranges. */
const LOOPBACK = ['127.0.0.1', '::1'];

/**
 * The preset replaces the trust now in force, except Cloudflare's ranges and loopback: any other entry, or, with
 * forwarded headers on and an empty list, the agent's default of loopback and the private ranges, asks for a confirm first.
 */
export function replacesTrust(p: Pick<ProxyForm, 'trustForwarded' | 'trustedProxies'>): boolean {
  const entries = parseList(p.trustedProxies ?? '');
  return entries.length === 0 ? p.trustForwarded : entries.some((entry) => !CLOUDFLARE_RANGES.includes(entry) && !LOOPBACK.includes(entry));
}

/** The proxy settings with forwarded headers trusted from Cloudflare's addresses and loopback only. */
export const withCloudflare = (p: ProxyForm): ProxyForm => ({ ...p, trustForwarded: true, trustedProxies: [...CLOUDFLARE_RANGES, ...LOOPBACK].join('\n') });

/** The peer of the agent is the server in front of it, not Cloudflare: one on this host is covered, one on another machine must be added. */
const CLOUDFLARE_IN_BETWEEN = 'Loopback (127.0.0.1 and ::1) stays in the list for a web server on this host. If a web server or load balancer on another machine sits between Cloudflare and the agent, add its address to the list too.';

export const cloudflareHint = (): string =>
  `Cloudflare's addresses on ${formatDate(CLOUDFLARE_RANGES_DATE)}. Every Cloudflare customer's traffic comes from them, so another Cloudflare account may be able to set the client address WAFio sees. To accept only your zone, use a Cloudflare Tunnel and trust the address cloudflared connects from instead of this list. ${CLOUDFLARE_IN_BETWEEN}`;

export const CLOUDFLARE_CONFIRM_TEXT = `Forwarded headers will be trusted from Cloudflare's addresses and loopback only. They replace the other entries now in the list or, when the list is empty, the private networks that are trusted by default. ${CLOUDFLARE_IN_BETWEEN} Without that address every visitor looks like that server. Nothing is saved until you save the routing.`;

/**
 * Field of a 400 INVALID_PROXY_CONFIG message such as
 * `trusted_proxies[2]: "x" is not an IP address or CIDR`, or null.
 */
export function proxyErrorField(message: string | null | undefined): RouteField | null {
  if (!message) return null;
  if (/^trusted_proxies\b/.test(message.trim())) return 'proxy.trustedProxies';
  return null;
}

/** The stored address of the main upstream, empty while the field is. */
export function upstreamFrom(form: Pick<RouteForm, 'upstreamType' | 'upstreamAddr'>): string {
  return form.upstreamAddr.trim() ? storedUpstream(form) : '';
}

/**
 * FastCGI fields of a route body. The handlers patch only the fields sent
 * (absent = keep the stored value, an empty index = index.php), so an empty
 * document root is left out instead of clearing the stored one.
 */
function fcgiFields(form: RouteForm): { fcgi_doc_root?: string; fcgi_index?: string; fcgi_keep_conn?: boolean } {
  if (form.upstreamType !== 'fcgi') return {};
  const docRoot = form.fcgiDocRoot.trim();
  return {
    ...(docRoot ? { fcgi_doc_root: docRoot } : {}),
    fcgi_index: form.fcgiIndex.trim() || DEFAULT_FCGI_INDEX,
    fcgi_keep_conn: form.fcgiKeepConn,
  };
}

/** Body of POST/PUT …/agents/:agentId/routes[/:appId]. */
export function agentRouteBodyFrom(form: RouteForm): AgentRouteBody {
  return {
    name: form.name.trim(),
    listen_host: form.listenHost.trim() || '0.0.0.0',
    listen_port: form.listenPort ?? 0,
    upstream: upstreamFrom(form),
    mode: form.mode,
    proxy_config: proxyConfigFrom(form.proxy),
    ...fcgiFields(form),
  };
}

/** Body of PUT …/apps/:appId (handlers/apps.go updateAppBody); defined in api.ts. */
export type { AppUpdateBody };

/**
 * FastCGI fields are patched one by one (absent = keep the stored value). An
 * empty document root is left out; with no document root the index is sent
 * only when it is not the default, because control planes before 2026-09-27
 * did not return either field from GET …/apps/:appId and the form then shows
 * the default for an index it does not know.
 */
export function appUpdateBodyFrom(form: RouteForm): AppUpdateBody {
  const fcgi = fcgiFields(form);
  if (!fcgi.fcgi_doc_root && fcgi.fcgi_index === DEFAULT_FCGI_INDEX) delete fcgi.fcgi_index;
  const body: AppUpdateBody = {
    name: form.name.trim(),
    proxy_config: proxyConfigFrom(form.proxy),
    ...fcgi,
  };
  if (form.listenHost.trim()) body.listen_host = form.listenHost.trim();
  if (form.listenPort) body.listen_port = form.listenPort;
  const upstream = upstreamFrom(form);
  if (upstream) body.upstream_url = upstream;
  return body;
}

/** Body of POST …/apps (handlers/apps.go createAppBody: name, listen_host, upstream_url). */
export function appCreateBodyFrom(form: RouteForm): { name: string; listen_host?: string; upstream_url?: string } {
  const body: { name: string; listen_host?: string; upstream_url?: string } = { name: form.name.trim() };
  if (form.listenHost.trim()) body.listen_host = form.listenHost.trim();
  const upstream = upstreamFrom(form);
  if (upstream) body.upstream_url = upstream;
  return body;
}

/** True when the form holds settings POST …/apps cannot carry (a follow-up PUT sends them). */
export function needsAppUpdateAfterCreate(form: RouteForm): boolean {
  const defaults = proxyConfigFrom(defaultProxyForm());
  return (
    form.listenPort !== null ||
    form.upstreamType === 'fcgi' ||
    JSON.stringify(proxyConfigFrom(form.proxy)) !== JSON.stringify(defaults)
  );
}

/** The keys of a row of the paths list that have a field of their own. */
export type PathRowKey = 'path' | 'upstreamAddr' | 'fcgiDocRoot' | 'fcgiIndex';

/** A field of one row of the paths list, such as `pathUpstreams.2.path`. */
export type PathUpstreamField = `pathUpstreams.${number}.${PathRowKey}`;

export type RouteField =
  | 'name'
  | 'upstreamAddr'
  | 'fcgiDocRoot'
  | 'fcgiIndex'
  | 'pathUpstreams'
  | PathUpstreamField
  | 'listenHost'
  | 'listenPort'
  | 'proxy.connectMs'
  | 'proxy.upstreamMs'
  | 'proxy.readMs'
  | 'proxy.writeMs'
  | 'proxy.maxBodyBytes'
  | 'proxy.readBuf'
  | 'proxy.writeBuf'
  | 'proxy.maxConns'
  | 'proxy.connWaitMs'
  | 'proxy.idleConnMs'
  | 'proxy.hostValue'
  | 'proxy.stripPathPrefix'
  | 'proxy.trustedProxies'
  | 'proxy.reqHeaders'
  | 'proxy.respHeaders';

export type RouteErrors = Partial<Record<RouteField, string>>;

/** Fields with a label of their own; a row of the paths list is labelled by its position. */
export type FixedRouteField = Exclude<RouteField, PathUpstreamField>;

export const ROUTE_FIELD_LABELS: Record<FixedRouteField, string> = {
  name: 'Name',
  upstreamAddr: 'Upstream',
  fcgiDocRoot: 'Document root',
  fcgiIndex: 'Index file',
  pathUpstreams: 'Backends by path',
  listenHost: 'Listen address',
  listenPort: 'Listen port',
  'proxy.connectMs': 'Connect timeout',
  'proxy.upstreamMs': 'Upstream timeout',
  'proxy.readMs': 'Read timeout',
  'proxy.writeMs': 'Write timeout',
  'proxy.maxBodyBytes': 'Max body size',
  'proxy.readBuf': 'Largest request header',
  'proxy.writeBuf': 'Write buffer',
  'proxy.maxConns': 'Max upstream connections',
  'proxy.connWaitMs': 'Connection wait timeout',
  'proxy.idleConnMs': 'Idle connection timeout',
  'proxy.hostValue': 'Custom Host value',
  'proxy.stripPathPrefix': 'Remove path prefix',
  'proxy.trustedProxies': 'Trusted proxies',
  'proxy.reqHeaders': 'Request headers',
  'proxy.respHeaders': 'Response headers',
};

const PATH_ROW_KEY_OF: Record<PathUpstreamKey, PathRowKey> = { path: 'path', upstream_url: 'upstreamAddr', fcgi_doc_root: 'fcgiDocRoot', fcgi_index: 'fcgiIndex' };
const PATH_ROW_LABEL: Record<PathRowKey, string> = { path: 'path', upstreamAddr: 'address', fcgiDocRoot: 'document root', fcgiIndex: 'index file' };

/** The field of one row: `pathUpstreams.1.upstreamAddr` for the address of the second backend. */
export const pathRowField = (index: number, key: PathRowKey): PathUpstreamField => `pathUpstreams.${index}.${key}`;

/** The field a key of the server's `path_upstreams[1].upstream_url` belongs to. */
export const pathRowFieldOf = (index: number, key: PathUpstreamKey): PathUpstreamField => pathRowField(index, PATH_ROW_KEY_OF[key]);

const PATH_ROW_FIELD = /^pathUpstreams\.(\d+)\.(path|upstreamAddr|fcgiDocRoot|fcgiIndex)$/;

export const STRIP_PREFIX_MESSAGE = 'Enter a path that starts with /, such as /shop, without spaces, ?, #, % or . and .. parts, up to 256 characters.';

/** Why a path prefix is refused (domain.CheckStripPathPrefix), or null: '/' and segments, no empty, . or .. segment, printable ASCII without space, ?, #, % or backslash, at most 256 bytes. '' is no prefix. */
export function checkStripPathPrefix(prefix: string): string | null {
  if (prefix === '') return null;
  if (!prefix.startsWith('/') || prefix.length > 256 || /[^!-~]|[?#%\\]/.test(prefix)) return STRIP_PREFIX_MESSAGE;
  return prefix.slice(1).split('/').some((segment) => segment === '' || segment === '.' || segment === '..') ? STRIP_PREFIX_MESSAGE : null;
}

export const FCGI_INDEX_HINT = `Default: ${DEFAULT_FCGI_INDEX}. A folder that has its own index file runs that file, for example /wp-admin/, when the agent can read the document root.`;

export const FCGI_KEEP_CONN_HINT =
  'Same as nginx fastcgi_keep_conn. Off, the agent opens a new connection to PHP-FPM for each request. Turn it on only if PHP is at least 8.2.36, 8.3.37, 8.4.28 or 8.5.13 for its 8.2, 8.3, 8.4 or 8.5 series; 8.1 and older are not fixed. Unfixed PHP-FPM can run part of a request body as a second request (CVE-2026-129289). Agents released before this option ignore it and keep connections open.';

export const KEEP_UPLOADS_HINT =
  "On, long uploads are not written to the server's disk. Uploads at the same time then share 64 MiB of memory, and one that finds no room within 20 seconds gets 503.";

/** The line under "Keep large uploads in memory": false = the agent is older, null = it never connected. */
export function bodySpoolLine(support: boolean | null | undefined): { tone: 'warning' | 'info'; text: string } | null {
  if (support === false) return { tone: 'warning', text: 'The WAF agent of this application is older and never writes uploads to disk, so this switch changes nothing until the agent is upgraded.' };
  if (support === null) return { tone: 'info', text: 'The WAF agent of this application has not reported yet whether it writes long uploads to disk.' };
  return null;
}

/** The line under "Read JA4 and JA3 headers from any client" while it is on. */
export const FINGERPRINT_ANY_PEER_ADVICE = {
  tone: 'warning',
  text: 'Turn this off: while it is on, a client can name its own fingerprint and pass the JA4 and JA3 lists. First list the CDN or proxy that sends these headers under Trusted proxies.'
} as const;

/** The line under "Read JA4 and JA3 headers from any client" while it is off: false = the agent is older, null = it never connected. */
export function fingerprintHeadersLine(support: boolean | null | undefined): { tone: 'warning' | 'info'; text: string } | null {
  if (support === false) return { tone: 'warning', text: 'The WAF agent of this application is older and reads these headers from any client until it is upgraded.' };
  if (support === null) return { tone: 'info', text: 'The WAF agent of this application has not reported yet whether it takes this setting.' };
  return null;
}

/** The line under "Check the address of search engines": false = the agent is older, null = it never connected. */
export function crawlerAddressesLine(support: boolean | null | undefined): { tone: 'warning' | 'info'; text: string } | null {
  if (support === false) return { tone: 'warning', text: 'The WAF agent of this application is older and lets search engines through by their User-Agent until it is upgraded.' };
  if (support === null) return { tone: 'info', text: 'The WAF agent of this application has not reported yet whether it takes this setting.' };
  return null;
}

export const PATH_UPSTREAMS_MAX = 32;

/** The sentences of domain.CheckPathUpstreams; delivery-checks.json holds the cases. */
export const PATH_UPSTREAM_MESSAGES = Object.freeze({
  max: 'Up to 32 paths.',
  once: 'Each path can be used once.',
  url: 'Enter http://host:port, https://host:port, unix:/path/to.sock, http://unix:/path/to.sock: or, for FastCGI, fcgi://host:port or fcgi:unix:/path/to.sock. No user name, path, ? or #, up to 512 characters.',
  websocket: 'Write http:// or https:// for a WebSocket backend. The upgrade works on it.',
  port: 'Enter a port from 1 to 65535.',
  docRoot: 'Enter a full path that starts with /, such as /srv/blog, up to 512 characters, without control characters.',
  index: 'Enter a file name such as index.php, up to 128 characters, without a leading /, spaces, ?, #, % or . and .. parts.',
});

/** An entry of proxy_config.path_upstreams as the checks read it. */
export type PathUpstreamEntry = PathUpstream;

export type PathUpstreamKey = 'path' | 'upstream_url' | 'fcgi_doc_root' | 'fcgi_index';

/** A refused entry (index of the list, key of the entry), or the list itself (index -1, key null). */
export interface PathUpstreamProblem {
  index: number;
  key: PathUpstreamKey | null;
  message: string;
}

const utf8Length = (text: string): number => new TextEncoder().encode(text).length;

function validPort(port: string): boolean {
  return /^[0-9]{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65_535;
}

/** A host name or IPv4 address of A-Z a-z 0-9 . - _, or an IPv6 address without a zone, as the text between brackets. */
function validHost(host: string, bracketed: boolean): boolean {
  return bracketed ? isIPv6(host) : /^[A-Za-z0-9._-]+$/.test(host);
}

/** After the scheme: host or [IPv6], then :port, then nothing or a single /. The host unix with a colon is a socket path to the agent. */
function checkHostPort(rest: string): string | null {
  let auth = rest;
  const slash = auth.indexOf('/');
  if (slash >= 0) {
    if (auth.slice(slash) !== '/') return PATH_UPSTREAM_MESSAGES.url;
    auth = auth.slice(0, slash);
  }
  if (auth.includes('@')) return PATH_UPSTREAM_MESSAGES.url;
  let host = auth;
  let port: string | null = null;
  const bracketed = auth.startsWith('[');
  if (bracketed) {
    const end = auth.indexOf(']');
    if (end < 0) return PATH_UPSTREAM_MESSAGES.url;
    host = auth.slice(1, end);
    const tail = auth.slice(end + 1);
    if (tail !== '') {
      if (!tail.startsWith(':')) return PATH_UPSTREAM_MESSAGES.url;
      port = tail.slice(1);
    }
  } else if (auth.includes(':')) {
    host = auth.slice(0, auth.indexOf(':'));
    port = auth.slice(auth.indexOf(':') + 1);
  }
  if (!validHost(host, bracketed) || (!bracketed && port !== null && host.toLowerCase() === 'unix')) return PATH_UPSTREAM_MESSAGES.url;
  return port !== null && !validPort(port) ? PATH_UPSTREAM_MESSAGES.port : null;
}

/** Why an address of a path is refused (domain.checkPathUpstreamURL), or null. The scheme is in lower case. */
export function checkPathUpstreamUrl(url: string): string | null {
  if (url.length > 512 || /[^!-~]|[?#]/.test(url)) return PATH_UPSTREAM_MESSAGES.url;
  if (/^wss?:\/\//i.test(url)) return PATH_UPSTREAM_MESSAGES.websocket;
  for (const prefix of ['unix:', 'fcgi:unix:']) {
    if (url.startsWith(prefix)) return url.startsWith('/', prefix.length) ? null : PATH_UPSTREAM_MESSAGES.url;
  }
  // http://unix:/socket: names a socket. Any other host called unix followed by a colon is refused by checkHostPort.
  if (url.startsWith('http://unix:/')) return url.endsWith(':') ? null : PATH_UPSTREAM_MESSAGES.url;
  for (const scheme of ['http://', 'https://', 'fcgi://']) {
    if (url.startsWith(scheme)) return checkHostPort(url.slice(scheme.length));
  }
  return PATH_UPSTREAM_MESSAGES.url;
}

/**
 * The first refused key of each entry, in list order, after the list itself when it is too long
 * (domain.CheckPathUpstreams). An entry is judged by its path, then a path used before, its address, the document
 * root and the index.
 */
export function pathUpstreamProblems(list: readonly PathUpstreamEntry[] | null | undefined): PathUpstreamProblem[] {
  const entries = list ?? [];
  if (entries.length > PATH_UPSTREAMS_MAX) return [{ index: -1, key: null, message: PATH_UPSTREAM_MESSAGES.max }];
  const problems: PathUpstreamProblem[] = [];
  const seen = new Set<string>();
  entries.forEach((entry, index) => {
    const e = entry ?? ({} as PathUpstreamEntry);
    const path = e.path ?? '';
    const docRoot = e.fcgi_doc_root ?? '';
    const fcgiIndex = e.fcgi_index ?? '';
    const refuse = (key: PathUpstreamKey, message: string) => problems.push({ index, key, message });
    if (path === '' || checkStripPathPrefix(path)) return refuse('path', STRIP_PREFIX_MESSAGE);
    if (seen.has(path)) return refuse('path', PATH_UPSTREAM_MESSAGES.once);
    seen.add(path);
    const url = checkPathUpstreamUrl(e.upstream_url ?? '');
    if (url) return refuse('upstream_url', url);
    if (docRoot !== '' && (!docRoot.startsWith('/') || utf8Length(docRoot) > 512 || /[\u0000-\u001f\u007f]/.test(docRoot))) {
      return refuse('fcgi_doc_root', PATH_UPSTREAM_MESSAGES.docRoot);
    }
    if (fcgiIndex !== '' && (fcgiIndex.length > 128 || checkStripPathPrefix(`/${fcgiIndex}`))) return refuse('fcgi_index', PATH_UPSTREAM_MESSAGES.index);
  });
  return problems;
}

/** The first refusal as the server words it: the field with its position, and the sentence. Null when the list is valid. */
export function checkPathUpstreams(list: readonly PathUpstreamEntry[] | null | undefined): { field: string; message: string } | null {
  const first = pathUpstreamProblems(list)[0];
  if (!first) return null;
  return { field: first.key === null ? 'path_upstreams' : `path_upstreams[${first.index}].${first.key}`, message: first.message };
}

/** Only [A-Za-z0-9-] (domain validHeaderName). */
export function isProxyHeaderName(name: string): boolean {
  return /^[A-Za-z0-9-]+$/.test(name);
}

const HOST_PORT = /^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+):(\d{1,5})$/;

/** HTTP upstream: http(s) URL with a host, or a unix socket (`unix:/path`). */
export function validateHttpUpstream(value: string): string | null {
  const v = value.trim();
  if (/\s/.test(v)) return 'Upstream must not contain spaces.';
  if (v.startsWith('unix:') || v.startsWith('http://unix:') || v.startsWith('https://unix:')) {
    return /unix:\/./.test(v) ? null : 'A unix socket upstream needs an absolute path, e.g. unix:/run/app.sock.';
  }
  let url: URL;
  try {
    url = new URL(v);
  } catch {
    return 'Upstream must be an http:// or https:// URL, or unix:/path/to.sock.';
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return 'Upstream must use http, https or a unix socket.';
  if (!url.hostname) return 'Upstream URL must include a host.';
  if (url.username || url.password) return 'Upstream URL must not contain credentials.';
  return null;
}

/** FastCGI address: `unix:/path` or `host:port`. */
export function validateFcgiUpstream(value: string): string | null {
  const v = value.trim().replace(/^fcgi:/, '').replace(/^\/\//, '');
  if (/\s/.test(v)) return 'FastCGI address must not contain spaces.';
  if (v.startsWith('unix:')) return /^unix:\/./.test(v) ? null : 'A unix socket needs an absolute path, e.g. unix:/run/php/php-fpm.sock.';
  const match = HOST_PORT.exec(v);
  if (!match) return 'FastCGI address must be unix:/path/to.sock or host:port, e.g. 127.0.0.1:9000.';
  const port = Number(match[2]);
  return port >= 1 && port <= 65_535 ? null : 'FastCGI port must be between 1 and 65535.';
}

function timeoutError(value: number, label: string): string | null {
  if (!Number.isInteger(value)) return `${label} must be a whole number of milliseconds.`;
  if (value === TIMEOUT_UNLIMITED || value === TIMEOUT_DEFAULT) return null;
  if (value < 0 || value > PROXY_LIMITS.timeoutMaxMs) return `${label} must be at most 10 minutes (600000 ms).`;
  return null;
}

function rangeError(value: number, lo: number, hi: number, label: string, unit = ''): string | null {
  if (!Number.isInteger(value) || value < lo || value > hi) return `${label} must be between ${lo}${unit} and ${hi}${unit}.`;
  return null;
}

/** First problem of a header rule list, or null. */
export function validateHeaderRules(rules: readonly HeaderRule[]): string | null {
  const used = rules.filter((r) => r.name.trim() !== '' || r.value.trim() !== '');
  if (used.length > PROXY_LIMITS.maxHeaderRules) return `At most ${PROXY_LIMITS.maxHeaderRules} header rules.`;
  let bytes = 0;
  const setNames = new Set<string>();
  for (const [index, rule] of used.entries()) {
    const name = rule.name.trim();
    const row = `Rule ${index + 1}`;
    if (!name) return `${row}: enter a header name.`;
    if (!isProxyHeaderName(name)) return `${row}: "${name}" is not a valid header name (letters, digits and "-" only).`;
    if (rule.action === 'set') {
      if (name.toLowerCase() === 'host') return `${row}: set Host with the Host header option, not a header rule.`;
      if (/[\r\n]/.test(rule.value)) return `${row}: the value must not contain line breaks.`;
      const key = name.toLowerCase();
      if (setNames.has(key)) return `${row}: "${name}" is set twice.`;
      setNames.add(key);
      bytes += name.length + rule.value.trim().length;
    } else {
      bytes += name.length;
    }
  }
  if (bytes > PROXY_LIMITS.maxHeaderBytes) return `Header rules are too large (at most ${PROXY_LIMITS.maxHeaderBytes} bytes).`;
  return null;
}

export interface ValidateRouteOptions {
  /**
   * Upstream and listen port are required for a route served by an agent.
   * An unassigned application may be saved as a draft without them.
   */
  requireRouting?: boolean;
}

function nameErrors(form: RouteForm, errors: RouteErrors) {
  const name = form.name.trim();
  if (!name) errors.name = 'Enter a name.';
  else if (name.length < 2 || name.length > 64) errors.name = 'Name must be 2–64 characters.';
}

function upstreamErrors(form: RouteForm, requireRouting: boolean, errors: RouteErrors) {
  const addr = form.upstreamAddr.trim();
  if (!addr) {
    if (requireRouting) errors.upstreamAddr = form.upstreamType === 'fcgi' ? 'Enter the FastCGI address.' : 'Enter the upstream URL.';
  } else {
    const problem = form.upstreamType === 'fcgi' ? validateFcgiUpstream(addr) : validateHttpUpstream(addr);
    if (problem) errors.upstreamAddr = problem;
    else if (addr.length > 512) errors.upstreamAddr = 'Upstream must be at most 512 characters.';
  }
  if (form.upstreamType === 'fcgi') {
    const root = form.fcgiDocRoot.trim();
    if (!root) {
      if (requireRouting) errors.fcgiDocRoot = 'Enter the document root (SCRIPT_FILENAME base path).';
    } else if (!root.startsWith('/')) errors.fcgiDocRoot = 'Document root must be an absolute path, e.g. /var/www/html.';
    else if (root.length > 512) errors.fcgiDocRoot = 'Document root must be at most 512 characters.';
    const index = form.fcgiIndex.trim();
    if (index && (index.includes('/') || index.length > 128)) errors.fcgiIndex = 'Index file is a file name such as index.php.';
  }
}

function listenErrors(form: RouteForm, requireRouting: boolean, errors: RouteErrors) {
  const host = form.listenHost.trim();
  if (host && !isIP(host)) errors.listenHost = 'Listen address must be an IP address, e.g. 0.0.0.0 or 127.0.0.1.';
  if (form.listenPort === null || Number.isNaN(form.listenPort)) {
    if (requireRouting) errors.listenPort = 'Enter the listen port.';
  } else if (!Number.isInteger(form.listenPort) || form.listenPort < 1 || form.listenPort > 65_535) {
    errors.listenPort = 'Listen port must be between 1 and 65535.';
  }
}

function timeoutAndSizeErrors(p: ProxyForm, errors: RouteErrors) {
  const timeouts: [FixedRouteField, number][] = [
    ['proxy.connectMs', p.connectMs],
    ['proxy.upstreamMs', p.upstreamMs],
    ['proxy.readMs', p.readMs],
    ['proxy.writeMs', p.writeMs],
  ];
  for (const [field, value] of timeouts) {
    const problem = timeoutError(value, ROUTE_FIELD_LABELS[field]);
    if (problem) errors[field] = problem;
  }
  const L = PROXY_LIMITS;
  const ranges: [FixedRouteField, number, number, number, string][] = [
    ['proxy.maxBodyBytes', p.maxBodyBytes, L.bodyMin, L.bodyMax, ' bytes'],
    ['proxy.readBuf', p.readBuf, L.bufMin, L.bufMax, ' bytes'],
    ['proxy.writeBuf', p.writeBuf, L.bufMin, L.bufMax, ' bytes'],
    ['proxy.maxConns', p.maxConns, L.connsMin, L.connsMax, ''],
    ['proxy.connWaitMs', p.connWaitMs, 0, L.waitMaxMs, ' ms'],
    ['proxy.idleConnMs', p.idleConnMs, 0, L.waitMaxMs, ' ms'],
  ];
  for (const [field, value, lo, hi, unit] of ranges) {
    const problem = rangeError(value, lo, hi, ROUTE_FIELD_LABELS[field], unit);
    if (problem) errors[field] = problem;
  }
}

function hostHeaderErrors(p: ProxyForm, errors: RouteErrors) {
  if (p.hostMode === 'custom') {
    if (!p.hostValue.trim()) errors['proxy.hostValue'] = 'Enter the Host value to send upstream.';
    else if (/[\r\n]/.test(p.hostValue)) errors['proxy.hostValue'] = 'Host value must not contain line breaks.';
  }
  const prefix = checkStripPathPrefix(p.stripPathPrefix.trim());
  if (prefix) errors['proxy.stripPathPrefix'] = prefix;
}

function pathUpstreamErrors(p: ProxyForm, errors: RouteErrors) {
  for (const problem of pathUpstreamProblems(pathUpstreamsTo(p.pathUpstreams))) {
    if (problem.key === null) {
      errors.pathUpstreams = problem.message;
      continue;
    }
    const row = p.pathUpstreams[problem.index];
    let message = problem.message;
    if (problem.key === 'path' && row.path.trim() === '') message = 'Enter the path, such as /app.';
    if (problem.key === 'upstream_url' && row.upstreamAddr.trim() === '') message = 'Enter the address of the backend.';
    errors[pathRowFieldOf(problem.index, problem.key)] = message;
  }
}

function forwardingErrors(p: ProxyForm, errors: RouteErrors) {
  if (p.trustForwarded) {
    const proxies = validateTrustedProxies(p.trustedProxies);
    if (proxies) errors['proxy.trustedProxies'] = proxies;
  }
  const req = validateHeaderRules(p.reqHeaders);
  if (req) errors['proxy.reqHeaders'] = req;
  const resp = validateHeaderRules(p.respHeaders);
  if (resp) errors['proxy.respHeaders'] = resp;
}

export function validateRouteForm(form: RouteForm, opts: ValidateRouteOptions = {}): RouteErrors {
  const requireRouting = opts.requireRouting ?? true;
  const errors: RouteErrors = {};
  nameErrors(form, errors);
  upstreamErrors(form, requireRouting, errors);
  listenErrors(form, requireRouting, errors);
  timeoutAndSizeErrors(form.proxy, errors);
  hostHeaderErrors(form.proxy, errors);
  pathUpstreamErrors(form.proxy, errors);
  forwardingErrors(form.proxy, errors);
  return errors;
}

/** Errors in field order, for a summary list. */
export function routeErrorList(errors: RouteErrors): { field: RouteField; label: string; message: string }[] {
  const list: { field: RouteField; label: string; message: string }[] = [];
  for (const field of Object.keys(ROUTE_FIELD_LABELS) as FixedRouteField[]) {
    if (errors[field]) list.push({ field, label: ROUTE_FIELD_LABELS[field], message: errors[field] as string });
    // The rows follow their section, in the order of the list and of the fields of a row.
    if (field !== 'pathUpstreams') continue;
    const rows = (Object.keys(errors) as RouteField[]).flatMap((key) => {
      const match = PATH_ROW_FIELD.exec(key);
      return match && errors[key] ? [{ field: key, index: Number(match[1]), rank: Object.keys(PATH_ROW_LABEL).indexOf(match[2]), part: match[2] as PathRowKey }] : [];
    });
    rows.sort((a, b) => a.index - b.index || a.rank - b.rank);
    for (const row of rows) list.push({ field: row.field, label: `Backend ${row.index + 1}, ${PATH_ROW_LABEL[row.part]}`, message: errors[row.field] as string });
  }
  return list;
}

/** True when any advanced (proxy) field has an error, the section must open. */
export function hasProxyErrors(errors: RouteErrors): boolean {
  return Object.keys(errors).some((key) => key.startsWith('proxy.'));
}

/** Short description of the listen address, e.g. "0.0.0.0:8080". */
export function listenLabel(host: string | null | undefined, port: number | null | undefined): string {
  const h = (host ?? '').trim() || '0.0.0.0';
  if (!port) return h;
  return h.includes(':') ? `[${h}]:${port}` : `${h}:${port}`;
}

/** Protection-mode consequence text shown next to the choice. */
export const PROTECTION_MODE_TEXT: Record<ProtectionMode, { label: string; consequence: string }> = {
  block: {
    label: 'Block',
    consequence: 'Requests with a strong detection are rejected before they reach the application.',
  },
  monitor: {
    label: 'Monitor',
    consequence: 'Attacks are only logged and reach the application. The body size limit, the WebSocket Origin check and limits, and the browser check (unless the policy only records it) still hold.',
  },
};
