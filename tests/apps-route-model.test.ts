// Route form model: one typed model for create and edit,
// mirroring handlers/waf_agent.go, handlers/apps.go and domain/proxyconfig.go.
import { describe, expect, test } from 'bun:test';
import type { AgentRoute, App } from '../src/lib/api';
import { pathUpstreamsErrorField } from '../src/lib/components/apps/route-errors';
import {
  PATH_UPSTREAMS_MAX,
  PATH_UPSTREAM_MESSAGES,
  PROXY_DEFAULTS,
  STRIP_PREFIX_MESSAGE,
  TIMEOUT_UNLIMITED,
  agentRouteBodyFrom,
  appCreateBodyFrom,
  bodySpoolLine,
  crawlerAddressesLine,
  fingerprintHeadersLine,
  appUpdateBodyFrom,
  checkPathUpstreamUrl,
  checkStripPathPrefix,
  cloneRouteForm,
  defaultProxyForm,
  emptyPathUpstream,
  emptyRouteForm,
  hasProxyErrors,
  headerRulesFrom,
  headerRulesTo,
  listenLabel,
  needsAppUpdateAfterCreate,
  parseUpstream,
  storedUpstream,
  proxyConfigFrom,
  proxyFormFrom,
  routeErrorList,
  routeFormFromAgentRoute,
  routeFormFromApp,
  validateFcgiUpstream,
  validateHeaderRules,
  validateHttpUpstream,
  validateRouteForm,
} from '../src/lib/components/apps/route-model';
import { bytesFromInput, bytesToInput, durationFromParts, durationParts } from '../src/lib/components/apps/inputs';

describe('duration and byte inputs', () => {
  test('durations pick the largest exact unit and parse back', () => {
    expect(durationParts(0)).toEqual({ amount: '', unit: 's' });
    expect(durationParts(-1)).toEqual({ amount: '', unit: 's' });
    expect(durationParts(30_000)).toEqual({ amount: '30', unit: 's' });
    expect(durationParts(120_000)).toEqual({ amount: '2', unit: 'min' });
    expect(durationParts(1500)).toEqual({ amount: '1500', unit: 'ms' });
    expect(durationFromParts('', 's')).toBe(0);
    expect(durationFromParts('1.5', 's')).toBe(1500);
    expect(durationFromParts('2', 'min')).toBe(120_000);
    expect(Number.isNaN(durationFromParts('-3', 's'))).toBe(true);
    expect(Number.isNaN(durationFromParts('0.0001', 's'))).toBe(true);
    expect(Number.isNaN(durationFromParts('abc', 'ms'))).toBe(true);
  });

  test('byte sizes show exact binary units and accept typed units', () => {
    expect(bytesToInput(64 * 1024 * 1024)).toBe('64 MiB');
    expect(bytesToInput(16384)).toBe('16 KiB');
    expect(bytesToInput(1500)).toBe('1500');
    expect(bytesToInput(1024 ** 3)).toBe('1 GiB');
    expect(bytesFromInput('10 MB')).toBe(10 * 1024 * 1024);
    expect(bytesFromInput('512KiB')).toBe(512 * 1024);
    expect(Number.isNaN(bytesFromInput('ten'))).toBe(true);
  });
});

const route: AgentRoute = {
  app_id: 'app-1',
  name: 'checkout',
  listen_host: '0.0.0.0',
  listen_port: 8086,
  upstream: 'fcgi:unix:/run/php/php-fpm.sock',
  mode: 'monitor',
  fcgi_doc_root: '/var/www/html',
  fcgi_index: 'app.php',
  proxy_config: {
    timeouts: { connect_ms: 0, upstream_ms: -1, read_ms: 45000, write_ms: 0 },
    max_body_bytes: 1048576,
    max_conns: 64,
    host_header: { mode: 'custom', value: 'shop.example.com' },
    req_headers: { add: { 'X-B': '2', 'X-A': '1' }, remove: ['X-Powered-By'] },
    trust_forwarded: false,
  },
};

describe('wire → form', () => {
  test('parseUpstream splits the FastCGI prefix', () => {
    expect(parseUpstream('fcgi:127.0.0.1:9000')).toEqual({ type: 'fcgi', addr: '127.0.0.1:9000' });
    expect(parseUpstream('fcgi://127.0.0.1:9000')).toEqual({ type: 'fcgi', addr: '127.0.0.1:9000' });
    expect(parseUpstream('http://127.0.0.1:3000')).toEqual({ type: 'http', addr: 'http://127.0.0.1:3000' });
    expect(parseUpstream(null)).toEqual({ type: 'http', addr: '' });
  });

  test('an agent route becomes a typed form', () => {
    const form = routeFormFromAgentRoute(route);
    expect(form.upstreamType).toBe('fcgi');
    expect(form.upstreamAddr).toBe('unix:/run/php/php-fpm.sock');
    expect(form.listenHost).toBe('');
    expect(form.listenPort).toBe(8086);
    expect(form.mode).toBe('monitor');
    expect(form.fcgiIndex).toBe('app.php');
    expect(form.proxy.upstreamMs).toBe(TIMEOUT_UNLIMITED);
    expect(form.proxy.readMs).toBe(45000);
    expect(form.proxy.writeMs).toBe(0);
    expect(form.proxy.readBuf).toBe(PROXY_DEFAULTS.buf);
    expect(form.proxy.trustForwarded).toBe(false);
    expect(form.proxy.hostMode).toBe('custom');
    expect(form.proxy.reqHeaders.map((r) => `${r.action}:${r.name}`)).toEqual(['set:X-A', 'set:X-B', 'remove:X-Powered-By']);
  });

  test('absent or null trust_forwarded means not trusted; unknown host modes preserve', () => {
    expect(proxyFormFrom(undefined).trustForwarded).toBe(false);
    expect(proxyFormFrom({ trust_forwarded: null }).trustForwarded).toBe(false);
    expect(proxyFormFrom({ trust_forwarded: true }).trustForwarded).toBe(true);
    expect(proxyFormFrom({ host_header: { mode: 'weird' as 'preserve' } }).hostMode).toBe('preserve');
  });

  test('an unassigned app uses its own record', () => {
    const app: App = {
      id: 'app-2',
      project_id: 'p',
      name: 'api',
      upstream_url: 'http://10.0.0.5:3000',
      listen_host: '127.0.0.1',
      listen_port: null,
      created_at: '',
      updated_at: '',
    };
    const form = routeFormFromApp(app);
    expect(form.name).toBe('api');
    expect(form.listenHost).toBe('127.0.0.1');
    expect(form.listenPort).toBeNull();
    expect(form.upstreamType).toBe('http');
    expect(routeFormFromApp({ ...app, name: 'renamed' }, route).name).toBe('renamed');
    expect(routeFormFromApp(app, route).fcgiDocRoot).toBe('/var/www/html');
    // Older control planes omit the FastCGI fields: unknown root, default index.
    expect(form.fcgiDocRoot).toBe('');
    expect(form.fcgiIndex).toBe('index.php');
  });

  test('an unassigned FastCGI app shows its stored document root', () => {
    const app: App = {
      id: 'app-3',
      project_id: 'p',
      name: 'php',
      upstream_url: 'fcgi:127.0.0.1:9000',
      fcgi_doc_root: '/srv/www',
      fcgi_index: '',
      created_at: '',
      updated_at: '',
    };
    const form = routeFormFromApp(app);
    expect(form.upstreamType).toBe('fcgi');
    expect(form.fcgiDocRoot).toBe('/srv/www');
    expect(form.fcgiIndex).toBe('index.php');
    expect(appUpdateBodyFrom(form).fcgi_doc_root).toBe('/srv/www');
  });

  test('an index-only change sends the index and no empty document root', () => {
    const app: App = {
      id: 'app-4',
      project_id: 'p',
      name: 'php',
      upstream_url: 'fcgi:127.0.0.1:9000',
      created_at: '',
      updated_at: '',
    };
    const form = routeFormFromApp(app);
    form.fcgiIndex = 'app.php';
    const body = appUpdateBodyFrom(form);
    expect(body).not.toHaveProperty('fcgi_doc_root');
    expect(body.fcgi_index).toBe('app.php');
  });

  test('FastCGI connection reuse is off unless the stored value is true', () => {
    const app: App = {
      id: 'app-5',
      project_id: 'p',
      name: 'php',
      upstream_url: 'fcgi:127.0.0.1:9000',
      created_at: '',
      updated_at: '',
    };
    expect(emptyRouteForm().fcgiKeepConn).toBe(false);
    expect(routeFormFromApp(app).fcgiKeepConn).toBe(false);
    expect(routeFormFromApp({ ...app, fcgi_keep_conn: false }).fcgiKeepConn).toBe(false);
    expect(routeFormFromApp({ ...app, fcgi_keep_conn: true }).fcgiKeepConn).toBe(true);
    expect(routeFormFromAgentRoute(route).fcgiKeepConn).toBe(false);
    expect(routeFormFromAgentRoute({ ...route, fcgi_keep_conn: true }).fcgiKeepConn).toBe(true);
    expect(routeFormFromApp(app, { ...route, fcgi_keep_conn: true }).fcgiKeepConn).toBe(true);
  });
});

describe('form → wire', () => {
  test('agent route body round-trips and adds the FastCGI prefix', () => {
    const body = agentRouteBodyFrom(routeFormFromAgentRoute(route));
    expect(body.upstream).toBe('fcgi:unix:/run/php/php-fpm.sock');
    expect(body.listen_host).toBe('0.0.0.0');
    expect(body.listen_port).toBe(8086);
    expect(body.mode).toBe('monitor');
    expect(body.fcgi_doc_root).toBe('/var/www/html');
    expect(body.fcgi_index).toBe('app.php');
    expect(body.proxy_config?.timeouts).toEqual({ connect_ms: 0, upstream_ms: -1, read_ms: 45000, write_ms: 0 });
    expect(body.proxy_config?.req_headers).toEqual({ add: { 'X-A': '1', 'X-B': '2' }, remove: ['X-Powered-By'] });
    expect(body.proxy_config?.host_header).toEqual({ mode: 'custom', value: 'shop.example.com' });
    expect(body.proxy_config?.trust_forwarded).toBe(false);
  });

  test('HTTP routes carry no FastCGI fields and a non-custom host sends no value', () => {
    const form = emptyRouteForm();
    form.name = 'api';
    form.upstreamAddr = 'http://127.0.0.1:3000';
    form.proxy.hostValue = 'stale';
    const body = agentRouteBodyFrom(form);
    expect('fcgi_doc_root' in body).toBe(false);
    expect(body.proxy_config?.host_header).toEqual({ mode: 'preserve', value: '' });
  });

  test('FastCGI bodies carry fcgi_keep_conn, HTTP bodies do not', () => {
    const fcgi = routeFormFromAgentRoute({ ...route, fcgi_keep_conn: true });
    expect(agentRouteBodyFrom(fcgi).fcgi_keep_conn).toBe(true);
    expect(appUpdateBodyFrom(fcgi).fcgi_keep_conn).toBe(true);
    fcgi.fcgiKeepConn = false;
    expect(agentRouteBodyFrom(fcgi).fcgi_keep_conn).toBe(false);
    expect(appUpdateBodyFrom(fcgi).fcgi_keep_conn).toBe(false);

    const http = routeFormFromAgentRoute({ ...route, upstream: 'http://127.0.0.1:3000', fcgi_keep_conn: true });
    expect(agentRouteBodyFrom(http)).not.toHaveProperty('fcgi_keep_conn');
    expect(appUpdateBodyFrom(http)).not.toHaveProperty('fcgi_keep_conn');
  });

  test('app bodies omit empty routing and flag a follow-up update', () => {
    const form = emptyRouteForm();
    form.name = 'draft';
    form.listenPort = null;
    expect(appCreateBodyFrom(form)).toEqual({ name: 'draft' });
    expect(needsAppUpdateAfterCreate(form)).toBe(false);
    form.listenPort = 8080;
    expect(needsAppUpdateAfterCreate(form)).toBe(true);
    const update = appUpdateBodyFrom(form);
    expect(update.listen_port).toBe(8080);
    expect(update.upstream_url).toBeUndefined();
    expect(update.listen_host).toBeUndefined();
  });

  test('header rules skip blank rows and dedupe removals', () => {
    expect(
      headerRulesTo([
        { action: 'set', name: ' X-A ', value: ' 1 ' },
        { action: 'remove', name: 'Server', value: '' },
        { action: 'remove', name: 'Server', value: '' },
        { action: 'set', name: '', value: 'x' },
      ]),
    ).toEqual({ add: { 'X-A': '1' }, remove: ['Server'] });
    expect(headerRulesFrom(undefined)).toEqual([]);
  });

  test('clone is deep for header rules', () => {
    const form = routeFormFromAgentRoute(route);
    const copy = cloneRouteForm(form);
    copy.proxy.reqHeaders[0].name = 'changed';
    expect(form.proxy.reqHeaders[0].name).toBe('X-A');
  });

  test('proxyConfigFrom keeps the unlimited sentinel', () => {
    const form = emptyRouteForm();
    form.proxy.upstreamMs = TIMEOUT_UNLIMITED;
    expect(proxyConfigFrom(form.proxy).timeouts?.upstream_ms).toBe(-1);
  });
});

describe('path prefix', () => {
  const app = (proxy_config: Record<string, unknown>): App => ({ id: 'a', project_id: 'p', name: 'shop', upstream_url: 'http://127.0.0.1:3000', listen_port: 8080, proxy_config } as unknown as App);

  test('is empty by default and read from the saved settings', () => {
    expect(emptyRouteForm().proxy.stripPathPrefix).toBe('');
    expect(proxyFormFrom(undefined).stripPathPrefix).toBe('');
    expect(proxyFormFrom({ strip_path_prefix: '/shop' }).stripPathPrefix).toBe('/shop');
    expect(routeFormFromApp(app({ strip_path_prefix: '/shop' })).proxy.stripPathPrefix).toBe('/shop');
  });

  test('is sent only when set, so a save without one leaves the settings as they were before the feature', () => {
    const form = emptyRouteForm();
    expect('strip_path_prefix' in proxyConfigFrom(form.proxy)).toBe(false);
    form.proxy.stripPathPrefix = '  /shop ';
    expect(proxyConfigFrom(form.proxy).strip_path_prefix).toBe('/shop');
    // Clearing the field sends no key: the save replaces the whole object.
    form.proxy.stripPathPrefix = '';
    expect('strip_path_prefix' in proxyConfigFrom(form.proxy)).toBe(false);
  });

  test('is not carried twice: it is a key of the form, not an unknown one', () => {
    expect(Object.keys(proxyFormFrom({ strip_path_prefix: '/shop', future_key: 1 }).extra)).toEqual(['future_key']);
  });

  test('travels in the body of both writes', () => {
    const form = emptyRouteForm();
    form.name = 'shop';
    form.upstreamAddr = 'http://127.0.0.1:3000';
    form.proxy.stripPathPrefix = '/shop';
    expect(agentRouteBodyFrom(form).proxy_config?.strip_path_prefix).toBe('/shop');
    expect(appUpdateBodyFrom(form).proxy_config?.strip_path_prefix).toBe('/shop');
  });

  test('a prefix that the server refuses is refused under its field, in the advanced settings', () => {
    const form = emptyRouteForm();
    form.name = 'shop';
    form.upstreamAddr = 'http://127.0.0.1:3000';
    for (const bad of ['shop', '/', '/shop/', '/a b', '/a?b', '/a%2f', '/../x', '/ö']) {
      form.proxy.stripPathPrefix = bad;
      const errors = validateRouteForm(form);
      expect({ bad, error: errors['proxy.stripPathPrefix'] }).toEqual({ bad, error: STRIP_PREFIX_MESSAGE });
      expect(hasProxyErrors(errors)).toBe(true);
      expect(routeErrorList(errors)[0]).toEqual({ field: 'proxy.stripPathPrefix', label: 'Remove path prefix', message: STRIP_PREFIX_MESSAGE });
    }
    form.proxy.stripPathPrefix = '/shop/cart';
    expect(validateRouteForm(form)).toEqual({});
    form.proxy.stripPathPrefix = '  ';
    expect(validateRouteForm(form)).toEqual({});
  });

  test('a prefix of 256 characters is the longest', () => {
    expect(checkStripPathPrefix(`/${'a'.repeat(255)}`)).toBeNull();
    expect(checkStripPathPrefix(`/${'a'.repeat(256)}`)).toBe(STRIP_PREFIX_MESSAGE);
  });
});

describe('paths with their own backend', () => {
  const app = (proxy_config: Record<string, unknown>): App => ({ id: 'a', project_id: 'p', name: 'shop', upstream_url: 'http://127.0.0.1:3000', listen_port: 8080, proxy_config } as unknown as App);
  const row = (over: Partial<ReturnType<typeof emptyPathUpstream>> = {}) => ({ ...emptyPathUpstream(), path: '/app', upstreamAddr: 'http://127.0.0.1:8080', ...over });
  const base = () => {
    const form = emptyRouteForm();
    form.name = 'shop';
    form.upstreamAddr = 'http://127.0.0.1:3000';
    return form;
  };

  test('are none by default, and read from the saved settings', () => {
    expect(emptyRouteForm().proxy.pathUpstreams).toEqual([]);
    expect(proxyFormFrom(undefined).pathUpstreams).toEqual([]);
    expect(proxyFormFrom({ path_upstreams: null }).pathUpstreams).toEqual([]);
    const saved = {
      path_upstreams: [
        { path: '/app', upstream_url: 'http://127.0.0.1:8080' },
        { path: '/api', upstream_url: 'unix:/run/api.sock', strip_path: true },
        { path: '/blog', upstream_url: 'fcgi:unix:/run/php/blog.sock', fcgi_doc_root: '/srv/blog', fcgi_index: 'main.php', fcgi_keep_conn: true },
        { path: '/old', upstream_url: 'fcgi://10.0.0.5:9000' },
      ],
    };
    const rows = routeFormFromApp(app(saved)).proxy.pathUpstreams;
    expect(rows).toEqual([
      row({ path: '/app' }),
      row({ path: '/api', upstreamAddr: 'unix:/run/api.sock', stripPath: true }),
      row({ path: '/blog', upstreamType: 'fcgi', upstreamAddr: 'unix:/run/php/blog.sock', fcgiDocRoot: '/srv/blog', fcgiIndex: 'main.php', fcgiKeepConn: true }),
      row({ path: '/old', upstreamType: 'fcgi', upstreamAddr: '10.0.0.5:9000' }),
    ]);
    // What was read is written back as it was, so a save without a change keeps the stored list.
    expect(proxyConfigFrom(proxyFormFrom(saved)).path_upstreams).toEqual(saved.path_upstreams);
  });

  test('the key is sent only when there is a row, so a save without one leaves the settings as they were before the feature', () => {
    const form = emptyRouteForm();
    expect('path_upstreams' in proxyConfigFrom(form.proxy)).toBe(false);
    form.proxy.pathUpstreams = [row()];
    expect(proxyConfigFrom(form.proxy).path_upstreams).toEqual([{ path: '/app', upstream_url: 'http://127.0.0.1:8080' }]);
    // Removing the last row sends no key: the save replaces the whole object.
    form.proxy.pathUpstreams = [];
    expect('path_upstreams' in proxyConfigFrom(form.proxy)).toBe(false);
  });

  test('is a key of the form, not an unknown one that is carried twice', () => {
    expect(Object.keys(proxyFormFrom({ path_upstreams: [{ path: '/app', upstream_url: 'http://x:1' }], future_key: 1 }).extra)).toEqual(['future_key']);
  });

  test('a row writes the address as the stored form: FastCGI is fcgi://host:port or fcgi:unix:/socket', () => {
    expect(storedUpstream({ upstreamType: 'http', upstreamAddr: ' http://127.0.0.1:8080 ' })).toBe('http://127.0.0.1:8080');
    expect(storedUpstream({ upstreamType: 'fcgi', upstreamAddr: '127.0.0.1:9000' })).toBe('fcgi://127.0.0.1:9000');
    expect(storedUpstream({ upstreamType: 'fcgi', upstreamAddr: 'unix:/run/php/blog.sock' })).toBe('fcgi:unix:/run/php/blog.sock');
    expect(storedUpstream({ upstreamType: 'fcgi', upstreamAddr: 'fcgi://host:9000' })).toBe('fcgi://host:9000');
    expect(storedUpstream({ upstreamType: 'fcgi', upstreamAddr: 'fcgi:unix:/run/a.sock' })).toBe('fcgi:unix:/run/a.sock');
  });

  test('the FastCGI settings are sent for a FastCGI row only, and defaults are left out', () => {
    const form = emptyRouteForm();
    form.proxy.pathUpstreams = [
      row({ path: '/a', fcgiDocRoot: '/srv/a', fcgiIndex: 'x.php', fcgiKeepConn: true }),
      row({ path: '/b', upstreamType: 'fcgi', upstreamAddr: 'unix:/run/b.sock', fcgiDocRoot: ' /srv/b ', fcgiIndex: ' ', stripPath: true }),
    ];
    expect(proxyConfigFrom(form.proxy).path_upstreams).toEqual([
      { path: '/a', upstream_url: 'http://127.0.0.1:8080' },
      { path: '/b', upstream_url: 'fcgi:unix:/run/b.sock', strip_path: true, fcgi_doc_root: '/srv/b' },
    ]);
  });

  test('travel in the body of both writes, and clone with the form', () => {
    const form = base();
    form.proxy.pathUpstreams = [row({ stripPath: true })];
    const entry = [{ path: '/app', upstream_url: 'http://127.0.0.1:8080', strip_path: true }];
    expect(agentRouteBodyFrom(form).proxy_config?.path_upstreams).toEqual(entry);
    expect(appUpdateBodyFrom(form).proxy_config?.path_upstreams).toEqual(entry);
    const copy = cloneRouteForm(form);
    copy.proxy.pathUpstreams[0].path = '/other';
    expect(form.proxy.pathUpstreams[0].path).toBe('/app');
  });

  test('a new application with a row is created, then updated, because the create call cannot carry the list', () => {
    const form = emptyRouteForm();
    form.name = 'draft';
    form.listenPort = null;
    expect(needsAppUpdateAfterCreate(form)).toBe(false);
    form.proxy.pathUpstreams = [row()];
    expect(needsAppUpdateAfterCreate(form)).toBe(true);
  });

  test('a host is letters, digits, . - _ or an IPv6 address in brackets, and unix with a colon is a socket path to the agent', () => {
    const verdict = (url: string) => checkPathUpstreamUrl(url);
    for (const url of ['http://unix', 'http://unix/', 'http://my_host-1:80', 'http://[2001:db8::1]:80', 'fcgi://[::ffff:127.0.0.1]:9000']) expect({ url, got: verdict(url) }).toEqual({ url, got: null });
    for (const url of ['http://UNIX:8080', 'https://unix:8080', 'fcgi://unix:9000', 'http://[127.0.0.1]:3000', 'http://{x}:80', 'http://a|b', 'http://50%off', 'http://[::1%25eth0]:80']) {
      expect({ url, got: verdict(url) }).toEqual({ url, got: PATH_UPSTREAM_MESSAGES.url });
    }
    // The host is judged before the port.
    expect(verdict('http://a|b:99999')).toBe(PATH_UPSTREAM_MESSAGES.url);
  });

  test('a list with valid rows is valid, 32 rows are the most', () => {
    const form = base();
    form.proxy.pathUpstreams = [row(), row({ path: '/api', upstreamAddr: 'unix:/run/api.sock' }), row({ path: '/blog', upstreamType: 'fcgi', upstreamAddr: 'unix:/run/php/blog.sock', fcgiDocRoot: '/srv/blog' })];
    expect(validateRouteForm(form)).toEqual({});
    form.proxy.pathUpstreams = Array.from({ length: PATH_UPSTREAMS_MAX }, (_, i) => row({ path: `/p${i}` }));
    expect(validateRouteForm(form)).toEqual({});
    form.proxy.pathUpstreams.push(row({ path: '/more' }));
    expect(validateRouteForm(form)).toEqual({ pathUpstreams: PATH_UPSTREAM_MESSAGES.max });
  });

  test('a refused row is refused under its own field, in order, and the summary lists it', () => {
    const form = base();
    form.proxy.pathUpstreams = [row(), row({ path: '' }), row({ path: '/app' }), row({ path: '/ws', upstreamAddr: 'ws://127.0.0.1:8080' }), row({ path: '/c', upstreamAddr: '' }), row({ path: '/f', upstreamType: 'fcgi', upstreamAddr: 'unix:/run/f.sock', fcgiDocRoot: 'srv', fcgiIndex: '/x' })];
    const errors = validateRouteForm(form);
    expect(errors).toEqual({
      'pathUpstreams.1.path': 'Enter the path, such as /app.',
      'pathUpstreams.2.path': PATH_UPSTREAM_MESSAGES.once,
      'pathUpstreams.3.upstreamAddr': PATH_UPSTREAM_MESSAGES.websocket,
      'pathUpstreams.4.upstreamAddr': 'Enter the address of the backend.',
      'pathUpstreams.5.fcgiDocRoot': PATH_UPSTREAM_MESSAGES.docRoot,
    });
    expect(hasProxyErrors(errors)).toBe(false);
    expect(routeErrorList(errors).map((e) => [e.field, e.label])).toEqual([
      ['pathUpstreams.1.path', 'Backend 2, path'],
      ['pathUpstreams.2.path', 'Backend 3, path'],
      ['pathUpstreams.3.upstreamAddr', 'Backend 4, address'],
      ['pathUpstreams.4.upstreamAddr', 'Backend 5, address'],
      ['pathUpstreams.5.fcgiDocRoot', 'Backend 6, document root'],
    ]);
  });

  test('the answer of the server is shown at the field of its row', () => {
    expect(pathUpstreamsErrorField('path_upstreams[1].upstream_url: Write http:// or https:// for a WebSocket backend. The upgrade works on it.')).toEqual({
      field: 'pathUpstreams.1.upstreamAddr',
      message: PATH_UPSTREAM_MESSAGES.websocket,
    });
    expect(pathUpstreamsErrorField('path_upstreams[0].fcgi_index: x')).toEqual({ field: 'pathUpstreams.0.fcgiIndex', message: 'x' });
    expect(pathUpstreamsErrorField('path_upstreams: Up to 32 paths.')).toEqual({ field: 'pathUpstreams', message: 'Up to 32 paths.' });
    expect(pathUpstreamsErrorField('trusted_proxies[0]: x')).toBeNull();
    expect(pathUpstreamsErrorField(null)).toBeNull();
  });
});

describe('validation', () => {
  function valid() {
    const form = emptyRouteForm();
    form.name = 'checkout';
    form.upstreamAddr = 'http://127.0.0.1:3000';
    return form;
  }

  test('a complete route is valid', () => {
    expect(validateRouteForm(valid())).toEqual({});
  });

  test('required fields and bounds', () => {
    const form = valid();
    form.name = '';
    form.upstreamAddr = '';
    form.listenPort = 70000;
    form.listenHost = 'api.example.com';
    const errors = validateRouteForm(form);
    expect(Object.keys(errors).sort()).toEqual(['listenHost', 'listenPort', 'name', 'upstreamAddr']);
    expect(routeErrorList(errors).map((e) => e.field)).toEqual(['name', 'upstreamAddr', 'listenHost', 'listenPort']);
  });

  test('drafts may omit upstream and port', () => {
    const form = valid();
    form.upstreamAddr = '';
    form.listenPort = null;
    expect(validateRouteForm(form, { requireRouting: false })).toEqual({});
    expect(validateRouteForm(form).listenPort).toBeTruthy();
  });

  test('IPv6 listen addresses are accepted', () => {
    const form = valid();
    form.listenHost = '::';
    expect(validateRouteForm(form).listenHost).toBeUndefined();
    expect(listenLabel('::', 8080)).toBe('[::]:8080');
    expect(listenLabel('', 8080)).toBe('0.0.0.0:8080');
  });

  test('upstream syntax per type', () => {
    expect(validateHttpUpstream('http://127.0.0.1:3000')).toBeNull();
    expect(validateHttpUpstream('unix:/run/app.sock')).toBeNull();
    expect(validateHttpUpstream('ftp://x')).toBeTruthy();
    expect(validateHttpUpstream('127.0.0.1:3000')).toBeTruthy();
    expect(validateHttpUpstream('http://user:pw@host')).toBeTruthy();
    expect(validateFcgiUpstream('127.0.0.1:9000')).toBeNull();
    expect(validateFcgiUpstream('unix:/run/php/php-fpm.sock')).toBeNull();
    expect(validateFcgiUpstream('php-fpm')).toBeTruthy();
    expect(validateFcgiUpstream('127.0.0.1:99999')).toBeTruthy();
  });

  test('FastCGI needs an absolute document root', () => {
    const form = valid();
    form.upstreamType = 'fcgi';
    form.upstreamAddr = '127.0.0.1:9000';
    expect(validateRouteForm(form).fcgiDocRoot).toBeTruthy();
    form.fcgiDocRoot = 'var/www';
    expect(validateRouteForm(form).fcgiDocRoot).toContain('absolute');
    form.fcgiDocRoot = '/var/www';
    expect(validateRouteForm(form)).toEqual({});
  });

  test('an unassigned FastCGI app keeps its unknown document root', () => {
    // GET …/apps/:appId has no FastCGI fields: an empty root is "unchanged",
    // never an empty value that overwrites the stored one.
    const form = valid();
    form.upstreamType = 'fcgi';
    form.upstreamAddr = 'unix:/run/php/php-fpm.sock';
    form.fcgiDocRoot = '';
    expect(validateRouteForm(form, { requireRouting: false }).fcgiDocRoot).toBeUndefined();
    const body = appUpdateBodyFrom(form);
    expect(body.fcgi_doc_root).toBeUndefined();
    expect(body.fcgi_index).toBeUndefined();
    expect(body.upstream_url).toBe('fcgi:unix:/run/php/php-fpm.sock');
    form.fcgiDocRoot = '/srv/www';
    expect(appUpdateBodyFrom(form)).toMatchObject({ fcgi_doc_root: '/srv/www', fcgi_index: 'index.php' });
  });

  test('proxy bounds mirror ProxyConfig.Validate', () => {
    const form = valid();
    form.proxy.readBuf = 512;
    form.proxy.maxBodyBytes = 2 * 1024 * 1024 * 1024;
    form.proxy.upstreamMs = 700_000;
    form.proxy.connectMs = TIMEOUT_UNLIMITED;
    form.proxy.maxConns = 0;
    form.proxy.hostMode = 'custom';
    const errors = validateRouteForm(form);
    expect(Object.keys(errors).sort()).toEqual([
      'proxy.hostValue',
      'proxy.maxBodyBytes',
      'proxy.maxConns',
      'proxy.readBuf',
      'proxy.upstreamMs',
    ]);
    expect(hasProxyErrors(errors)).toBe(true);
  });

  test('header rules: names, Host, CR/LF, duplicates and count', () => {
    expect(validateHeaderRules([{ action: 'set', name: 'X-Ok', value: '1' }])).toBeNull();
    expect(validateHeaderRules([{ action: 'set', name: 'X Bad', value: '1' }])).toContain('not a valid header name');
    expect(validateHeaderRules([{ action: 'set', name: 'Host', value: 'x' }])).toContain('Host');
    expect(validateHeaderRules([{ action: 'set', name: 'X-A', value: 'a\r\nb' }])).toContain('line breaks');
    expect(validateHeaderRules([{ action: 'set', name: 'X-A', value: '1' }, { action: 'set', name: 'x-a', value: '2' }])).toContain('twice');
    expect(validateHeaderRules([{ action: 'set', name: '', value: 'v' }])).toContain('header name');
    const many = Array.from({ length: 33 }, (_, i) => ({ action: 'remove' as const, name: `X-${i}`, value: '' }));
    expect(validateHeaderRules(many)).toContain('At most 32');
    expect(validateHeaderRules([{ action: 'set', name: 'X-Big', value: 'v'.repeat(9000) }])).toContain('too large');
  });
});

describe('Keep large uploads in memory', () => {
  const sent = (stored: object, keep?: boolean) => {
    const form = emptyRouteForm();
    form.proxy = proxyFormFrom(stored);
    if (keep !== undefined) form.proxy.keepUploadsInMemory = keep;
    return proxyConfigFrom(form.proxy);
  };

  test('turning it on sends false, and turning the files on again sends true', () => {
    expect(sent({}, true).body_spool).toBe(false);
    expect(sent({ body_spool: false }, false).body_spool).toBe(true);
  });

  test('a stored value is written back and an app without one gains none', () => {
    expect(sent({ body_spool: false }).body_spool).toBe(false);
    expect(sent({ body_spool: true }).body_spool).toBe(true);
    for (const stored of [{}, { body_spool: null }]) expect('body_spool' in sent(stored)).toBe(false);
    expect('body_spool' in proxyConfigFrom(emptyRouteForm().proxy)).toBe(false);
  });

  test('a new application with it on gets the follow-up save that carries it', () => {
    const form = emptyRouteForm();
    form.listenPort = null;
    form.proxy.keepUploadsInMemory = true;
    expect(needsAppUpdateAfterCreate(form)).toBe(true);
    expect(agentRouteBodyFrom(form).proxy_config.body_spool).toBe(false);
  });

  test('the line about the agent: older, never connected, and nothing when it obeys or is not known', () => {
    expect(bodySpoolLine(false)).toMatchObject({ tone: 'warning' });
    expect(bodySpoolLine(false)?.text).toContain('until the agent is upgraded');
    expect(bodySpoolLine(null)?.text).toContain('has not reported yet');
    expect(bodySpoolLine(true)).toBeNull();
    expect(bodySpoolLine(undefined)).toBeNull();
  });
});

describe('Read JA4 and JA3 headers from any client', () => {
  const sent = (stored: object) => {
    const form = emptyRouteForm();
    form.proxy = proxyFormFrom(stored);
    return proxyConfigFrom(form.proxy).fingerprint_headers_any_peer;
  };

  test('a stored application without the key has it on, and keeps it', () => {
    for (const stored of [{}, { fingerprint_headers_any_peer: null }, { fingerprint_headers_any_peer: true }]) expect(sent(stored)).toBe(true);
    expect(sent({ fingerprint_headers_any_peer: false })).toBe(false);
  });

  test('a new application sends it off, and turning it on gets the follow-up save', () => {
    expect(proxyConfigFrom(emptyRouteForm().proxy).fingerprint_headers_any_peer).toBe(false);
    const form = emptyRouteForm();
    form.listenPort = null;
    expect(needsAppUpdateAfterCreate(form)).toBe(false);
    form.proxy.fingerprintAnyPeer = true;
    expect(needsAppUpdateAfterCreate(form)).toBe(true);
    expect(agentRouteBodyFrom(form).proxy_config.fingerprint_headers_any_peer).toBe(true);
  });

  test('the line about the agent: older, never connected, and nothing when it obeys or is not known', () => {
    expect(fingerprintHeadersLine(false)).toMatchObject({ tone: 'warning' });
    expect(fingerprintHeadersLine(false)?.text).toContain('until it is upgraded');
    expect(fingerprintHeadersLine(null)?.text).toContain('has not reported yet');
    expect(fingerprintHeadersLine(true)).toBeNull();
    expect(fingerprintHeadersLine(undefined)).toBeNull();
  });
});

describe('Check the address of search engines', () => {
  const sent = (stored: object) => {
    const form = emptyRouteForm();
    form.proxy = proxyFormFrom(stored);
    return proxyConfigFrom(form.proxy).verify_crawler_addresses;
  };

  test('a stored application without the key has it off, and keeps it', () => {
    for (const stored of [{}, { verify_crawler_addresses: null }, { verify_crawler_addresses: false }]) expect(sent(stored)).toBe(false);
    expect(sent({ verify_crawler_addresses: true })).toBe(true);
  });

  test('a new application sends it on, and turning it off gets the follow-up save', () => {
    expect(proxyConfigFrom(emptyRouteForm().proxy).verify_crawler_addresses).toBe(true);
    const form = emptyRouteForm();
    form.listenPort = null;
    expect(needsAppUpdateAfterCreate(form)).toBe(false);
    form.proxy.verifyCrawlers = false;
    expect(needsAppUpdateAfterCreate(form)).toBe(true);
    expect(agentRouteBodyFrom(form).proxy_config.verify_crawler_addresses).toBe(false);
  });

  test('the line about the agent: older, never connected, and nothing when it obeys or is not known', () => {
    expect(crawlerAddressesLine(false)).toMatchObject({ tone: 'warning' });
    expect(crawlerAddressesLine(false)?.text).toContain('until it is upgraded');
    expect(crawlerAddressesLine(null)?.text).toContain('has not reported yet');
    expect(crawlerAddressesLine(true)).toBeNull();
    expect(crawlerAddressesLine(undefined)).toBeNull();
  });
});

describe('block page details', () => {
  test('an application without the key shows them and keeps showing them', () => {
    expect(proxyFormFrom({}).showBlockDetails).toBe(true);
    expect(proxyConfigFrom(proxyFormFrom({})).block_details).toBe(true);
  });

  test('a new application starts without them, and the choice is sent', () => {
    expect(defaultProxyForm().showBlockDetails).toBe(false);
    expect(proxyConfigFrom(proxyFormFrom({ block_details: false })).block_details).toBe(false);
  });

  test('turning them on for a new application needs the follow-up write', () => {
    const form = emptyRouteForm();
    form.proxy.showBlockDetails = true;
    expect(needsAppUpdateAfterCreate(form)).toBe(true);
  });
});
