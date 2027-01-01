// The FastCGI keep-alive switch as the routing form renders it, on the server without a DOM. The warning must give a
// minimum PHP release for each series, so an operator on 8.3.20 cannot read "newer than 8.2.36" as safe.
import './support/runes';
import './support/ssr';
import { describe, expect, test } from 'bun:test';
import { cloudflareHint, emptyPathUpstream, emptyRouteForm, proxyFormFrom } from '../src/lib/components/apps/route-model';
import { renderComponent } from './support/ssr';

// The UI barrel pulls in PageHeader, which reads `dev` from SvelteKit.
Bun.plugin({
  name: 'app-environment-stub',
  setup(build) {
    build.module('$app/env', () => ({ loader: 'object', exports: { dev: false, browser: false, building: false, version: 'test' } }));
  },
});

const { default: AppRouteForm } = await import('../src/lib/components/apps/AppRouteForm.svelte');

async function render(upstreamType: 'fcgi' | 'http', fcgiKeepConn = false): Promise<string> {
  const initial = { ...emptyRouteForm(), upstreamType, fcgiKeepConn };
  return renderComponent(AppRouteForm, { initial, onsubmit: async () => null } as never);
}

describe('FastCGI keep-alive switch', () => {
  test('names the minimum PHP release of each series and the agents that ignore it', async () => {
    const html = await render('fcgi');
    expect(html).toContain('Keep FastCGI connections open between requests');
    expect(html).toContain('at least 8.2.36, 8.3.37, 8.4.28 or 8.5.13 for its 8.2, 8.3, 8.4 or 8.5 series');
    expect(html).toContain('8.1 and older are not fixed');
    expect(html).not.toContain('or newer');
    expect(html).toContain('Agents released before this option ignore it and keep connections open.');
  });

  test('shows the stored state', async () => {
    const tag = (html: string) => /Keep FastCGI connections open between requests<\/label>[\s\S]*?(<button[^>]*role="switch"[^>]*>)/.exec(html)?.[1] ?? '';
    expect(tag(await render('fcgi', false))).toContain('aria-checked="false"');
    expect(tag(await render('fcgi', true))).toContain('aria-checked="true"');
  });

  test('the type is called FastCGI, and the index hint says a folder with its own index file runs it', async () => {
    const html = await render('fcgi');
    expect(html).toMatch(/value="fcgi"[^>]*>\s*FastCGI\s*<\/label>/);
    expect(html).not.toContain('FastCGI (PHP-FPM)');
    expect(html).toContain('A folder that has its own index file runs that file, for example /wp-admin/, when the agent can read the document root.');
    expect(html).not.toMatch(/for PHP/i);
  });

  test('is not offered for an HTTP upstream', async () => {
    expect(await render('http')).not.toContain('Keep FastCGI connections');
  });
});

describe('Trusted proxies, Cloudflare preset', () => {
  const props = (over: object = {}) => ({ initial: emptyRouteForm(), onsubmit: async () => null, ...over }) as never;

  test('is offered beside the list with its hint, and no dialog is open', async () => {
    const html = await renderComponent(AppRouteForm, props());
    expect(html.indexOf('Trusted proxies')).toBeGreaterThan(-1);
    expect(html.indexOf("Use Cloudflare's addresses")).toBeGreaterThan(html.indexOf('Trusted proxies'));
    expect(html).toContain(cloudflareHint());
    expect(html).not.toContain('Replace the trusted proxies?');
  });

  test('cannot be used on a read-only form', async () => {
    const html = await renderComponent(AppRouteForm, props({ disabled: true }));
    const open = html.search(/<fieldset[^>]*route-fieldset[^>]*disabled/);
    expect(open).toBeGreaterThan(-1);
    // Between that fieldset and the button every nested fieldset is closed again, so the button is still inside it.
    const before = html.slice(open, html.indexOf("Use Cloudflare's addresses"));
    expect(before.match(/<fieldset[\s>]/g)?.length).toBe((before.match(/<\/fieldset>/g)?.length ?? 0) + 1);
  });
});

describe('Backends by path', () => {
  const withRows = (rows: Partial<ReturnType<typeof emptyPathUpstream>>[], props: object = {}) => {
    const initial = emptyRouteForm();
    initial.proxy.pathUpstreams = rows.map((r) => ({ ...emptyPathUpstream(), ...r }));
    return renderComponent(AppRouteForm, { initial, onsubmit: async () => null, ...props } as never);
  };

  test('is offered with no row, its help in plain words, and examples from more than one kind of backend', async () => {
    const html = await withRows([]);
    expect(html).toContain('Backends by path');
    expect(html).toContain('No paths. Every request goes to the upstream above.');
    expect(html).toContain('Add a backend by path');
    expect(html).toContain('0 / 32');
    expect(html).toContain('the longest one wins');
    expect(html).toContain('WAFio still inspects the request first');
    expect(html).toContain('WebSocket works on a backend of the type HTTP or unix socket, also when the upstream above is FastCGI.');
    expect(html).toContain('The backend gets the full path');
    expect(html).toContain('unless you turn on Remove the path before forwarding');
    for (const example of ['http://127.0.0.1:8080', 'unix:/run/api.sock', 'unix:/run/php/blog.sock']) expect(html).toContain(example);
    expect(html).not.toMatch(/for PHP/i);
    expect(html).not.toContain('FastCGI (PHP-FPM)');
    expect(html).not.toContain('Keep FastCGI connections');
  });

  test('a row has its labels, and an HTTP row has no FastCGI fields', async () => {
    const html = await withRows([{ path: '/app', upstreamAddr: 'http://127.0.0.1:8080' }]);
    expect(html).toContain('Backend 1: /app');
    for (const label of ['Path', 'Backend address', 'Backend type', 'Remove the path before forwarding']) expect(html).toContain(label);
    expect(html).toContain('value="/app"');
    expect(html).toContain('value="http://127.0.0.1:8080"');
    expect(html).toContain('aria-label="Remove backend 1, /app"');
    expect(html).toContain('1 / 32');
    expect(html).not.toContain('Index file');
    expect(html).not.toContain('Keep FastCGI connections');
  });

  test('a FastCGI row has the document root, the index and the keep-open switch', async () => {
    const html = await withRows([{ path: '/blog', upstreamType: 'fcgi', upstreamAddr: 'unix:/run/php/blog.sock', fcgiDocRoot: '/srv/blog', fcgiIndex: 'main.php' }]);
    expect(html).toContain('FastCGI address');
    expect(html).toContain('runs that file, for example /wp-admin/, when the agent can read the document root');
    expect(html).toContain('value="/srv/blog"');
    expect(html).toContain('value="main.php"');
    expect(html).toContain('Keep FastCGI connections open between requests');
  });

  test('is visible without opening the proxy settings', async () => {
    const html = await withRows([]);
    const details = html.indexOf('<details');
    expect(details).toBeGreaterThan(-1);
    expect(html.indexOf('Backends by path')).toBeLessThan(details);
  });

  test('shows a saved row as it was stored, one list for a FastCGI main backend too', async () => {
    const initial = { ...emptyRouteForm(), upstreamType: 'fcgi' as const, upstreamAddr: 'unix:/run/php/main.sock', fcgiDocRoot: '/srv/main' };
    initial.proxy = { ...initial.proxy, pathUpstreams: [{ ...emptyPathUpstream(), path: '/ws', upstreamAddr: 'http://127.0.0.1:8080' }] };
    const html = await renderComponent(AppRouteForm, { initial, onsubmit: async () => null } as never);
    expect(html).toContain('Backend 1: /ws');
    expect(html).toContain('value="/ws"');
  });
});

describe('Keep large uploads in memory', () => {
  const draw = (stored: object, props: object = {}) => {
    const initial = { ...emptyRouteForm(), proxy: proxyFormFrom(stored) };
    return renderComponent(AppRouteForm, { initial, onsubmit: async () => null, ...props } as never);
  };
  const tag = (html: string) => /Keep large uploads in memory<\/label>[\s\S]*?(<button[^>]*role="switch"[^>]*>)/.exec(html)?.[1] ?? '';

  test('shows the stored value and states the trade', async () => {
    expect(tag(await draw({}))).toContain('aria-checked="false"');
    expect(tag(await draw({ body_spool: false }))).toContain('aria-checked="true"');
    expect(await draw({})).toContain('share 64 MiB of memory, and one that finds no room within 20 seconds gets 503');
  });

  test('says when the agent is older or has not reported, and nothing otherwise', async () => {
    expect(await draw({}, { bodySpool: false })).toContain('until the agent is upgraded');
    expect(await draw({}, { bodySpool: null })).toContain('has not reported yet whether it writes long uploads');
    for (const bodySpool of [true, undefined]) expect(await draw({}, { bodySpool })).not.toContain('WAF agent of this application');
  });
});

describe('Read JA4 and JA3 headers from any client', () => {
  const draw = (stored: object, props: object = {}) => {
    const initial = { ...emptyRouteForm(), proxy: proxyFormFrom(stored) };
    return renderComponent(AppRouteForm, { initial, onsubmit: async () => null, ...props } as never);
  };
  const tag = (html: string) => /Read JA4 and JA3 headers from any client<\/label>[\s\S]*?(<button[^>]*role="switch"[^>]*>)/.exec(html)?.[1] ?? '';

  const advice = 'a client can name its own fingerprint and pass the JA4 and JA3 lists';

  test('stands after the trusted proxies, shows the stored value and names every header', async () => {
    const html = await draw({});
    expect(html.indexOf('Read JA4 and JA3 headers from any client')).toBeGreaterThan(html.indexOf('Trusted proxies'));
    expect(tag(html)).toContain('aria-checked="true"');
    expect(tag(await draw({ fingerprint_headers_any_peer: false }))).toContain('aria-checked="false"');
    for (const header of ['CF-JA4-Hash', 'CF-JA4', 'X-JA4', 'X-JA4-Fingerprint', 'JA4', 'CF-JA3-Hash', 'X-JA3', 'X-JA3-Fingerprint', 'JA3']) {
      expect(html).toContain(header);
    }
    expect(html).toContain('A proxy that sets only X-Real-IP passes on the client');
  });

  test('decides with forwarded headers trusted too, and advises turning it off while it is on', async () => {
    for (const trust_forwarded of [true, false]) {
      const on = await draw({ trust_forwarded });
      expect(tag(on)).not.toContain('disabled');
      expect(on).toContain(advice);
      expect(await draw({ trust_forwarded, fingerprint_headers_any_peer: false })).not.toContain(advice);
    }
  });

  test('says when the agent is older, while the switch is off', async () => {
    const older = 'reads these headers from any client until it is upgraded';
    for (const trust_forwarded of [true, false]) {
      expect(await draw({ trust_forwarded, fingerprint_headers_any_peer: false }, { fingerprintHeaders: false })).toContain(older);
      expect(await draw({ trust_forwarded }, { fingerprintHeaders: false })).not.toContain(older);
    }
  });
});

describe('Check the address of search engines', () => {
  const draw = (stored: object, props: object = {}) => {
    const initial = { ...emptyRouteForm(), proxy: proxyFormFrom(stored) };
    return renderComponent(AppRouteForm, { initial, onsubmit: async () => null, ...props } as never);
  };
  const tag = (html: string) => /Check the address of search engines<\/label>[\s\S]*?(<button[^>]*role="switch"[^>]*>)/.exec(html)?.[1] ?? '';

  test('shows the stored value, whatever the proxy trust, and names the CDN case', async () => {
    const html = await draw({});
    expect(tag(html)).toContain('aria-checked="false"');
    for (const trust_forwarded of [true, false]) {
      const on = tag(await draw({ verify_crawler_addresses: true, trust_forwarded }));
      expect(on).toContain('aria-checked="true"');
      expect(on).not.toContain('disabled');
    }
    expect(html).toContain('Each host name is checked on its own, once the application has had that crawler');
    expect(html).toContain('with that host name in the last 7 days. Until then it passes by name on that host name.');
    expect(html).toContain('turn on Trust X-Forwarded-For and X-Real-IP and list the proxy, so that the check sees');
    expect(html).toContain("A proxy that is not listed has to pass on the visitor's Host");
    expect(html).toContain('List a new proxy or CDN before you move the application behind it.');
    // The section is closed at first, so its summary names the switches.
    expect(html).toContain('JA4 and JA3 headers, search engine address check');
  });

  test('a new application starts with it on', async () => {
    const html = await renderComponent(AppRouteForm, { initial: emptyRouteForm(), onsubmit: async () => null } as never);
    expect(tag(html)).toContain('aria-checked="true"');
  });

  test('says when the agent is older, while the switch is on', async () => {
    const older = 'lets search engines through by their User-Agent until it is upgraded';
    expect(await draw({ verify_crawler_addresses: true }, { crawlerAddresses: false })).toContain(older);
    expect(await draw({}, { crawlerAddresses: false })).not.toContain(older);
  });
});

