// Snapshots of the policy draft model and of the path rule and route form validators over
// busy documents, so a change of structure there shows as a change of output.
import { describe, expect, test } from 'bun:test';
import { fullRules, goDefaultRules, v1DefaultRules, v1Rules } from './support/waf-policy-fixtures';
import {
  SENSITIVITY_ENGINES,
  draftFromRules,
  newPathRule,
  pathRuleFromRaw,
  pathRuleToJson,
  rulesFromDraft,
  type Json,
  type PathRuleDraft,
  type PolicyDraft,
} from '../src/lib/components/waf-policy/model';
import { validatePathRule, validatePolicy } from '../src/lib/components/waf-policy/validate';
import {
  defaultProxyForm,
  emptyPathUpstream,
  emptyRouteForm,
  routeErrorList,
  validateRouteForm,
  type RouteForm,
} from '../src/lib/components/apps/route-model';

const clone = <T>(value: T): T => structuredClone(value);

const documents: [string, () => Json][] = [
  ['go defaults', goDefaultRules],
  ['v1 defaults', v1DefaultRules],
  ['full', fullRules],
  ['v1', v1Rules],
  ['empty', () => ({})],
];

/** A draft with every group moved off its default. */
function busy(draft: PolicyDraft): PolicyDraft {
  const d = clone(draft);
  d.engines = { inspectionOff: true, scanAllHeaders: false, recordWeakDetections: false, refusePastLimit: true };
  Object.keys(d.semantic).forEach((key, index) => {
    const s = d.semantic[key as keyof PolicyDraft['semantic']];
    s.enabled = index % 3 !== 0;
    if (s.block !== null) s.block = 40 + index;
    if (s.soft !== null) s.soft = 20 + index;
    if (index % 4 === 0) s.action = 'log';
    else if (index % 4 === 1) s.action = 'block';
    else delete s.action;
  });
  d.geo = { allowIps: '10.0.0.0/8, 192.0.2.1', blockIps: '203.0.113.0/24\n198.51.100.9', allowCountries: 'id, sg', blockCountries: ' ru ', blockUnknownCountry: true };
  d.blockPolicy = { enabled: false, afterN: 5, countWindowSec: 0, durationSec: 120, keyFields: 'remote_addr, header:X-Id', target: 'kernel' };
  d.flood = { enabled: true, maxRequests: 55, windowSec: 20, keyFields: 'remote_addr', allowIps: '192.0.2.50', maxPerAddress: 4000 };
  d.bodyLimit = 5 * 1024 * 1024;
  d.bot = {
    mode: 'score', baseScore: 90, scoreThreshold: 200, emptyUA: true, headerChecks: false, clientHints: false,
    browserImpersonation: false, blockAICrawlers: true, uaBlocklist: 'curl\nwget', uaAllowlist: 'Googlebot',
    ja4Blocklist: 'T13D1516H2_AAA', ja4Allowlist: 'T13D1516H2_BBB', ja3Blocklist: 'ABCDEF0123', ja3Allowlist: 'FEDCBA3210',
    goodBots: [{
      raw: null, id: 'monitor', name: 'Monitor', known: '', userAgent: 'MonitorProbe', cidrs: '192.0.2.7\n198.51.100.0/24', headerName: '', headerSha256: '',
      skip: ['score', 'rate_limits'], skipPageLimits: false,
    }],
  };
  d.challenge = {
    enabled: true, type: 'adaptive', siteKey: ' site ', secretKey: ' ', cookieTTL: 900, trigger: 'on_bot_detect', simulation: true,
    ipRepEnabled: true, ipRepLevel1Block: false, ipRepLevel2Block: true, allowLocalIPs: false, pageStatus: 403, goodBotAllowlist: 'googlebot\nbingbot',
  };
  d.responses = {
    jsChallengeHtml: '<p>js</p>', clickPuzzleHtml: '', ipRepHtml: '<p>ip</p>', ipRepJson: '{"ip":1}', ipRepXml: '',
    wafBlockHtml: '<p>waf</p>', wafBlockJson: '{"waf":1}', wafBlockXml: '<waf/>', policyBlockHtml: '', policyBlockJson: '{"p":1}', policyBlockXml: '',
    geoBlockHtml: '<p>geo</p>', geoBlockJson: '', geoBlockXml: '<geo/>',
    formats: { waf: 'json', policy: 'xml', geo: 'html', ipRep: 'json' },
  };
  d.contentScan = {
    enabled: true, mode: 'log', onIncomplete: 'block', maxBytes: 1000, multipart: false, rawBody: true,
    blocklist: `${'A'.repeat(64)}\n# note\n${'b'.repeat(64)}`, allowlist: 'c'.repeat(64),
  };
  d.websocket = {
    enabled: false, originCheck: true, origins: 'https://a.example.test\nhttps://b.example.test', maxTextBytes: 10, maxBinaryBytes: 20,
    maxMessagesPerMin: 30, maxConnections: 40, scanServerFrames: true, scanBinaryHashes: true,
  };
  d.siem = { enabled: true, webhookUrl: ' https://siem.example.test/hook ' };
  d.ssrf = { list: 'a.example\n# comment\n.b.example', path: ' /etc/ssrf.txt ' };
  const full = newPathRule();
  Object.assign(full, {
    path: ' /admin ', match: 'exact', caseInsensitive: true, active: false, inspectionOff: true, comment: ' admin area ',
    semanticOverride: {
      sql: { disabled: false, block: 70, soft: 30, action: 'log' },
      xss: { disabled: true, block: 10, soft: 5 },
      open_redirect: { disabled: true, block: null, soft: null },
      anomaly: { disabled: false, block: null, soft: null, action: 'log' },
    },
    ipRules: { mode: 'blocklist', ips: '192.0.2.1, 192.0.2.2' },
    block: { status: 451, message: ' gone ' },
    rateLimit: { maxRequests: 5, windowSec: 10 },
    bodySizeLimit: 2048,
    loginProtection: { enabled: true, maxAttempts: 4, windowSec: 120, lockoutSec: 600, byIp: false, byUserAgent: true, identifierField: ' user ', methods: ['POST'] },
    fieldRules: [
      { field: ' card ', source: 'body.json', action: 'encrypt_aes', aesKey: ` ${'a'.repeat(64)} `, methods: ['POST', 'PUT'] },
      { field: 'pw', source: 'form', action: 'mask', aesKey: '', methods: [] },
    ],
    responseDecryptAes: ` ${'b'.repeat(64)} `,
    responseFieldRules: [{ field: ' data ', aesKey: ` ${'c'.repeat(64)} ` }],
    tuning: { effect: { skip_semantic: ['sql', '*'], logOnly: true }, storedParts: [] },
  } satisfies Partial<PathRuleDraft>);
  const regex = newPathRule();
  Object.assign(regex, { path: '^/api/v[0-9]+', match: 'regex', tuning: { effect: { skip_semantic: ['xss'], logOnly: false }, storedParts: [] } });
  d.pathRules = [...d.pathRules, full, regex, newPathRule()];
  return d;
}

describe('policy draft model', () => {
  for (const [name, make] of documents) {
    test(`draft from the ${name} document`, () => {
      expect(draftFromRules(make())).toMatchSnapshot();
    });

    test(`saving the ${name} document untouched`, () => {
      const rules = make();
      const draft = draftFromRules(rules);
      expect(rulesFromDraft(draft, rules, { includeWebSocket: true })).toMatchSnapshot();
      expect(rulesFromDraft(draft, rules)).toMatchSnapshot();
      expect(rulesFromDraft(draft, null)).toMatchSnapshot();
    });

    test(`saving a busy draft over the ${name} document`, () => {
      const rules = make();
      const draft = busy(draftFromRules(rules));
      expect(rulesFromDraft(draft, rules, { includeWebSocket: true })).toMatchSnapshot();
      expect(rulesFromDraft(draft, rules)).toMatchSnapshot();
      expect(rulesFromDraft(draft, null, { includeWebSocket: true })).toMatchSnapshot();
    });
  }

  test('a busy draft after one save and reload saves the same document again', () => {
    const rules = fullRules();
    const first = JSON.parse(JSON.stringify(rulesFromDraft(busy(draftFromRules(rules)), rules, { includeWebSocket: true })));
    const second = JSON.parse(JSON.stringify(rulesFromDraft(draftFromRules(first), first, { includeWebSocket: true })));
    expect(second).toEqual(first);
  });

  test('path rules of the full document round-trip through their raw form', () => {
    const rules = fullRules();
    const raws = (rules.path_exceptions as Json[]) ?? [];
    expect(raws.length).toBeGreaterThan(0);
    for (const raw of raws) {
      const rule = pathRuleFromRaw(raw);
      expect(pathRuleToJson(rule)).toMatchSnapshot();
    }
  });
});

function invalidDraft(): PolicyDraft {
  const d = draftFromRules(goDefaultRules());
  SENSITIVITY_ENGINES.forEach((meta, index) => {
    const s = d.semantic[meta.key];
    if (index % 3 === 0) s.block = -5;
    else if (index % 3 === 1) {
      s.enabled = true;
      s.block = 10;
      s.soft = 50;
    } else s.soft = 'x' as unknown as number;
  });
  d.geo = { allowIps: '1.2.3.4\nnot-an-ip', blockIps: 'bad', allowCountries: 'ID, XX, USA', blockCountries: 'zz', blockUnknownCountry: false };
  d.ssrf.list = 'ok.example\nhas space here';
  d.blockPolicy = { enabled: true, afterN: 0, countWindowSec: 0, durationSec: 999_999_999, keyFields: 'remote_addr, bogus', target: 'weird' };
  d.flood = { enabled: true, maxRequests: 0, windowSec: 100_000, keyFields: 'header:bad key', allowIps: 'zzz', maxPerAddress: null };
  d.bot.baseScore = 1000;
  d.bot.mode = 'score';
  d.bot.scoreThreshold = 0;
  d.bot.uaBlocklist = 'ok\nbad(';
  d.bot.uaAllowlist = 'x[';
  d.challenge = { ...d.challenge, enabled: true, type: 'turnstile', siteKey: '', secretKey: ' ', cookieTTL: 5 };
  d.bodyLimit = 0;
  d.contentScan = { ...d.contentScan, enabled: true, maxBytes: -1, blocklist: 'zz', allowlist: `abc\n${'a'.repeat(64)}` };
  d.websocket = { ...d.websocket, enabled: true, originCheck: true, origins: 'not an origin', maxTextBytes: -1, maxBinaryBytes: 1.5 };
  d.siem = { enabled: true, webhookUrl: '' };
  const bad = newPathRule();
  bad.path = '';
  d.pathRules = [bad, ...Array.from({ length: 50 }, () => newPathRule())];
  return d;
}

describe('policy validation', () => {
  test('a draft that is wrong everywhere', () => {
    const countryCodes = new Set(['ID', 'US']);
    expect(validatePolicy(invalidDraft(), { countryCodes, includeWebSocket: true })).toMatchSnapshot();
    expect(validatePolicy(invalidDraft(), { countryCodes })).toMatchSnapshot();
  });

  test('a draft with a webhook URL that is not http or https', () => {
    const d = draftFromRules(goDefaultRules());
    d.siem = { enabled: false, webhookUrl: 'ftp://example.test/hook' };
    d.blockPolicy.target = 'kernel';
    d.challenge = { ...d.challenge, enabled: true, type: 'hcaptcha', siteKey: 'k', secretKey: '' };
    expect(validatePolicy(d)).toMatchSnapshot();
  });

  const aes = 'a'.repeat(64);
  const rules: [string, (r: PathRuleDraft) => void][] = [
    ['empty path', (r) => { r.path = ''; }],
    ['long path', (r) => { r.path = `/${'x'.repeat(500)}`; }],
    ['prefix without slash', (r) => { r.path = 'admin'; }],
    ['regex without slash', (r) => { r.path = '^admin'; r.match = 'regex'; }],
    ['bad regex', (r) => { r.path = '(['; r.match = 'regex'; }],
    ['long comment', (r) => { r.path = '/a'; r.comment = 'c'.repeat(201); }],
    ['unknown engine to skip', (r) => { r.path = '/a'; r.tuning.effect.skip_semantic = ['bogus', 'sql', '*']; }],
    ['overrides', (r) => {
      r.path = '/a';
      r.semanticOverride = {
        sql: { disabled: false, block: 200, soft: -1 },
        xss: { disabled: false, block: 10, soft: 60 },
        cmd: { disabled: true, block: 10, soft: 60 },
        open_redirect: { disabled: false, block: 500, soft: 500 },
      };
    }],
    ['allowlist without ips', (r) => { r.path = '/a'; r.ipRules = { mode: 'allowlist', ips: '' }; }],
    ['bad ips', (r) => { r.path = '/a'; r.ipRules = { mode: 'blocklist', ips: '1.2.3.4, nope' }; }],
    ['block', (r) => { r.path = '/a'; r.block = { status: 200, message: 'm'.repeat(201) }; }],
    ['rate limit', (r) => { r.path = '/a'; r.rateLimit = { maxRequests: 0, windowSec: 86401 }; }],
    ['body size', (r) => { r.path = '/a'; r.bodySizeLimit = -1; }],
    ['body size fraction', (r) => { r.path = '/a'; r.bodySizeLimit = 1.5; }],
    ['login', (r) => {
      r.path = '/a';
      r.loginProtection = { enabled: true, maxAttempts: 0, windowSec: 700_000, lockoutSec: -1, byIp: false, byUserAgent: false, identifierField: ' ', methods: [] };
    }],
    ['field rules', (r) => {
      r.path = '/a';
      r.fieldRules = [
        { field: '', source: 'any', action: 'encrypt_aes', aesKey: '', methods: [] },
        { field: 'a', source: 'any', action: 'decrypt_aes', aesKey: 'short', methods: [] },
        { field: 'b', source: 'any', action: 'mask', aesKey: 'short', methods: [] },
        { field: 'c', source: 'any', action: 'mask', aesKey: aes, methods: [] },
      ];
    }],
    ['response keys', (r) => {
      r.path = '/a';
      r.responseDecryptAes = 'short';
      r.responseFieldRules = [{ field: '', aesKey: '' }, { field: 'x', aesKey: aes }, { field: 'y', aesKey: 'bad' }];
    }],
    ['everything wrong', (r) => {
      r.path = '';
      r.comment = 'c'.repeat(201);
      r.tuning.effect.skip_semantic = ['bogus'];
      r.semanticOverride = { sql: { disabled: false, block: 200, soft: 300 } };
      r.ipRules = { mode: 'allowlist', ips: '' };
      r.block = { status: 100, message: '' };
      r.rateLimit = { maxRequests: 0, windowSec: 0 };
      r.bodySizeLimit = -2;
      r.loginProtection = { enabled: true, maxAttempts: 0, windowSec: 0, lockoutSec: -1, byIp: false, byUserAgent: false, identifierField: '', methods: [] };
      r.fieldRules = [{ field: '', source: 'any', action: 'decrypt_aes', aesKey: '', methods: [] }];
      r.responseDecryptAes = 'x';
      r.responseFieldRules = [{ field: '', aesKey: 'x' }];
    }],
    ['valid', (r) => { r.path = '/ok'; }],
  ];
  for (const [name, edit] of rules) {
    test(`path rule: ${name}`, () => {
      const rule = newPathRule();
      edit(rule);
      expect(validatePathRule(rule)).toMatchSnapshot();
    });
  }
});

function routeForm(edit: (form: RouteForm) => void): RouteForm {
  const form = emptyRouteForm();
  edit(form);
  return form;
}

describe('route form validation', () => {
  const forms: [string, (f: RouteForm) => void][] = [
    ['empty', () => {}],
    ['short name', (f) => { f.name = 'a'; }],
    ['long name', (f) => { f.name = 'n'.repeat(65); }],
    ['http upstream', (f) => { f.name = 'shop'; f.upstreamAddr = 'ftp://x'; f.listenPort = 0; f.listenHost = 'nope'; }],
    ['long upstream', (f) => { f.name = 'shop'; f.upstreamAddr = `http://${'a'.repeat(520)}.example.test`; f.listenPort = 70_000; }],
    ['fcgi', (f) => { f.name = 'shop'; f.upstreamType = 'fcgi'; f.upstreamAddr = 'x y'; f.fcgiDocRoot = 'relative'; f.fcgiIndex = 'a/b'; }],
    ['fcgi roots', (f) => { f.name = 'shop'; f.upstreamType = 'fcgi'; f.upstreamAddr = 'unix:/run/php.sock'; f.fcgiDocRoot = `/${'r'.repeat(520)}`; f.fcgiIndex = 'i'.repeat(129); }],
    ['port not a number', (f) => { f.name = 'shop'; f.upstreamAddr = 'http://127.0.0.1:9000'; f.listenPort = Number.NaN; }],
    ['proxy limits', (f) => {
      f.name = 'shop';
      f.upstreamAddr = 'http://127.0.0.1:9000';
      f.listenPort = 8080;
      Object.assign(f.proxy, {
        connectMs: 1.5, upstreamMs: -5, readMs: 700_000, writeMs: -1,
        maxBodyBytes: -1, readBuf: 1, writeBuf: 1e12, maxConns: 0, connWaitMs: -1, idleConnMs: 1e12,
      });
    }],
    ['proxy host', (f) => {
      f.name = 'shop';
      f.upstreamAddr = 'http://127.0.0.1:9000';
      f.listenPort = 8080;
      Object.assign(f.proxy, { hostMode: 'custom', hostValue: '', stripPathPrefix: '/a b' });
    }],
    ['proxy host with line break', (f) => {
      f.name = 'shop';
      f.upstreamAddr = 'http://127.0.0.1:9000';
      f.listenPort = 8080;
      Object.assign(f.proxy, { hostMode: 'custom', hostValue: 'a\nb' });
    }],
    ['proxy paths and headers', (f) => {
      f.name = 'shop';
      f.upstreamAddr = 'http://127.0.0.1:9000';
      f.listenPort = 8080;
      f.proxy = {
        ...defaultProxyForm(),
        trustForwarded: true,
        trustedProxies: '0.0.0.0/0\nnope',
        pathUpstreams: [
          { ...emptyPathUpstream() },
          { ...emptyPathUpstream(), path: '/b', upstreamAddr: 'ftp://x' },
          { ...emptyPathUpstream(), path: '/b', upstreamType: 'fcgi', upstreamAddr: 'bad', fcgiDocRoot: 'rel', fcgiIndex: 'a/b' },
        ],
        reqHeaders: [{ action: 'set', name: 'Host', value: 'x' }, { action: 'set', name: '', value: 'v' }],
        respHeaders: [{ action: 'remove', name: 'bad name', value: '' }],
      };
    }],
    ['valid', (f) => { f.name = 'shop'; f.upstreamAddr = 'http://127.0.0.1:9000'; f.listenPort = 8080; }],
  ];
  for (const [name, edit] of forms) {
    test(`form: ${name}`, () => {
      const form = routeForm(edit);
      const errors = validateRouteForm(form);
      expect(errors).toMatchSnapshot();
      expect(routeErrorList(errors)).toMatchSnapshot();
      expect(validateRouteForm(form, { requireRouting: false })).toMatchSnapshot();
    });
  }
});

describe('unknown country choice', () => {
  const geo = (rules: Json) => (rulesFromDraft(draftFromRules(rules), rules).geo ?? {}) as Json;

  test('a stored policy without the key stays without it', () => {
    expect('block_unknown_country' in geo({ geo: { allow_countries: ['ID'] } })).toBe(false);
  });

  test('a stored choice is kept and can be switched', () => {
    const rules = { geo: { allow_countries: ['ID'], block_unknown_country: true } };
    expect(geo(rules).block_unknown_country).toBe(true);
    const draft = draftFromRules(rules);
    draft.geo.blockUnknownCountry = false;
    expect((rulesFromDraft(draft, rules).geo as Json).block_unknown_country).toBe(false);
  });
});

describe('WebSocket connection limit', () => {
  const limits = (rules: object) => (rulesFromDraft(draftFromRules(rules), rules, { includeWebSocket: true }) as any).websocket?.limits;

  test('a stored policy without it is saved without it', () => {
    expect(limits({ websocket: { enabled: true, limits: { max_messages_per_min: 5 } } })).not.toHaveProperty('max_connections');
  });

  test('off shows an empty field', () => {
    for (const limits of [{}, { max_connections: 0 }]) expect(draftFromRules({ websocket: { limits } }).websocket.maxConnections).toBeNull();
  });

  test('a stored limit is kept, and a negative one is refused', () => {
    expect(limits({ websocket: { limits: { max_connections: 8 } } }).max_connections).toBe(8);
    const d = draftFromRules({});
    d.websocket.maxConnections = -1;
    expect(validatePolicy(d, { countryCodes: [], includeWebSocket: true }).map((i) => i.path)).toContain('websocket.maxConnections');
  });
});
