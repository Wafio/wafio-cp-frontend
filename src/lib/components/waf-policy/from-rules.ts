import { inspectionOffFromFlags } from '../../inspection';
import { type BotMode, DEFAULT_BOT_SCORE_THRESHOLD, type Json, type PolicyDraft, type ResponseFormat, type SemanticDraft } from './draft';
import { SEMANTIC_ENGINES, type SemanticKey } from './engines';
import { goodBotFromRaw } from './good-bots';
import { entryIsOff, joinLines, num, obj, oneOf, positive, parseEngineByteSize, storedAction, str, stringList } from './helpers';
import { pathRuleFromRaw } from './path-rules';

/** The engines that fall back to a category's base score when they have none of their own. */
const CATEGORY_ENGINES: Record<string, SemanticKey[]> = {
  SQLi: ['sql'], XSS: ['xss'], RCE: ['cmd'], PHP: ['php'], Python: ['python'], LFI: ['lfi'], SSRF: ['ssrf'], Java: ['java']
};


/**
 * A document of version 1 kept weak detections out of the log by setting the LOG score at the BLOCK score or above.
 * An absent or zero value read as its default (BLOCK 150, LOG 80, and an absent LOG capped at BLOCK). The control
 * plane rewrites it to `record_weak_detections: false` the same way.
 */
function weakDetectionsOffInV1(thresholds: Json): boolean {
  const block = positive(thresholds.block) ?? 150;
  const log = positive(thresholds.log) ?? (thresholds.log === undefined ? Math.min(80, block) : 80);
  return log >= block;
}

/** The `key_fields` list of a block policy or flood limit; the older single `key_field` still reads. */
function keyFieldsFrom(source: Json, fallback: string): string {
  return Array.isArray(source.key_fields) ? stringList(source.key_fields).join(', ') : str(source.key_field, fallback);
}

function semanticFromRules(r: Json, sp: Json): Record<SemanticKey, SemanticDraft> {
  // A category with a base score of 0 (version 1) switched off the engines that take their score from it.
  const offByCategory = new Set<SemanticKey>();
  for (const [name, value] of Object.entries(obj(r.categories))) {
    if (obj(value).base_score === 0) CATEGORY_ENGINES[name]?.forEach((key) => offByCategory.add(key));
  }

  const semantic = {} as Record<SemanticKey, SemanticDraft>;
  for (const meta of SEMANTIC_ENGINES) {
    const p = obj(sp[meta.key]);
    const action = storedAction(p.action);
    const enabled = !entryIsOff(p, meta.key) && !(offByCategory.has(meta.key) && p.base_score == null);
    semantic[meta.key] = meta.switchOnly
      ? { enabled, block: null, soft: null }
      : { enabled, block: positive(p.block_threshold), soft: positive(p.soft_threshold) };
    if (action) semantic[meta.key].action = action;
  }
  return semantic;
}

function botFromRules(r: Json): PolicyDraft['bot'] {
  const bot = obj(r.bot_protection);
  const botActive = bot.enabled === true && bot.mode !== 'off';
  return {
    mode: botActive ? oneOf<BotMode>(bot.mode || 'log', ['log', 'score', 'block'], 'log') : 'off',
    baseScore: num(bot.base_score, 100),
    scoreThreshold: num(bot.score_threshold, bot.mode === 'score' ? positive(obj(r.thresholds).block) ?? DEFAULT_BOT_SCORE_THRESHOLD : DEFAULT_BOT_SCORE_THRESHOLD),
    emptyUA: bot.empty_ua_block === true,
    headerChecks: bot.header_checks === true,
    clientHints: bot.client_hints_check === true,
    browserImpersonation: bot.browser_impersonation_check === true,
    blockAICrawlers: bot.block_ai_crawlers === true,
    uaBlocklist: joinLines(bot.ua_blocklist),
    uaAllowlist: joinLines(bot.ua_allowlist),
    ja4Blocklist: joinLines(bot.ja4_blocklist),
    ja4Allowlist: joinLines(bot.ja4_allowlist),
    ja3Blocklist: joinLines(bot.ja3_blocklist),
    ja3Allowlist: joinLines(bot.ja3_allowlist),
    goodBots: Array.isArray(bot.good_bots) ? bot.good_bots.map((entry) => goodBotFromRaw(obj(entry))) : []
  };
}

function challengeFromRules(ch: Json): PolicyDraft['challenge'] {
  return {
    enabled: ch.enabled === true,
    type: str(ch.type) || 'js_challenge',
    siteKey: str(ch.site_key),
    secretKey: str(ch.secret_key),
    cookieTTL: num(ch.cookie_ttl_sec, 3600),
    trigger: oneOf(ch.trigger, ['always', 'on_bot_detect'] as const, 'always'),
    simulation: ch.simulation === true,
    ipRepEnabled: ch.ip_rep_enabled === true,
    ipRepLevel1Block: ch.ip_rep_block_level1 === true,
    ipRepLevel2Block: ch.ip_rep_block_level2 === true,
    allowLocalIPs: ch.allow_local_ips !== false,
    followMode: ch.follow_mode === true,
    pageStatus: ch.page_status === 403 ? 403 : 200,
    goodBotAllowlist: joinLines(ch.good_bot_allowlist)
  };
}

function responsesFromRules(ch: Json): PolicyDraft['responses'] {
  const format = (value: unknown) => oneOf<ResponseFormat>(value, ['html', 'json', 'xml'], 'html');
  return {
    jsChallengeHtml: str(ch.custom_js_challenge_html),
    clickPuzzleHtml: str(ch.custom_click_puzzle_html),
    ipRepHtml: str(ch.custom_ip_rep_block_html),
    ipRepJson: str(ch.custom_ip_rep_block_json),
    ipRepXml: str(ch.custom_ip_rep_block_xml),
    wafBlockHtml: str(ch.custom_block_html),
    wafBlockJson: str(ch.custom_waf_block_json),
    wafBlockXml: str(ch.custom_waf_block_xml),
    policyBlockHtml: str(ch.custom_policy_block_html),
    policyBlockJson: str(ch.custom_policy_block_json),
    policyBlockXml: str(ch.custom_policy_block_xml),
    geoBlockHtml: str(ch.custom_geo_block_html),
    geoBlockJson: str(ch.custom_geo_block_json),
    geoBlockXml: str(ch.custom_geo_block_xml),
    formats: {
      waf: format(ch.waf_block_format),
      policy: format(ch.policy_block_format),
      geo: format(ch.geo_block_format),
      ipRep: format(ch.ip_rep_block_format)
    }
  };
}

function contentScanFromRules(cs: Json): PolicyDraft['contentScan'] {
  return {
    enabled: cs.enabled === true,
    mode: oneOf(cs.mode, ['block', 'log', 'disabled'] as const, 'block'),
    onIncomplete: oneOf(cs.on_incomplete, ['log', 'block', 'allow'] as const, 'log'),
    maxBytes: num(cs.max_scan_size_bytes, 10485760),
    multipart: cs.scan_multipart !== false,
    rawBody: cs.scan_raw_body === true,
    blocklist: joinLines(cs.custom_blocklist_hashes),
    allowlist: joinLines(cs.custom_allowlist_hashes)
  };
}

function websocketFromRules(ws: Json): PolicyDraft['websocket'] {
  const origin = obj(ws.origin_check);
  const limits = obj(ws.limits);
  return {
    enabled: ws.enabled !== false,
    originCheck: origin.enabled === true,
    origins: joinLines(origin.allowed_origins),
    maxTextBytes: num(limits.max_text_bytes, 0),
    maxBinaryBytes: num(limits.max_binary_bytes, 0),
    maxMessagesPerMin: num(limits.max_messages_per_min, 0),
    // Off shows an empty field, not 0.
    maxConnections: num(limits.max_connections, 0) || null,
    scanServerFrames: ws.scan_server_frames === true,
    scanBinaryHashes: ws.scan_binary_hashes === true
  };
}

export function draftFromRules(rules: Json | null | undefined): PolicyDraft {
  const r = obj(rules);
  const geo = obj(r.geo);
  const siem = obj(r.siem);
  const bp = obj(r.block_policy);
  const l7 = obj(r.l7_flood);
  const ssrfSource = r.ssrf && typeof r.ssrf === 'object' ? obj(r.ssrf) : obj(r.fast_scan);
  const ch = obj(r.challenge);
  const sp = obj(r.semantic_policies);

  return {
    engines: {
      inspectionOff: inspectionOffFromFlags(sp),
      scanAllHeaders: sp.scan_all_headers !== false,
      recordWeakDetections: typeof sp.record_weak_detections === 'boolean' ? sp.record_weak_detections : !weakDetectionsOffInV1(obj(r.thresholds)),
      refusePastLimit: sp.on_decompress_limit === 'block'
    },
    semantic: semanticFromRules(r, sp),
    geo: {
      allowIps: joinLines(geo.allow_ips),
      blockIps: joinLines(geo.block_ips),
      allowCountries: joinLines(geo.allow_countries),
      blockCountries: joinLines(geo.block_countries),
      blockUnknownCountry: geo.block_unknown_country === true
    },
    blockPolicy: {
      enabled: bp.enabled === true,
      afterN: num(bp.block_after_n_blocks, 5),
      countWindowSec: typeof bp.count_window_sec === 'number' ? bp.count_window_sec : 0,
      durationSec: num(bp.block_duration_sec, 3600),
      keyFields: keyFieldsFrom(bp, 'remote_addr'),
      target: str(bp.target) || 'waf',
      ipv6Network: bp.ipv6_network === true
    },
    flood: {
      enabled: l7.enabled === true,
      maxRequests: num(l7.max_requests, 100),
      windowSec: num(l7.window_sec, 60),
      keyFields: keyFieldsFrom(l7, 'remote_addr'),
      allowIps: joinLines(l7.allow_ips),
      maxPerAddress: num(l7.max_requests_per_address, null),
      ipv6Network: l7.ipv6_network === true
    },
    bodyLimit: parseEngineByteSize(r.request_body_limit),
    bot: botFromRules(r),
    challenge: challengeFromRules(ch),
    responses: responsesFromRules(ch),
    contentScan: contentScanFromRules(obj(r.content_scan)),
    websocket: websocketFromRules(obj(r.websocket)),
    siem: { enabled: siem.enabled === true, webhookUrl: str(siem.webhook_url) },
    ssrf: { list: joinLines(ssrfSource.ssrf_blocklist), path: str(ssrfSource.ssrf_blocklist_path) },
    pathRules: Array.isArray(r.path_exceptions) ? r.path_exceptions.map((item) => pathRuleFromRaw(obj(item))) : []
  };
}
