import { INSPECTION_KEYS, inspectionFlagsToSave } from '../../inspection';
import { mergeWafRules, type SemanticPolicy, serializeSemanticPolicy } from '../../waf-config';
import { DEFAULT_BOT_SCORE_THRESHOLD, type Json, type PolicyDraft, type PolicyOptions } from './draft';
import { SEMANTIC_ENGINES } from './engines';
import { goodBotToJson } from './good-bots';
import { formatEngineByteSize, listOrUndefined, n, obj, parseEngineByteSize, splitLines, storedAction, withEngineAction, withoutKeys } from './helpers';
import { pathRuleToJson } from './path-rules';

/** The `semantic_policies` block: the inspection switch, the engine switches and every engine entry. */
function semanticPoliciesToJson(draft: PolicyDraft, origSp: Json): Json {
  const semanticPolicies: Json = {
    // Off saves `inspection_off`; on saves nothing. Either way the two keys of a v1 document go.
    ...Object.fromEntries(INSPECTION_KEYS.map((key) => [key, undefined])),
    ...inspectionFlagsToSave(draft.engines.inspectionOff)
  };
  // Absent = true (engine default); only written once it was set or turned off.
  if (!draft.engines.scanAllHeaders || typeof origSp.scan_all_headers === 'boolean') {
    semanticPolicies.scan_all_headers = draft.engines.scanAllHeaders;
  }
  // Absent = true: written only while weak detections are not recorded, so the key of a document that had it is removed
  // when the switch is back on.
  semanticPolicies.record_weak_detections = draft.engines.recordWeakDetections ? undefined : false;
  // Absent = log: off is written only over a document that names the key.
  semanticPolicies.on_decompress_limit = draft.engines.refusePastLimit ? 'block' : typeof origSp.on_decompress_limit === 'string' ? 'log' : undefined;
  // No editor control yet: keep a stored on_uninspected ("log" | "block").
  if (typeof origSp.on_uninspected === 'string') {
    semanticPolicies.on_uninspected = origSp.on_uninspected;
  }
  for (const meta of SEMANTIC_ENGINES) {
    const d = draft.semantic[meta.key];
    const saved = withoutKeys(obj(origSp[meta.key]), ['base_score']) as SemanticPolicy;
    // An engine that is off keeps the action the document had (disabled wins over it); the editor never newly writes one.
    const action = d.enabled ? d.action : storedAction(saved.action);
    if (meta.switchOnly) {
      // Only `disabled` is written, and only while the engine is off or the entry holds more than the flag:
      // an agent older than the key refuses a document that names it.
      const { disabled: _flag, action: _action, ...rest } = saved;
      const entry = withEngineAction(rest, action, saved.action !== undefined);
      const holds = Object.values(entry).some((value) => value !== undefined);
      if (!d.enabled) semanticPolicies[meta.key] = { ...entry, disabled: true };
      else semanticPolicies[meta.key] = holds ? { ...entry, disabled: false } : undefined;
      continue;
    }
    const policy = serializeSemanticPolicy(saved, d.block, d.soft, !d.enabled);
    semanticPolicies[meta.key] = withEngineAction(policy, action, saved.action !== undefined);
  }
  return semanticPolicies;
}

/** Bot protection is one mode control. "Off" keeps the last active mode in `mode` (the engine only runs when enabled && mode != off). */
function botToJson(draft: PolicyDraft, origBot: Json): Json {
  const botMode = draft.bot.mode;
  const goodBots = draft.bot.goodBots.map(goodBotToJson);
  const savedMode = typeof origBot.mode === 'string' && origBot.mode ? origBot.mode : 'off';
  return {
    enabled: botMode !== 'off',
    mode: botMode !== 'off' ? botMode : savedMode,
    base_score: n(draft.bot.baseScore, 100),
    score_threshold: n(draft.bot.scoreThreshold, DEFAULT_BOT_SCORE_THRESHOLD),
    empty_ua_block: draft.bot.emptyUA,
    ua_blocklist: listOrUndefined(splitLines(draft.bot.uaBlocklist)),
    ua_allowlist: listOrUndefined(splitLines(draft.bot.uaAllowlist)),
    ja4_blocklist: listOrUndefined(splitLines(draft.bot.ja4Blocklist, { lower: true })),
    ja4_allowlist: listOrUndefined(splitLines(draft.bot.ja4Allowlist, { lower: true })),
    ja3_blocklist: listOrUndefined(splitLines(draft.bot.ja3Blocklist, { lower: true })),
    ja3_allowlist: listOrUndefined(splitLines(draft.bot.ja3Allowlist, { lower: true })),
    header_checks: draft.bot.headerChecks,
    client_hints_check: draft.bot.clientHints,
    browser_impersonation_check: draft.bot.browserImpersonation,
    block_ai_crawlers: draft.bot.blockAICrawlers,
    // The control plane keeps a key that a save leaves out, so an emptied list is written as [].
    good_bots: goodBots.length || origBot.good_bots !== undefined ? goodBots : undefined
  };
}

/** The `challenge` block, which also holds the custom response pages and their formats. */
function challengeToJson(draft: PolicyDraft, origChallenge: Json): Json {
  const c = draft.challenge;
  const res = draft.responses;
  // Empty text is omitted, unless the saved config spelled it out as "" (same meaning either way).
  const textFor = (key: string, value: string) => value.trim() || (origChallenge[key] === '' ? '' : undefined);
  return {
    enabled: c.enabled,
    type: c.type,
    site_key: textFor('site_key', c.siteKey),
    secret_key: textFor('secret_key', c.secretKey),
    cookie_ttl_sec: n(c.cookieTTL, 3600) || 3600,
    trigger: c.trigger,
    simulation: c.simulation,
    ip_rep_enabled: c.ipRepEnabled,
    ip_rep_block_level1: c.ipRepLevel1Block,
    ip_rep_block_level2: c.ipRepLevel2Block,
    allow_local_ips: c.allowLocalIPs,
    follow_mode: c.followMode,
    page_status: c.pageStatus,
    good_bot_allowlist: listOrUndefined(splitLines(c.goodBotAllowlist)),
    custom_js_challenge_html: textFor('custom_js_challenge_html', res.jsChallengeHtml),
    custom_click_puzzle_html: textFor('custom_click_puzzle_html', res.clickPuzzleHtml),
    custom_ip_rep_block_html: textFor('custom_ip_rep_block_html', res.ipRepHtml),
    custom_block_html: textFor('custom_block_html', res.wafBlockHtml),
    custom_policy_block_html: textFor('custom_policy_block_html', res.policyBlockHtml),
    custom_geo_block_html: textFor('custom_geo_block_html', res.geoBlockHtml),
    waf_block_format: res.formats.waf !== 'html' ? res.formats.waf : undefined,
    policy_block_format: res.formats.policy !== 'html' ? res.formats.policy : undefined,
    geo_block_format: res.formats.geo !== 'html' ? res.formats.geo : undefined,
    ip_rep_block_format: res.formats.ipRep !== 'html' ? res.formats.ipRep : undefined,
    custom_waf_block_json: textFor('custom_waf_block_json', res.wafBlockJson),
    custom_policy_block_json: textFor('custom_policy_block_json', res.policyBlockJson),
    custom_geo_block_json: textFor('custom_geo_block_json', res.geoBlockJson),
    custom_ip_rep_block_json: textFor('custom_ip_rep_block_json', res.ipRepJson),
    custom_waf_block_xml: textFor('custom_waf_block_xml', res.wafBlockXml),
    custom_policy_block_xml: textFor('custom_policy_block_xml', res.policyBlockXml),
    custom_geo_block_xml: textFor('custom_geo_block_xml', res.geoBlockXml),
    custom_ip_rep_block_xml: textFor('custom_ip_rep_block_xml', res.ipRepXml)
  };
}

/** request_body_limit: keeps the saved spelling ("5M") when the size did not change. */
function bodyLimitToJson(draft: PolicyDraft, orig: Json): string | number | undefined {
  const savedBodyLimit = orig.request_body_limit;
  return draft.bodyLimit && draft.bodyLimit > 0
    ? (parseEngineByteSize(savedBodyLimit) === draft.bodyLimit ? (savedBodyLimit as string | number) : formatEngineByteSize(draft.bodyLimit))
    : undefined;
}

/**
 * SSRF blocklist: lines and file path round-trip to their own keys,
 * in the block the engine reads ("ssrf", or legacy "fast_scan" when that is
 * the only one present). The path is never turned into a blocklist entry.
 */
function ssrfEdits(draft: PolicyDraft, orig: Json): Json {
  const ssrfKey = orig.ssrf && typeof orig.ssrf === 'object' ? 'ssrf' : orig.fast_scan && typeof orig.fast_scan === 'object' ? 'fast_scan' : 'ssrf';
  const ssrfList = splitLines(draft.ssrf.list, { comments: true });
  const ssrfPath = draft.ssrf.path.trim();
  const edits: Json = { ssrf_blocklist: listOrUndefined(ssrfList), ssrf_blocklist_path: ssrfPath || undefined };
  const write = ssrfKey in orig || ssrfList.length > 0 || ssrfPath !== '';
  return write ? { [ssrfKey]: edits } : {};
}

function websocketToJson(draft: PolicyDraft): Json {
  const w = draft.websocket;
  return {
    enabled: w.enabled,
    origin_check: { enabled: w.originCheck, allowed_origins: splitLines(w.origins) },
    limits: {
      max_text_bytes: n(w.maxTextBytes, 0),
      max_binary_bytes: n(w.maxBinaryBytes, 0),
      max_messages_per_min: n(w.maxMessagesPerMin, 0),
      max_connections: n(w.maxConnections, 0)
    },
    scan_server_frames: w.scanServerFrames,
    scan_binary_hashes: w.scanBinaryHashes
  };
}

/**
 * Writes `draft` on top of `original`. Keys the form does not manage are
 * kept; clearing an optional value writes `undefined` so the merge removes
 * it (JSON serialization then omits it).
 */
export function rulesFromDraft(draft: PolicyDraft, original: Json | null | undefined, options: PolicyOptions = {}): Json {
  const orig = obj(original);
  const origBlockTarget = obj(orig.block_policy).target;

  const edits: Json = {
    geo: {
      allow_ips: splitLines(draft.geo.allowIps, { commas: true }),
      block_ips: splitLines(draft.geo.blockIps, { commas: true }),
      allow_countries: splitLines(draft.geo.allowCountries, { commas: true }).map((code) => code.toUpperCase()),
      block_countries: splitLines(draft.geo.blockCountries, { commas: true }).map((code) => code.toUpperCase()),
      block_unknown_country: draft.geo.blockUnknownCountry
    },
    siem: { enabled: draft.siem.enabled, webhook_url: draft.siem.webhookUrl.trim() },
    block_policy: {
      enabled: draft.blockPolicy.enabled,
      block_after_n_blocks: n(draft.blockPolicy.afterN, 5),
      block_duration_sec: n(draft.blockPolicy.durationSec, 3600),
      count_window_sec: n(draft.blockPolicy.countWindowSec, 0),
      key_fields: splitLines(draft.blockPolicy.keyFields, { commas: true }),
      // Absent and "" mean WAFio only: an untouched policy keeps the spelling it had.
      target: draft.blockPolicy.target === 'waf' && !origBlockTarget ? origBlockTarget : draft.blockPolicy.target,
      ipv6_network: draft.blockPolicy.ipv6Network
    },
    request_body_limit: bodyLimitToJson(draft, orig),
    content_scan: {
      enabled: draft.contentScan.enabled,
      mode: draft.contentScan.mode,
      on_incomplete: draft.contentScan.onIncomplete,
      max_scan_size_bytes: n(draft.contentScan.maxBytes, 10485760),
      scan_multipart: draft.contentScan.multipart,
      scan_raw_body: draft.contentScan.rawBody,
      custom_blocklist_hashes: listOrUndefined(splitLines(draft.contentScan.blocklist, { comments: true, lower: true })),
      custom_allowlist_hashes: listOrUndefined(splitLines(draft.contentScan.allowlist, { comments: true, lower: true }))
    },
    l7_flood: {
      enabled: draft.flood.enabled,
      max_requests: n(draft.flood.maxRequests, 100),
      window_sec: n(draft.flood.windowSec, 60),
      key_fields: splitLines(draft.flood.keyFields, { commas: true }),
      allow_ips: splitLines(draft.flood.allowIps, { commas: true }),
      // Kept like good_bots: an emptied limit is written as 0.
      max_requests_per_address: draft.flood.maxPerAddress || obj(orig.l7_flood).max_requests_per_address !== undefined ? n(draft.flood.maxPerAddress, 0) : undefined,
      ipv6_network: draft.flood.ipv6Network
    },
    ...ssrfEdits(draft, orig),
    bot_protection: botToJson(draft, obj(orig.bot_protection)),
    challenge: challengeToJson(draft, obj(orig.challenge)),
    semantic_policies: semanticPoliciesToJson(draft, obj(orig.semantic_policies)),
    path_exceptions: draft.pathRules.length ? draft.pathRules.map(pathRuleToJson) : undefined
  };
  if (options.includeWebSocket) edits.websocket = websocketToJson(draft);
  return withoutLegacyKeys(withoutAbsentDefaults(mergeWafRules(orig, edits), orig));
}

/**
 * Keys that mean the same absent as at this value. The form writes every field it shows, so these are left out
 * again when the stored document lacks them and the value is still the default.
 */
const ABSENT_IS_DEFAULT: readonly (readonly [string, unknown])[] = [
  ['geo.block_unknown_country', false],
  ['block_policy.enabled', false],
  ['block_policy.block_after_n_blocks', 5],
  ['block_policy.block_duration_sec', 3600],
  ['block_policy.count_window_sec', 0],
  ['block_policy.key_fields', ['remote_addr']],
  ['block_policy.ipv6_network', false],
  ['l7_flood.ipv6_network', false],
  ['bot_protection.score_threshold', DEFAULT_BOT_SCORE_THRESHOLD],
  ['bot_protection.empty_ua_block', false],
  ['bot_protection.header_checks', false],
  ['bot_protection.client_hints_check', false],
  ['bot_protection.browser_impersonation_check', false],
  ['bot_protection.block_ai_crawlers', false],
  ['challenge.ip_rep_block_level1', false],
  ['challenge.allow_local_ips', true],
  ['challenge.follow_mode', false],
  ['challenge.page_status', 200],
  ...SEMANTIC_ENGINES.map((meta): readonly [string, unknown] => [`semantic_policies.${meta.key}.disabled`, false]),
  ['content_scan.enabled', false],
  ['content_scan.mode', 'block'],
  ['content_scan.on_incomplete', 'log'],
  ['content_scan.max_scan_size_bytes', 10485760],
  ['content_scan.scan_multipart', true],
  ['content_scan.scan_raw_body', false],
  ['websocket.enabled', true],
  ['websocket.origin_check.enabled', false],
  ['websocket.origin_check.allowed_origins', []],
  ['websocket.limits.max_text_bytes', 0],
  ['websocket.limits.max_binary_bytes', 0],
  ['websocket.limits.max_messages_per_min', 0],
  ['websocket.limits.max_connections', 0],
  ['websocket.scan_server_frames', false],
  ['websocket.scan_binary_hashes', false]
];

/** Removes the ABSENT_IS_DEFAULT keys the stored document lacks, and the objects that leaves empty. */
function withoutAbsentDefaults(saved: Json, stored: Json): Json {
  const out = structuredClone(saved);
  for (const [path, value] of ABSENT_IS_DEFAULT) {
    const keys = path.split('.');
    const chain: Json[] = [out];
    for (const key of keys.slice(0, -1)) {
      const next = chain[chain.length - 1][key];
      if (!next || typeof next !== 'object' || Array.isArray(next)) break;
      chain.push(next as Json);
    }
    if (chain.length !== keys.length) continue;
    const leaf = keys[keys.length - 1];
    if (JSON.stringify(chain[chain.length - 1][leaf]) !== JSON.stringify(value)) continue;
    if (getPath(stored, keys) !== undefined) continue;
    delete chain[chain.length - 1][leaf];
    // Walk up: an object that is now empty and was not stored goes too.
    for (let depth = keys.length - 1; depth > 0; depth--) {
      if (Object.values(chain[depth]).some((value) => value !== undefined) || getPath(stored, keys.slice(0, depth)) !== undefined) break;
      delete chain[depth - 1][keys[depth - 1]];
    }
  }
  return out;
}

function getPath(source: Json, keys: readonly string[]): unknown {
  let current: unknown = source;
  for (const key of keys) {
    if (!current || typeof current !== 'object') return undefined;
    current = (current as Json)[key];
  }
  return current;
}

/**
 * Drops what a v1 document carries and the form no longer manages: the thresholds, the categories, the base score
 * of every engine, and `skip_coraza_when_clean`, a switch of the removed rule engine. They go without an error;
 * the rest of the document is left as it is. What a score of 0 or a LOG score at the BLOCK score meant is already in
 * the draft (draftFromRules), so it is written back as `disabled` and `record_weak_detections`.
 */
function withoutLegacyKeys(rules: Json): Json {
  const out: Json = withoutKeys(rules, ['thresholds', 'categories']);
  const sp = obj(out.semantic_policies);
  if (Object.keys(sp).length) {
    const kept: Json = withoutKeys(sp, ['skip_coraza_when_clean']);
    for (const meta of SEMANTIC_ENGINES) {
      const entry = obj(sp[meta.key]);
      if (!('base_score' in entry)) continue;
      const rest = withoutKeys(entry, ['base_score']);
      if (Object.keys(rest).length) kept[meta.key] = rest;
      else delete kept[meta.key];
    }
    out.semantic_policies = kept;
  }
  return out;
}

/** JSON round trip: drops `undefined` members the merge leaves behind. */
export function toJsonValue<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}
