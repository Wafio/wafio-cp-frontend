import { INSPECTION_KEYS, inspectionFlagsToSave, inspectionOffFromFlags } from '../../inspection';
import { effectLogsOnly, type PathTuningForm, type SemanticPolicy, serializeSemanticPolicy } from '../../waf-config';
import type { FieldAction, FieldSource, Json, PathMatch, PathRuleDraft, SemanticOverrideDraft } from './draft';
import { PATH_OVERRIDE_ENGINES } from './engines';
import { entryIsOff, joinLines, n, num, obj, oneOf, splitLines, storedAction, str, stringList, withEngineAction, withoutKeys } from './helpers';

export function emptyTuning(): PathTuningForm {
  return {
    effect: { skip_semantic: [], logOnly: false }
  };
}

export function newPathRule(): PathRuleDraft {
  return {
    raw: null,
    path: '',
    match: 'prefix',
    caseInsensitive: null,
    active: true,
    inspectionOff: false,
    comment: '',
    semanticOverride: {},
    ipRules: null,
    block: null,
    rateLimit: null,
    bodySizeLimit: null,
    loginProtection: null,
    fieldRules: [],
    responseDecryptAes: '',
    responseFieldRules: [],
    tuning: emptyTuning()
  };
}

export function tuningFromRaw(raw: unknown): PathTuningForm {
  const effect = obj(obj(raw).effect);
  return { effect: { skip_semantic: stringList(effect.skip_semantic), logOnly: effectLogsOnly(effect) } };
}

export function tuningLogsOnly(t: PathTuningForm | null | undefined): boolean {
  return t?.effect.logOnly === true;
}

export function tuningSkipCount(t: PathTuningForm | null | undefined): number {
  return t?.effect.skip_semantic.length ?? 0;
}

/** A path tuning that skips every detection engine: matching requests are not checked for attacks. */
export function tuningSkipsAll(t: PathTuningForm | null | undefined): boolean {
  return (t?.effect.skip_semantic ?? []).some((entry) => entry.trim() === '*');
}

export function tuningHasEffect(t: PathTuningForm | null | undefined): boolean {
  return tuningSkipCount(t) > 0 || tuningLogsOnly(t);
}

/**
 * Backend contract: undefined when the effect is empty; the target is always
 * the whole request (`target: null`). Never emits scan_mode (the path's
 * inspection switch owns it; the server rejects it).
 */
export function tuningToJson(t: PathTuningForm | null | undefined): Json | undefined {
  if (!t || !tuningHasEffect(t)) return undefined;
  const effect: Json = {};
  if (t.effect.skip_semantic.length) effect.skip_semantic = [...t.effect.skip_semantic];
  if (tuningLogsOnly(t)) effect.action = 'log';
  return { target: null, effect };
}

type RestrictsFields = 'block' | 'ipRules' | 'rateLimit' | 'bodySizeLimit' | 'loginProtection' | 'inspectionOff' |
  'semanticOverride' | 'raw' | 'tuning' | 'fieldRules';

/**
 * Mirrors engine PathExceptionConfig.restrictsAccess: the rule only blocks,
 * filters IPs or limits (rate limit, body size, login protection) and exempts
 * nothing, it applies when either path reading matches.
 */
export function restrictsAccess(rule: Pick<PathRuleDraft, RestrictsFields>): boolean {
  if (rule.block || rule.ipRules) return true;
  const limits = !!rule.rateLimit || !!rule.loginProtection || (typeof rule.bodySizeLimit === 'number' && rule.bodySizeLimit > 0);
  const exempts = rule.inspectionOff || Object.keys(rule.semanticOverride).length > 0 ||
    tuningHasEffect(rule.tuning) ||
    rule.fieldRules.length > 0;
  return limits && !exempts;
}

/** Mirrors engine PathExceptionConfig.CaseInsensitiveMatch. */
export function effectiveCaseInsensitive(rule: Pick<PathRuleDraft, 'caseInsensitive' | RestrictsFields>): boolean {
  return rule.caseInsensitive ?? restrictsAccess(rule);
}

const PATH_RULE_KEYS = [
  'path', 'match', 'case_insensitive', 'disabled', ...INSPECTION_KEYS, 'comment',
  'semantic_override', 'rule_override', 'ip_rules', 'block', 'rate_limit', 'body_size_limit',
  'login_protection', 'field_rules', 'response_decrypt_aes', 'response_field_rules', 'tuning'
];

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
export { HTTP_METHODS };

export function pathRuleFromRaw(raw: Json): PathRuleDraft {
  const semanticOverride: PathRuleDraft['semanticOverride'] = {};
  const rawSem = obj(raw.semantic_override);
  for (const meta of PATH_OVERRIDE_ENGINES) {
    const cat = rawSem[meta.key];
    if (!cat || typeof cat !== 'object') continue;
    const c = cat as Json;
    const entry: SemanticOverrideDraft = meta.switchOnly
      ? { disabled: entryIsOff(c, meta.key), block: null, soft: null }
      : { disabled: entryIsOff(c, meta.key), block: num(c.block_threshold, meta.defaultBlock), soft: num(c.soft_threshold, meta.defaultSoft) };
    const action = storedAction(c.action);
    if (action) entry.action = action;
    semanticOverride[meta.key] = entry;
  }
  const ip = raw.ip_rules && typeof raw.ip_rules === 'object' ? obj(raw.ip_rules) : null;
  const block = raw.block && typeof raw.block === 'object' ? obj(raw.block) : null;
  const rate = raw.rate_limit && typeof raw.rate_limit === 'object' ? obj(raw.rate_limit) : null;
  const lp = raw.login_protection && typeof raw.login_protection === 'object' ? obj(raw.login_protection) : null;
  return {
    raw,
    path: str(raw.path),
    match: oneOf<PathMatch>(raw.match, ['prefix', 'exact', 'regex'], 'prefix'),
    caseInsensitive: typeof raw.case_insensitive === 'boolean' ? raw.case_insensitive : null,
    active: raw.disabled !== true,
    inspectionOff: inspectionOffFromFlags(raw),
    comment: str(raw.comment),
    semanticOverride,
    ipRules: ip ? { mode: oneOf(ip.mode, ['allowlist', 'blocklist'] as const, 'allowlist'), ips: joinLines(ip.ips) } : null,
    block: block ? { status: num(block.status, 403) || 403, message: str(block.message) } : null,
    rateLimit: rate ? { maxRequests: num(rate.max_requests, 10) || 10, windowSec: num(rate.window_sec, 60) || 60 } : null,
    bodySizeLimit: typeof raw.body_size_limit === 'number' && raw.body_size_limit > 0 ? raw.body_size_limit : null,
    loginProtection: lp
      ? {
          enabled: lp.enabled === true,
          maxAttempts: num(lp.max_attempts, 3),
          windowSec: num(lp.window_sec, 60),
          lockoutSec: num(lp.lockout_sec, 300),
          byIp: typeof lp.by_ip === 'boolean' ? lp.by_ip : lp.by_user_agent !== true && !lp.identifier_field,
          byUserAgent: lp.by_user_agent === true,
          identifierField: str(lp.identifier_field),
          methods: stringList(lp.methods)
        }
      : null,
    fieldRules: Array.isArray(raw.field_rules)
      ? raw.field_rules.map((item) => {
          const fr = obj(item);
          // The agent lowercases the source and reads "json" as "body.json".
          const source = str(fr.source).toLowerCase();
          return {
            field: str(fr.field),
            source: oneOf<FieldSource>(source === 'json' ? 'body.json' : source, ['any', 'body.json', 'urlencoded', 'multipart', 'form', 'query', 'header'], 'any'),
            action: oneOf<FieldAction>(fr.action, ['mask', 'encrypt_aes', 'decrypt_aes'], 'mask'),
            aesKey: str(fr.aes_key),
            methods: stringList(fr.methods)
          };
        })
      : [],
    responseDecryptAes: str(raw.response_decrypt_aes),
    responseFieldRules: Array.isArray(raw.response_field_rules)
      ? raw.response_field_rules.map((item) => ({ field: str(obj(item).field), aesKey: str(obj(item).aes_key) }))
      : [],
    tuning: tuningFromRaw(raw.tuning)
  };
}

export function pathRuleToJson(rule: PathRuleDraft): Json {
  const raw = rule.raw ?? {};
  const out: Json = withoutKeys(raw, PATH_RULE_KEYS);
  out.path = rule.path.trim();
  out.match = rule.match;
  // Omitted when auto so the engine default keeps following block / ip_rules.
  if (typeof rule.caseInsensitive === 'boolean') out.case_insensitive = rule.caseInsensitive;
  if (!rule.active) out.disabled = true;
  Object.assign(out, inspectionFlagsToSave(rule.inspectionOff));
  if (rule.comment.trim()) out.comment = rule.comment.trim();

  const rawSem = obj(raw.semantic_override);
  const semanticOverride: Json = withoutKeys(rawSem, PATH_OVERRIDE_ENGINES.map((engine) => engine.key));
  for (const meta of PATH_OVERRIDE_ENGINES) {
    const ov = rule.semanticOverride[meta.key];
    if (!ov) continue;
    // An entry that is off names no action: disabled wins over it.
    const action = ov.disabled ? undefined : ov.action;
    if (meta.switchOnly) {
      semanticOverride[meta.key] = withEngineAction({ ...withoutKeys(obj(rawSem[meta.key]), ['base_score']), disabled: ov.disabled }, action);
      continue;
    }
    semanticOverride[meta.key] = withEngineAction(
      serializeSemanticPolicy(withoutKeys(obj(rawSem[meta.key]), ['base_score']) as SemanticPolicy, n(ov.block, meta.defaultBlock), n(ov.soft, meta.defaultSoft), ov.disabled),
      action
    );
  }
  if (Object.keys(semanticOverride).length) out.semantic_override = semanticOverride;

  if (rule.ipRules) out.ip_rules = { ...obj(raw.ip_rules), mode: rule.ipRules.mode, ips: splitLines(rule.ipRules.ips, { commas: true }) };
  if (rule.block) {
    const block: Json = { ...obj(raw.block), status: n(rule.block.status, 403) || 403 };
    if (rule.block.message.trim()) block.message = rule.block.message.trim();
    else delete block.message;
    out.block = block;
  }
  if (rule.rateLimit) {
    out.rate_limit = { ...obj(raw.rate_limit), max_requests: n(rule.rateLimit.maxRequests, 0), window_sec: n(rule.rateLimit.windowSec, 0) };
  }
  if (rule.bodySizeLimit && rule.bodySizeLimit > 0) out.body_size_limit = rule.bodySizeLimit;
  if (rule.loginProtection) {
    const lp = rule.loginProtection;
    const json: Json = {
      ...obj(raw.login_protection),
      enabled: lp.enabled,
      max_attempts: n(lp.maxAttempts, 0),
      window_sec: n(lp.windowSec, 0),
      lockout_sec: n(lp.lockoutSec, 0),
      by_ip: lp.byIp,
      by_user_agent: lp.byUserAgent
    };
    if (lp.identifierField.trim()) json.identifier_field = lp.identifierField.trim();
    else delete json.identifier_field;
    if (lp.methods.length) json.methods = [...lp.methods];
    else delete json.methods;
    out.login_protection = json;
  }
  if (rule.fieldRules.length) {
    out.field_rules = rule.fieldRules.map((fr) => ({
      field: fr.field.trim(),
      source: fr.source,
      action: fr.action,
      ...(fr.aesKey.trim() ? { aes_key: fr.aesKey.trim() } : {}),
      ...(fr.methods.length ? { methods: [...fr.methods] } : {})
    }));
  }
  if (rule.responseDecryptAes.trim()) out.response_decrypt_aes = rule.responseDecryptAes.trim();
  if (rule.responseFieldRules.length) {
    out.response_field_rules = rule.responseFieldRules.map((r) => ({ field: r.field.trim(), action: 'decrypt_aes', aes_key: r.aesKey.trim() }));
  }
  const tuning = tuningToJson(rule.tuning);
  if (tuning) out.tuning = tuning;
  return out;
}
