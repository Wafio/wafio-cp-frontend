import type { PathTuningForm } from '../../waf-config';
import type { SemanticKey, StoredEngineAction } from './engines';
import { randomHex } from './good-bots';

export type Json = Record<string, unknown>;
export type NumInput = number | null;

/** The bot score at which Score mode blocks, when the document sets none. */
export const DEFAULT_BOT_SCORE_THRESHOLD = 150;

export interface SemanticDraft {
  enabled: boolean;
  /** Evidence thresholds (0–100) of threshold engines. */
  block: NumInput;
  soft: NumInput;
  /** The stored `action`: "log" holds the engine's blocks back as LOG, "block" is the default, absent means Block. */
  action?: StoredEngineAction;
}

export type BotMode = 'off' | 'log' | 'score' | 'block';

export const CHALLENGE_TYPE_LABELS = {
  js_challenge: 'Browser check',
  click_puzzle: 'Browser check with a button',
  turnstile: 'Cloudflare Turnstile',
  hcaptcha: 'hCaptcha'
} as const;

/** The choice a stored type is shown as. `adaptive` and any other word run the browser check. */
export function shownChallengeType(type: string): keyof typeof CHALLENGE_TYPE_LABELS {
  return type === 'click_puzzle' || type === 'turnstile' || type === 'hcaptcha' ? type : 'js_challenge';
}

type ChallengeKeys = { type: string; siteKey: string; secretKey: string };

/** The keys the draft held for WAFio or a provider when another one was picked. */
export type TypedChallengeKeys = Partial<Record<'wafio' | 'turnstile' | 'hcaptcha', { siteKey: string; secretKey: string }>>;

/**
 * Picks a type in the draft. `secret_key` is a provider's secret for a CAPTCHA and the signing key for WAFio's own
 * types, so it never crosses from one owner to another. The choice the saved document shows keeps its stored word.
 * Going back to an owner brings back what the draft held for it, else what is saved for it.
 */
export function pickChallengeType(
  draft: ChallengeKeys,
  saved: ChallengeKeys,
  choice: keyof typeof CHALLENGE_TYPE_LABELS,
  typed: TypedChallengeKeys = {}
): void {
  const owner = (type: string) => {
    const shown = shownChallengeType(type);
    return shown === 'turnstile' || shown === 'hcaptcha' ? shown : 'wafio';
  };
  const from = owner(draft.type);
  draft.type = shownChallengeType(saved.type) === choice ? saved.type : choice;
  const to = owner(draft.type);
  if (from === to) return;
  typed[from] = { siteKey: draft.siteKey, secretKey: draft.secretKey };
  const known = typed[to] ?? (owner(saved.type) === to ? saved : undefined);
  if (known) Object.assign(draft, { siteKey: known.siteKey, secretKey: known.secretKey });
  // Without a shared signing key each agent makes its own and refuses the pages of the others.
  else if (to === 'wafio') draft.secretKey = randomHex(32);
  else Object.assign(draft, { siteKey: '', secretKey: '' });
}
export type ResponseFormat = 'html' | 'json' | 'xml';

export interface ResponsesDraft {
  jsChallengeHtml: string;
  clickPuzzleHtml: string;
  ipRepHtml: string; ipRepJson: string; ipRepXml: string;
  wafBlockHtml: string; wafBlockJson: string; wafBlockXml: string;
  policyBlockHtml: string; policyBlockJson: string; policyBlockXml: string;
  geoBlockHtml: string; geoBlockJson: string; geoBlockXml: string;
  formats: { waf: ResponseFormat; policy: ResponseFormat; geo: ResponseFormat; ipRep: ResponseFormat };
}

export type PathMatch = 'prefix' | 'exact' | 'regex';
/** Request body a field rule reads (agent: matched on Content-Type). `form` = urlencoded or multipart; `query`/`header` are not applied. */
export type FieldSource = 'any' | 'body.json' | 'urlencoded' | 'multipart' | 'form' | 'query' | 'header';
export type FieldAction = 'mask' | 'encrypt_aes' | 'decrypt_aes';

export interface SemanticOverrideDraft {
  disabled: boolean;
  block: NumInput;
  soft: NumInput;
  /** The stored `action` of the entry; absent inherits the policy's. */
  action?: StoredEngineAction;
}

export interface PathRuleDraft {
  /** The saved JSON object of this rule (unknown keys are written back), null for a new rule. */
  raw: Json | null;
  path: string;
  match: PathMatch;
  /** null = auto: case-insensitive when the rule blocks or has IP rules. */
  caseInsensitive: boolean | null;
  active: boolean;
  /** Requests to this path are not checked for attacks (saved as both disable flags). */
  inspectionOff: boolean;
  comment: string;
  /** Only engines with an override; absent = global policy. */
  semanticOverride: Partial<Record<SemanticKey, SemanticOverrideDraft>>;
  ipRules: { mode: 'allowlist' | 'blocklist'; ips: string } | null;
  block: { status: NumInput; message: string } | null;
  /** The block and IP rules hold on longer matching paths too; false for a stored rule without the key. */
  accessBelow: boolean;
  /** An exemption by file ending also has to match the script a FastCGI application runs. */
  matchScript: boolean;
  /** Rules of shorter paths that hold below do not hold here. */
  accessOpen: boolean;
  rateLimit: { maxRequests: NumInput; windowSec: NumInput; ipv6Network: boolean } | null;
  /** Bytes; 0 or null = inherit the global limit. */
  bodySizeLimit: NumInput;
  loginProtection: {
    enabled: boolean;
    maxAttempts: NumInput;
    windowSec: NumInput;
    lockoutSec: NumInput;
    byIp: boolean;
    byUserAgent: boolean;
    identifierField: string;
    methods: string[];
  } | null;
  fieldRules: { field: string; source: FieldSource; action: FieldAction; aesKey: string; methods: string[]; refuseOnFailure: boolean }[];
  responseDecryptAes: string;
  responseFieldRules: { field: string; aesKey: string }[];
  tuning: PathTuningForm;
}

/** One entry of bot_protection.good_bots. */
export interface GoodBotDraft {
  /** The saved JSON object (keys this editor does not know are written back), null for a new entry. */
  raw: Json | null;
  id: string;
  name: string;
  /** Id of a ready list entry, whose published addresses are the proof; '' for an own entry. */
  known: string;
  userAgent: string;
  /** One IP address or CIDR range per line. */
  cidrs: string;
  headerName: string;
  /** SHA-256 of the secret as 64 hex digits; the secret itself is never stored. */
  headerSha256: string;
  skip: string[];
  skipPageLimits: boolean;
}

export interface PolicyDraft {
  engines: { inspectionOff: boolean; scanAllHeaders: boolean; recordWeakDetections: boolean; refusePastLimit: boolean };
  semantic: Record<SemanticKey, SemanticDraft>;
  geo: { allowIps: string; blockIps: string; allowCountries: string; blockCountries: string; blockUnknownCountry: boolean };
  /** target: "waf" (default, also when the key is absent) or "kernel"; any other stored text is kept so validation names it. */
  /** countWindowSec: the count of blocked requests starts again after this long; 0 is never. */
  blockPolicy: { enabled: boolean; afterN: NumInput; countWindowSec: number; durationSec: NumInput; keyFields: string; target: string; ipv6Network: boolean };
  /** maxPerAddress: the second limit by client address alone; null or 0 is none. */
  flood: { enabled: boolean; maxRequests: NumInput; windowSec: NumInput; keyFields: string; allowIps: string; maxPerAddress: NumInput; ipv6Network: boolean };
  /** request_body_limit in bytes; null = no limit. */
  bodyLimit: NumInput;
  bot: {
    mode: BotMode;
    baseScore: NumInput;
    /** Score mode: the bot score at which a request blocks. */
    scoreThreshold: NumInput;
    emptyUA: boolean;
    headerChecks: boolean;
    clientHints: boolean;
    browserImpersonation: boolean;
    blockAICrawlers: boolean;
    uaBlocklist: string;
    uaAllowlist: string;
    ja4Blocklist: string;
    ja4Allowlist: string;
    /** Legacy JA3 hashes, still matched by the agent. */
    ja3Blocklist: string;
    ja3Allowlist: string;
    goodBots: GoodBotDraft[];
  };
  challenge: {
    enabled: boolean;
    /** The stored word: js_challenge, adaptive, click_puzzle, turnstile, hcaptcha or a later one. */
    type: string;
    siteKey: string;
    secretKey: string;
    cookieTTL: NumInput;
    trigger: 'always' | 'on_bot_detect';
    simulation: boolean;
    ipRepEnabled: boolean;
    ipRepLevel1Block: boolean;
    ipRepLevel2Block: boolean;
    allowLocalIPs: boolean;
    /** In Monitor mode the check is only recorded; false for a stored policy without the key. */
    followMode: boolean;
    /** HTTP status of the check page; 200 when the document names none. */
    pageStatus: 200 | 403;
    goodBotAllowlist: string;
  };
  responses: ResponsesDraft;
  contentScan: {
    enabled: boolean;
    mode: 'block' | 'log' | 'disabled';
    onIncomplete: 'log' | 'block' | 'allow';
    maxBytes: NumInput;
    multipart: boolean;
    rawBody: boolean;
    blocklist: string;
    allowlist: string;
  };
  websocket: {
    enabled: boolean;
    originCheck: boolean;
    origins: string;
    maxTextBytes: NumInput;
    maxBinaryBytes: NumInput;
    maxMessagesPerMin: NumInput;
    maxConnections: NumInput;
    scanServerFrames: boolean;
    scanBinaryHashes: boolean;
  };
  siem: { enabled: boolean; webhookUrl: string };
  /** SSRF destination blocklist: dashboard lines and the agent-side file path stay separate. */
  ssrf: { list: string; path: string };
  pathRules: PathRuleDraft[];
}

export interface PolicyOptions {
  /** WebSocket settings exist per application only (app override form). */
  includeWebSocket?: boolean;
}
