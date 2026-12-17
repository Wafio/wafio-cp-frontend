import type { PathTuningForm } from '../../waf-config';
import type { SemanticKey, StoredEngineAction } from './engines';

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
export type ChallengeType = 'js_challenge' | 'adaptive' | 'click_puzzle' | 'turnstile' | 'hcaptcha';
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
  rateLimit: { maxRequests: NumInput; windowSec: NumInput } | null;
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
  fieldRules: { field: string; source: FieldSource; action: FieldAction; aesKey: string; methods: string[] }[];
  responseDecryptAes: string;
  responseFieldRules: { field: string; aesKey: string }[];
  tuning: PathTuningForm;
}

export interface PolicyDraft {
  engines: { inspectionOff: boolean; scanAllHeaders: boolean; recordWeakDetections: boolean };
  semantic: Record<SemanticKey, SemanticDraft>;
  geo: { allowIps: string; blockIps: string; allowCountries: string; blockCountries: string };
  /** target: "waf" (default, also when the key is absent) or "kernel"; any other stored text is kept so validation names it. */
  blockPolicy: { enabled: boolean; afterN: NumInput; durationSec: NumInput; keyFields: string; target: string };
  flood: { enabled: boolean; maxRequests: NumInput; windowSec: NumInput; keyFields: string; allowIps: string };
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
  };
  challenge: {
    enabled: boolean;
    type: ChallengeType;
    siteKey: string;
    secretKey: string;
    cookieTTL: NumInput;
    trigger: 'always' | 'on_bot_detect';
    simulation: boolean;
    ipRepEnabled: boolean;
    ipRepLevel1Block: boolean;
    ipRepLevel2Block: boolean;
    allowLocalIPs: boolean;
    powDifficulty: number;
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
