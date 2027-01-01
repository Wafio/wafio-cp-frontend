/**
 * The named body fields of a tuning exemption (`tuning.target.components` with
 * `effect.skip_semantic_in_target`). A name comes from whoever sent the request,
 * so it is bounded here and made visible before it is shown, always as text.
 */

/** '' = not chosen yet: nothing is left unchecked until the operator picks one. */
export type TuningTargetKind = '' | 'fields' | 'request';

export type FieldKind = 'json' | 'form' | 'multipart';

export const MAX_FIELDS = 8;
const MAX_FIELD_BYTES = 256;
const MAX_SHOWN = 80;

export const FIELD_KINDS: { value: FieldKind; label: string }[] = [
  { value: 'json', label: 'JSON body' },
  { value: 'form', label: 'Form' },
  { value: 'multipart', label: 'Multipart form' },
];

/** Why a component is not a field the control plane takes, or null. */
export function fieldError(component: string): string | null {
  const match = /^(json|form|multipart):([\s\S]*)$/.exec(component);
  if (!match) return 'A field starts with json:, form: or multipart:.';
  const [, kind, name] = match;
  if (kind === 'json' ? !name.startsWith('/') || /~(?![01])/.test(name) : !name) {
    return kind === 'json' ? 'Write the name in the JSON body, with ~1 for a / inside a name.' : 'Enter the name of the field.';
  }
  if (new TextEncoder().encode(component).length > MAX_FIELD_BYTES) return `A field name is at most ${MAX_FIELD_BYTES} bytes.`;
  return null;
}

/** The usable field names of an untrusted list: well formed, unique, at most eight. */
export function cleanFields(list: unknown): string[] {
  if (!Array.isArray(list)) return [];
  const fields = list.filter((c): c is string => typeof c === 'string' && fieldError(c) === null);
  return [...new Set(fields)].slice(0, MAX_FIELDS);
}

/** The component of a typed name. A JSON name without a leading slash is a path from the top of the body. */
export function toField(kind: FieldKind, name: string): string {
  const value = name.trim();
  if (!value) return '';
  return kind === 'json' ? `json:${value.startsWith('/') ? '' : '/'}${value}` : `${kind}:${value}`;
}

/** Untrusted text for display: control, zero-width and direction characters are written out, long text is cut. */
export function shownText(value: string, max = MAX_SHOWN): string {
  const visible = value.replace(
    /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
  return visible.length > max ? `${visible.slice(0, max)}…` : visible;
}

/** `json:/content` as `field "content" of the JSON body`. */
export function fieldPhrase(component: string): string {
  const at = component.indexOf(':');
  const kind = component.slice(0, at);
  const name = component.slice(at + 1);
  if (kind === 'json') return `field "${shownText(name.slice(1))}" of the JSON body`;
  return `field "${shownText(name)}" of the ${kind === 'form' ? 'form' : 'multipart form'}`;
}

export function fieldLabel(component: string): string {
  const phrase = fieldPhrase(component);
  return phrase[0].toUpperCase() + phrase.slice(1);
}

export interface TuningEffectState {
  target: TuningTargetKind;
  fields: string[];
  /** Engine labels, not keys. */
  engines: string[];
  everyEngine?: boolean;
  logOnly?: boolean;
}

/** What is no longer checked and what still is, in plain sentences. */
export function effectSentences(s: TuningEffectState): string[] {
  if (s.target === 'fields') {
    if (!s.fields.length) return ['No field is named yet.'];
    if (!s.engines.length) return ['No engine is picked yet.'];
    return [
      `No longer checked: what is written in ${s.fields.map(fieldPhrase).join(' and ')}, by these engines: ${s.engines.join(', ')}.`,
      `Still checked: every other field, the address, headers, cookies and uploads, and ${s.fields.length === 1 ? 'this field' : 'these fields'} by the other engines. A body that is broken or holds a name twice is checked in full.`,
    ];
  }
  if (s.target !== 'request') return [];
  const out: string[] = [];
  if (s.everyEngine) out.push('No longer checked: the whole request, by every engine.');
  else if (s.engines.length) {
    out.push(`No longer checked: the whole request (body, address, headers and cookies), by these engines: ${s.engines.join(', ')}.`, 'Still checked: the whole request, by the other engines.');
  }
  if (s.logOnly) out.push('A detection anywhere in the request is recorded, not blocked.');
  return out;
}

/** Addresses that commonly take requests from visitors who are not signed in. */
const PUBLIC_PATH = /wp-comments-post\.php|admin-ajax\.php|xmlrpc\.php|comment|contact|register|signup/i;

/** The warning for an address anyone may be able to send to, or ''. `signedIn` is known only for a decision. */
export function publicWarning(paths: string[], signedIn?: boolean): string {
  if (paths.some((p) => PUBLIC_PATH.test(p))) return 'Anyone can send to this address without signing in, so this applies to anyone.';
  if (signedIn === false) return 'This request carried no sign-in cookie that WAFio knows. If visitors who are not signed in can use this address, anyone can send there.';
  return '';
}

export const OLD_AGENT_NOTE = 'Needs WAF agent 2.4.0. An older agent does not apply the exemption: requests are still refused there.';
