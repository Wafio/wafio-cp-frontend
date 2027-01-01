export type PathMatchKind = 'prefix' | 'exact' | 'regex';

/**
 * Why no request path can match the pattern, '' when one can. A rule is compared with the cleaned, decoded
 * path, and the control plane refuses the same patterns in a save.
 */
export function unmatchableNote(path: string, match: PathMatchKind): string {
  let pattern = path.trim();
  if (!pattern) return '';
  if (match === 'regex') {
    if (!pattern.endsWith('/$') || pattern.includes('|')) return '';
    try {
      return new RegExp(pattern).test('/') ? '' : 'No request path ends with "/" except "/" itself, so this pattern matches nothing.';
    } catch {
      return '';
    }
  }
  if (match === 'prefix') {
    pattern = pattern.replace(/\/+$/, '');
    if (!pattern) return '';
  }
  if (!pattern.startsWith('/')) return 'Requests are matched as absolute paths. Start the pattern with /.';
  if (pattern.includes('//')) return 'Repeated / are removed from a request path before matching. Use one.';
  if (match === 'exact' && pattern.length > 1 && pattern.endsWith('/')) return 'A trailing / is removed from a request path before matching. Drop it from an exact path.';
  if (/\/\.\.?(\/|$)/.test(pattern)) return '. and .. segments are resolved before matching. Drop them from the pattern.';
  if (pattern.includes(';')) return 'Path parameters (;…) are stripped from requests before matching. Drop them from the pattern.';
  if (/%[0-9a-f]{2}/i.test(pattern)) return 'Paths are matched decoded. Write the characters themselves instead of %XX.';
  return '';
}

/** A regular expression that ends like a file name, such as \.css$ or \.(css|js)$. The WAF agent reads patterns the same way. */
export function isFileEnding(path: string, match: PathMatchKind): boolean {
  return match === 'regex' && /\\\.(\w[\w?]*|\((\?:)?[\w|?]+\))\$$/.test(path.trim());
}

/** For a rule that exempts by file ending without checking the script: on FastCGI such a path can still run one. */
export function fileEndingNote(path: string, match: PathMatchKind, restrictive: boolean, matchScript = false): string {
  if (restrictive || matchScript || !isFileEnding(path, match)) return '';
  return 'On a FastCGI application such as a PHP site, a path like /x.css or /index.php/x.css can run the index script. An exemption by file ending covers that request too.';
}
