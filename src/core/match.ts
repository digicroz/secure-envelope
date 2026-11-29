/**
 * Path rule: exact string, glob (`*` = one segment, `**` = anything), or RegExp.
 * Examples: '/trpc/**', '/rest/health', /\/export$/.
 */
export type PathRule = string | RegExp;

function globToRegExp(glob: string): RegExp {
  let source = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob.charAt(i);
    if (ch === '*') {
      if (glob.charAt(i + 1) === '*') {
        source += '.*';
        i++;
      } else {
        source += '[^/]*';
      }
    } else {
      source += ch.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${source}$`);
}

/** Compiles rules once into a fast matcher. */
export function compilePathRules(rules: readonly PathRule[]): (pathname: string) => boolean {
  const compiled = rules.map((rule) => (typeof rule === 'string' ? globToRegExp(rule) : rule));
  return (pathname) => compiled.some((re) => re.test(pathname));
}
