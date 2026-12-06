// Which files are sent and where to: the source file endings (the languages the code scan's
// readers take, worker/jobs/code_patterns TOOL_LANGS; the same list as the git pre-commit hook,
// api/app/agent_roles/write/precommit_hook.py, and the agent hook, cli/secflash_cli/edit_hook.py),
// the size cap, the exclude globs, and the server address check (https, or http only for this
// computer).
// Uses: nothing. Used by: src/checker.ts, src/extension.ts, src/test/unit/files.test.ts.

export const ENDINGS = [
  '.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte',
  '.rb', '.rake', '.php', '.java', '.kt', '.cs', '.rs', '.swift', '.m', '.mm', '.sql',
  '.erb', '.haml', '.slim', '.twig', '.cshtml', '.razor', '.yaml', '.yml',
  '.go', '.ex', '.exs', '.c', '.h', '.cc', '.cpp', '.hpp', '.dart', '.scala', '.lua', '.vb',
  '.clj', '.cljs', '.cls', '.trigger', '.sh', '.bash', '.pl', '.pm', '.cr', '.r',
];
export const MAX_BYTES = 512_000; // check_file's own cap

/** Whether a path (with / or \) names a source file the check reads. */
export function isSource(path: string): boolean {
  const name = path.replace(/\\/g, '/').split('/').pop() || '';
  const lower = name.toLowerCase();
  return ENDINGS.some((e) => lower.endsWith(e)) || name.startsWith('.env');
}

/** Why a file's text isn't sent, or '' when it can be. */
export function skipReason(text: string): string {
  if (text.includes('\u0000')) return 'not a text file';
  if (Buffer.byteLength(text, 'utf8') > MAX_BYTES) return `over ${MAX_BYTES.toLocaleString('en')} bytes`;
  return '';
}

/** A glob as a regular expression: ** any folders, * and ? within one name, {a,b} choices. */
export function globToRegExp(glob: string): RegExp {
  let re = '';
  const g = glob.replace(/\\/g, '/');
  let depth = 0;
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*') {
      if (g[i + 1] === '*') {
        i++;
        if (g[i + 1] === '/') {
          i++;
          re += '(?:.*/)?';
        } else {
          re += '.*';
        }
      } else {
        re += '[^/]*';
      }
    } else if (c === '?') {
      re += '[^/]';
    } else if (c === '{') {
      depth++;
      re += '(?:';
    } else if (c === '}' && depth > 0) {
      depth--;
      re += ')';
    } else if (c === ',' && depth > 0) {
      re += '|';
    } else {
      re += c.replace(/[.+^$()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${re}$`, process.platform === 'win32' ? 'i' : '');
}

/** Whether a workspace-relative path matches any of the globs. */
export function excluded(relPath: string, globs: readonly string[]): boolean {
  const p = relPath.replace(/\\/g, '/');
  return globs.some((g) => typeof g === 'string' && g.trim() !== '' && globToRegExp(g.trim()).test(p));
}

const LOCAL = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

/** The MCP endpoint for a server address, or an error saying what is wrong with it. */
export function endpointOf(serverUrl: string): { endpoint: string } | { error: string } {
  const raw = serverUrl.trim();
  if (!raw) return { error: 'No SecFlash address set (secflash.serverUrl).' };
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { error: 'The SecFlash address is not a web address.' };
  }
  if (u.username || u.password) return { error: 'Leave the name and password out of the SecFlash address.' };
  if (u.protocol === 'http:' && !LOCAL.has(u.hostname)) {
    return { error: 'The SecFlash address must start with https:// (http:// only for localhost).' };
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    return { error: 'The SecFlash address must start with https://.' };
  }
  const base = `${u.origin}${u.pathname}`.replace(/\/+$/, '');
  const endpoint = base.endsWith('/api/mcp') ? base : `${base}/api/mcp`;
  return { endpoint };
}
