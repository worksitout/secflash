// "Fix with my agent": the request text sent to the person's agent (the file, each finding's line,
// code, what and fix, then how to finish), and the agent command template split into a program and
// its arguments, with {prompt} as one argument, so nothing goes through a shell. On Windows a
// batch file (.cmd, .bat) is refused: Windows would read the request through cmd.exe.
// Uses: node:fs, node:path, ./findings. Used by: src/agent.ts, src/test/unit/request.test.ts.

import { statSync } from 'node:fs';
import * as path from 'node:path';
import type { Finding } from './findings';

export const MAX_IN_REQUEST = 40; // findings per request; the rest are counted
export const CLOSING = 'Change only what is needed, then save; SecFlash checks the file again on save.';
export const PROMPT = '{prompt}';

function oneLine(s: string): string {
  return s.replace(/\s+/g, ' ').trim();
}

/** The request text for these findings in one file. */
export function buildRequest(filePath: string, findings: readonly Finding[]): string {
  const sorted = [...findings].sort((a, b) => (a.line ?? 0) - (b.line ?? 0));
  const shown = sorted.slice(0, MAX_IN_REQUEST);
  const lines = [
    shown.length === 1
      ? `SecFlash found a problem in ${filePath}:`
      : `SecFlash found ${findings.length} problems in ${filePath}:`,
    '',
  ];
  for (const f of shown) {
    const where = f.line ? `Line ${f.line}` : 'Whole file';
    const fix = f.fix ? ` Fix: ${oneLine(f.fix)}` : '';
    lines.push(`- ${where}, ${f.code || 'SecFlash'} (${f.severity}): ${oneLine(f.what)}${fix}`);
  }
  if (sorted.length > shown.length) {
    lines.push(`- And ${sorted.length - shown.length} more; run Fix all in this file again after this round.`);
  }
  lines.push('', CLOSING);
  return lines.join('\n');
}

/** A command line split into words: spaces separate them, '...' and "..." keep spaces, and a
 * backslash before a quote keeps the quote. */
export function splitCommand(template: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: string | null = null;
  let started = false;
  for (let i = 0; i < template.length; i++) {
    const c = template[i];
    if (quote) {
      if (c === quote) quote = null;
      else if (c === '\\' && template[i + 1] === quote) cur += template[++i];
      else cur += c;
    } else if (c === '"' || c === "'") {
      quote = c;
      started = true;
    } else if (/\s/.test(c)) {
      if (started) out.push(cur);
      cur = '';
      started = false;
    } else {
      cur += c;
      started = true;
    }
  }
  if (quote) throw new Error('The agent command has a quote that is never closed.');
  if (started) out.push(cur);
  return out;
}

/** The program and its arguments for the agent command, with the request in place of {prompt}
 * (or added as the last argument when the template has no {prompt}). */
export function argvFor(template: string, prompt: string): { program: string; args: string[] } {
  const words = splitCommand(template);
  if (!words.length || words[0] === PROMPT) {
    throw new Error('Set SecFlash: Agent Command to your agent\'s command, such as claude {prompt}.');
  }
  let used = false;
  const args = words.slice(1).map((w) => {
    if (!w.includes(PROMPT)) return w;
    used = true;
    return w.split(PROMPT).join(prompt);
  });
  if (!used) args.push(prompt);
  return { program: words[0], args };
}

export interface Lookup {
  platform: NodeJS.Platform;
  pathVar: string;
  pathExt: string;
  isFile(p: string): boolean;
}

export const realLookup: Lookup = {
  platform: process.platform,
  pathVar: process.env.PATH || process.env.Path || '',
  pathExt: process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD',
  isFile: (p) => {
    try {
      return statSync(p).isFile();
    } catch {
      return false;
    }
  },
};

/** Where Windows would find the program (PATH and PATHEXT), or null; on other systems null. */
export function windowsProgram(program: string, look: Lookup): string | null {
  if (look.platform !== 'win32') return null;
  const exts = look.pathExt.split(';').filter(Boolean);
  const hasExt = path.win32.extname(program) !== '';
  const names = hasExt ? [program] : exts.map((e) => program + e);
  const dirs = /[\\/]/.test(program) ? [''] : ['', ...look.pathVar.split(';').filter(Boolean)];
  for (const dir of dirs) {
    for (const name of names) {
      const full = dir ? path.win32.join(dir, name) : name;
      if (look.isFile(full)) return full;
    }
  }
  return null;
}

/** Why the program can't be run safely with the request as an argument, or ''. */
export function unsafeProgram(program: string, look: Lookup = realLookup): string {
  const found = windowsProgram(program, look);
  if (found && /\.(cmd|bat)$/i.test(found)) {
    return (
      `${program} is a batch file (${path.win32.basename(found)}). Windows would pass the request ` +
      'through cmd.exe, which can read parts of it as commands. Point SecFlash: Agent Command at ' +
      "the agent's .exe, or set SecFlash: Agent to copy."
    );
  }
  return '';
}
