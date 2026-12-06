// Unit tests for "Fix with my agent": the request text, the command template split into a program
// and arguments with the request as one argument, and the Windows batch-file refusal.
// Uses: node:test, node:assert, ../../core/request. Used by: npm test (node --test).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Finding } from '../../core/findings';
import { argvFor, buildRequest, CLOSING, type Lookup, MAX_IN_REQUEST, splitCommand, unsafeProgram } from '../../core/request';

const F: Finding = {
  line: 12,
  code: 'SF-SEC-704',
  category: 'SQL',
  severity: 'critical',
  what: 'SQL is built from request data.',
  fix: 'Pass the value as a query parameter.',
  confidence: 'high',
};

test('one finding: file, line, code, what, fix and the closing line', () => {
  const r = buildRequest('src/db.ts', [F]);
  assert.equal(
    r,
    'SecFlash found a problem in src/db.ts:\n\n' +
      '- Line 12, SF-SEC-704 (critical): SQL is built from request data. Fix: Pass the value as a query parameter.\n\n' +
      CLOSING,
  );
});

test('several findings are sorted by line; a key comes through as SecFlash masked it', () => {
  const key: Finding = { ...F, line: 3, code: 'SF-SEC-709', what: 'A key is in the code: sk_l****abcd.', fix: '' };
  const r = buildRequest('a.ts', [F, key, { ...F, line: null }]);
  const lines = r.split('\n');
  assert.equal(lines[0], 'SecFlash found 3 problems in a.ts:');
  assert.match(lines[2], /^- Whole file/);
  assert.equal(lines[3], '- Line 3, SF-SEC-709 (critical): A key is in the code: sk_l****abcd.');
  assert.match(lines[4], /^- Line 12/);
});

test('past the cap the rest are counted', () => {
  const many = Array.from({ length: MAX_IN_REQUEST + 5 }, (_, i) => ({ ...F, line: i + 1 }));
  const r = buildRequest('a.ts', many);
  assert.match(r, /And 5 more/);
  assert.equal(r.split('\n').filter((l) => l.startsWith('- Line')).length, MAX_IN_REQUEST);
});

test('splitCommand keeps quoted words', () => {
  assert.deepEqual(splitCommand('claude {prompt}'), ['claude', '{prompt}']);
  assert.deepEqual(splitCommand(`"C:\\Program Files\\Agent\\agent.exe" --model 'big one' {prompt}`), [
    'C:\\Program Files\\Agent\\agent.exe',
    '--model',
    'big one',
    '{prompt}',
  ]);
  assert.deepEqual(splitCommand('a ""'), ['a', '']);
  assert.throws(() => splitCommand('a "b'));
});

test('the request is one argument, never split or run through a shell', () => {
  const prompt = 'Fix it; rm -rf / && echo "x" $(whoami)\nsecond line';
  assert.deepEqual(argvFor('claude {prompt}', prompt), { program: 'claude', args: [prompt] });
  assert.deepEqual(argvFor('codex --full-auto {prompt}', prompt), { program: 'codex', args: ['--full-auto', prompt] });
  assert.deepEqual(argvFor('agent --message={prompt}', 'p'), { program: 'agent', args: ['--message=p'] });
  assert.deepEqual(argvFor('agent', 'p'), { program: 'agent', args: ['p'] });
  assert.throws(() => argvFor('', 'p'));
  assert.throws(() => argvFor('{prompt}', 'p'));
});

function fakeWindows(files: string[]): Lookup {
  return {
    platform: 'win32',
    pathVar: 'C:\\bin;C:\\npm',
    pathExt: '.COM;.EXE;.BAT;.CMD',
    isFile: (p) => files.includes(p),
  };
}

test('on Windows a batch file is refused, an .exe is fine', () => {
  assert.match(unsafeProgram('codex', fakeWindows(['C:\\npm\\codex.CMD'])), /batch file/);
  assert.equal(unsafeProgram('claude', fakeWindows(['C:\\bin\\claude.EXE', 'C:\\npm\\claude.CMD'])), '');
  assert.match(unsafeProgram('C:\\npm\\x.bat', fakeWindows(['C:\\npm\\x.bat'])), /batch file/);
  assert.equal(unsafeProgram('missing', fakeWindows([])), '');
  assert.equal(unsafeProgram('codex', { ...fakeWindows(['C:\\npm\\codex.CMD']), platform: 'linux' }), '');
});
