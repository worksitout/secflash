// Unit tests for which files are sent: source endings, size and binary skips, exclude globs and
// the server address check.
// Uses: node:test, node:assert, ../../core/files. Used by: npm test (node --test).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { endpointOf, excluded, isSource, MAX_BYTES, skipReason } from '../../core/files';

const DEFAULTS = ['**/node_modules/**', '**/dist/**', '**/build/**', '**/.git/**', '**/vendor/**', '**/*.min.js', '**/*-min.js'];

test('source endings as in the pre-commit hook, plus .env files', () => {
  assert.ok(isSource('src/routes/login.ts'));
  assert.ok(isSource('app\\models\\user.rb'));
  assert.ok(isSource('.env.local'));
  assert.ok(isSource('db/001.SQL'));
  assert.ok(isSource('cmd/server/main.go'));
  assert.ok(isSource('scripts/deploy.sh'));
  assert.ok(!isSource('logo.png'));
  assert.ok(!isSource('README.md'));
});

test('big and binary text is skipped', () => {
  assert.equal(skipReason('ok'), '');
  assert.match(skipReason('a\u0000b'), /not a text file/);
  assert.match(skipReason('x'.repeat(MAX_BYTES + 1)), /over/);
});

test('default excludes', () => {
  assert.ok(excluded('node_modules/x/index.js', DEFAULTS));
  assert.ok(excluded('web/node_modules/x/index.js', DEFAULTS));
  assert.ok(excluded('dist/app.js', DEFAULTS));
  assert.ok(excluded('public/js/jquery.min.js', DEFAULTS));
  assert.ok(excluded('vendor\\lib.php', DEFAULTS));
  assert.ok(!excluded('src/build.ts', DEFAULTS));
  assert.ok(!excluded('src/distance.ts', DEFAULTS));
  assert.ok(!excluded('src/app.js', DEFAULTS));
});

test('glob choices and single characters', () => {
  assert.ok(excluded('a/b.test.ts', ['**/*.{test,spec}.ts']));
  assert.ok(excluded('a/b.spec.ts', ['**/*.{test,spec}.ts']));
  assert.ok(!excluded('a/b.ts', ['**/*.{test,spec}.ts']));
  assert.ok(excluded('v1.py', ['v?.py']));
  assert.ok(!excluded('sub/v1.py', ['v?.py']));
});

test('server address: https anywhere, http only for this computer', () => {
  assert.deepEqual(endpointOf('https://s.example.com'), { endpoint: 'https://s.example.com/api/mcp' });
  assert.deepEqual(endpointOf('https://s.example.com/'), { endpoint: 'https://s.example.com/api/mcp' });
  assert.deepEqual(endpointOf('https://s.example.com/api/mcp'), { endpoint: 'https://s.example.com/api/mcp' });
  assert.deepEqual(endpointOf('http://localhost:3007'), { endpoint: 'http://localhost:3007/api/mcp' });
  assert.deepEqual(endpointOf('http://127.0.0.1:8000'), { endpoint: 'http://127.0.0.1:8000/api/mcp' });
  assert.ok('error' in endpointOf('http://s.example.com'));
  assert.ok('error' in endpointOf('ftp://s.example.com'));
  assert.ok('error' in endpointOf('https://user:pw@s.example.com'));
  assert.ok('error' in endpointOf(''));
  assert.ok('error' in endpointOf('not a url'));
});
