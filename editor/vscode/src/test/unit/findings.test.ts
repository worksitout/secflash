// Unit tests for reading check_file's answer and for the severity to editor level mapping.
// Uses: node:test, node:assert, ../../core/findings. Used by: npm test (node --test).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { levelOf, parseAnswer } from '../../core/findings';

const ROW = {
  line: 12,
  code: 'SF-SEC-704',
  category: 'SQL built from request data',
  severity: 'critical',
  what: 'SQL is built from request data.',
  fix: 'Pass the value as a query parameter.',
  confidence: 'high',
};

test('levels: critical and high are errors, medium a warning, low and info information', () => {
  assert.equal(levelOf('critical'), 'error');
  assert.equal(levelOf('high'), 'error');
  assert.equal(levelOf('medium'), 'warning');
  assert.equal(levelOf('low'), 'information');
  assert.equal(levelOf('info'), 'information');
  assert.equal(levelOf('ok'), null);
});

test('a full answer is read', () => {
  const a = parseAnswer({ path: 'a.ts', language: 'ts', in_scope: true, findings: [ROW], checked_by: [], opengrep: 'ran', complete: true, note: 'n' });
  assert.deepEqual(a.findings, [ROW]);
  assert.equal(a.complete, true);
  assert.equal(a.inScope, true);
  assert.equal(a.opengrep, 'ran');
});

test('bad rows are dropped and a missing line means the whole file', () => {
  const a = parseAnswer({ findings: [null, 3, { ...ROW, severity: 'ok' }, { ...ROW, what: '' }, { ...ROW, line: null }, { ...ROW, line: -1 }] });
  assert.equal(a.findings.length, 2);
  assert.equal(a.findings[0].line, null);
  assert.equal(a.findings[1].line, null);
});

test('complete false and in_scope false are kept', () => {
  const a = parseAnswer({ findings: [], complete: false, in_scope: false });
  assert.equal(a.complete, false);
  assert.equal(a.inScope, false);
});

test('a non-object answer is refused', () => {
  assert.throws(() => parseAnswer('text'));
  assert.throws(() => parseAnswer([]));
});
