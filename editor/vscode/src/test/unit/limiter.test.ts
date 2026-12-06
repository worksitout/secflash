// Unit tests for the sliding-window rate limiter.
// Uses: node:test, node:assert, ../../core/limiter. Used by: npm test (node --test).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { RateLimiter } from '../../core/limiter';

test('28 a minute, then a place frees as the oldest leaves the window', () => {
  const r = new RateLimiter();
  for (let i = 0; i < 28; i++) assert.ok(r.tryTake(1000 + i));
  assert.equal(r.tryTake(2000), false);
  assert.equal(r.waitMs(2000), 59_000);
  assert.equal(r.tryTake(61_000), true); // the take at 1000 has left
  assert.equal(r.tryTake(61_000), false);
});

test('fill holds every place for a full window', () => {
  const r = new RateLimiter(3, 100);
  assert.ok(r.tryTake(0));
  r.fill(50);
  assert.equal(r.tryTake(60), false);
  assert.equal(r.waitMs(60), 40); // the take at 0 leaves at 100
  assert.ok(r.tryTake(100));
  assert.equal(r.tryTake(100), false);
  assert.ok(r.tryTake(150));
});
