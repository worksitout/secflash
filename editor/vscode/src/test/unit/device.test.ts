// Unit tests for signing in with the browser: the start call (client, name, the CSRF header), the
// link (SecFlash's own, or built when it isn't a web address), waiting while pending, slowing
// down, the token returned, denied and expired as plain errors, cancelling, an older SecFlash.
// Uses a fake fetch and a fake clock; no browser, no network.
// Uses: node:test, node:assert, ../../core/device. Used by: npm test (node --test).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { baseOf, linkFor, SignInError, start, type Started, type Waiting, waitForToken } from '../../core/device';
import type { FetchLike } from '../../core/mcp';

const BASE = 'https://secflash.example';
const TOKEN = 'sfm_vscodeSignIn_123';

type Reply = [number, Record<string, unknown>];

function fake(polls: Reply[], startReply: Reply = [200, {
  device_code: 'dev-1',
  user_code: 'BCDF-GHJK',
  verify_url: `${BASE}/device?code=BCDF-GHJK`,
  expires_in: 600,
  interval: 5,
}]) {
  const seen: { url: string; headers: Record<string, string>; body: unknown }[] = [];
  let i = 0;
  const fetchFn: FetchLike = async (url, init) => {
    seen.push({ url, headers: init.headers, body: JSON.parse(init.body) });
    const [status, doc] = url.endsWith('/api/device/start') ? startReply : polls[Math.min(i++, polls.length - 1)];
    return { status, headers: { get: () => 'application/json' }, text: async () => JSON.stringify(doc) };
  };
  return { seen, fetchFn };
}

function clock(cancelAfter = Infinity): Waiting & { slept: number[] } {
  let now = 0;
  const slept: number[] = [];
  return {
    slept,
    sleep: async (s) => {
      slept.push(s);
      now += s * 1000;
    },
    now: () => now,
    cancelled: () => slept.length > cancelAfter,
  };
}

const STARTED: Started = { deviceCode: 'dev-1', userCode: 'BCDF-GHJK', link: '', interval: 5, expiresIn: 600 };
const PENDING: Reply = [400, { error: 'authorization_pending' }];

test('baseOf takes the MCP endpoint back to the address', () => {
  assert.equal(baseOf(`${BASE}/api/mcp`), BASE);
  assert.equal(baseOf(`${BASE}/`), BASE);
});

test('start sends the client and name with the CSRF header, and gives the link', async () => {
  const { seen, fetchFn } = fake([]);
  const s = await start(fetchFn, BASE, 'studio-laptop');
  assert.deepEqual(seen[0].body, { client: 'vscode', name: 'studio-laptop' });
  assert.equal(seen[0].url, `${BASE}/api/device/start`);
  assert.equal(seen[0].headers['X-SecFlash'], '1');
  assert.equal(s.userCode, 'BCDF-GHJK');
  assert.equal(s.link, `${BASE}/device?code=BCDF-GHJK`);
  assert.equal(s.interval, 5);
});

test('a link that is not a web address is built from the address instead', () => {
  assert.equal(linkFor(BASE, 'javascript:alert(1)', 'BCDF-GHJK'), `${BASE}/device?code=BCDF-GHJK`);
  assert.equal(linkFor(BASE, undefined, 'BCDF-GHJK'), `${BASE}/device?code=BCDF-GHJK`);
});

test('an older SecFlash and a refusal say so', async () => {
  await assert.rejects(start(fake([], [404, {}]).fetchFn, BASE, 'pc'), /Set token/);
  await assert.rejects(start(fake([], [429, { detail: 'Too many sign-ins.' }]).fetchFn, BASE, 'pc'), /Too many sign-ins/);
});

test('waits while pending, slows down when told, then returns the token', async () => {
  const { seen, fetchFn } = fake([PENDING, [400, { error: 'slow_down', interval: 10 }], PENDING, [200, { token: TOKEN }]]);
  const w = clock();
  assert.equal(await waitForToken(fetchFn, BASE, STARTED, w), TOKEN);
  assert.deepEqual(w.slept, [5, 5, 10, 10]);
  assert.ok(seen.every((s) => (s.body as { device_code: string }).device_code === 'dev-1'));
});

test('denied and expired are plain errors', async () => {
  await assert.rejects(waitForToken(fake([[400, { error: 'access_denied' }]]).fetchFn, BASE, STARTED, clock()), (e: unknown) => {
    assert.ok(e instanceof SignInError && /denied/.test(e.message));
    return true;
  });
  await assert.rejects(waitForToken(fake([[400, { error: 'expired_token' }]]).fetchFn, BASE, STARTED, clock()), /expired/);
});

test('gives up when the code runs out', async () => {
  const { seen, fetchFn } = fake([PENDING]);
  await assert.rejects(waitForToken(fetchFn, BASE, STARTED, clock()), /expired/);
  assert.equal(seen.length, 120); // 600 s at 5 s
});

test('cancelling stops waiting without a token', async () => {
  const { seen, fetchFn } = fake([PENDING]);
  assert.equal(await waitForToken(fetchFn, BASE, STARTED, clock(2)), null);
  assert.equal(seen.length, 2);
});
