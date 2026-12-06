// Unit tests for CheckRunner: one check per burst of saves, no resend of checked text, the 28 a
// minute cap with the newest version waiting, retry when SecFlash can't be reached, and a server
// limit or a denied token. Uses a fake clock and a fake check.
// Uses: node:test, node:assert, ../../core/runner, ../../core/mcp, ../../core/limiter.
// Used by: npm test (node --test).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { CheckAnswer } from '../../core/findings';
import { RateLimiter } from '../../core/limiter';
import { McpError } from '../../core/mcp';
import { CheckRunner, type Clock, type Job, type RunnerState } from '../../core/runner';

class FakeClock implements Clock {
  t = 0;
  private timers: { at: number; fn: () => void; id: number }[] = [];
  private next = 0;
  now(): number {
    return this.t;
  }
  set(fn: () => void, ms: number): unknown {
    const id = ++this.next;
    this.timers.push({ at: this.t + ms, fn, id });
    return id;
  }
  clear(h: unknown): void {
    this.timers = this.timers.filter((x) => x.id !== h);
  }
  /** Move time on, running due timers in order. */
  async advance(ms: number): Promise<void> {
    const end = this.t + ms;
    for (;;) {
      this.timers.sort((a, b) => a.at - b.at);
      const due = this.timers[0];
      if (!due || due.at > end) break;
      this.timers.shift();
      this.t = due.at;
      due.fn();
      await flush();
    }
    this.t = end;
    await flush();
  }
}

async function flush(): Promise<void> {
  for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
}

const CLEAN: CheckAnswer = { findings: [], complete: true, inScope: true, opengrep: 'ran', language: 'ts', note: '' };

function setup(check?: (job: Job) => Promise<CheckAnswer>, limiter = new RateLimiter()) {
  const clock = new FakeClock();
  const sent: Job[] = [];
  const results: string[] = [];
  const failures: string[] = [];
  let last: RunnerState | null = null;
  const runner = new CheckRunner(
    {
      check: async (job) => {
        sent.push(job);
        return check ? check(job) : CLEAN;
      },
      result: (key) => results.push(key),
      failed: (key, m) => failures.push(`${key}: ${m}`),
      state: (s) => {
        last = s;
      },
    },
    limiter,
    clock,
  );
  return { clock, runner, sent, results, failures, state: () => last as RunnerState | null };
}

const job = (key: string, content: string): Job => ({ key, path: `${key}.ts`, content });

test('a burst of saves sends one check, of the last text, after 1.5 s', async () => {
  const s = setup();
  s.runner.saved(job('a', 'v1'));
  await s.clock.advance(1000);
  s.runner.saved(job('a', 'v2'));
  await s.clock.advance(1000);
  assert.equal(s.sent.length, 0);
  await s.clock.advance(600);
  assert.deepEqual(s.sent.map((j) => j.content), ['v2']);
  assert.deepEqual(s.results, ['a']);
});

test('the same text is not sent twice; checkNow sends it anyway', async () => {
  const s = setup();
  s.runner.saved(job('a', 'same'));
  await s.clock.advance(2000);
  s.runner.saved(job('a', 'same'));
  await s.clock.advance(2000);
  assert.equal(s.sent.length, 1);
  s.runner.checkNow(job('a', 'same'));
  await s.clock.advance(0);
  assert.equal(s.sent.length, 2);
});

test('an incomplete answer is sent again on the next save', async () => {
  const s = setup(async () => ({ ...CLEAN, complete: false }));
  s.runner.saved(job('a', 'x'));
  await s.clock.advance(2000);
  s.runner.saved(job('a', 'x'));
  await s.clock.advance(2000);
  assert.equal(s.sent.length, 2);
});

test('past 28 a minute files wait, newest version only, then go', async () => {
  const s = setup();
  for (let i = 0; i < 28; i++) s.runner.checkNow(job(`f${i}`, 'x'));
  await s.clock.advance(0);
  assert.equal(s.sent.length, 28);
  s.runner.checkNow(job('late', 'old'));
  s.runner.checkNow(job('late', 'new'));
  await s.clock.advance(0);
  assert.equal(s.sent.length, 28);
  assert.equal(s.state()?.waiting, 1);
  await s.clock.advance(60_000);
  assert.equal(s.sent.length, 29);
  assert.equal(s.sent[28].content, 'new');
  assert.equal(s.state()?.waiting, 0);
});

test('not reachable: the problem is shown, the file retried after a pause', async () => {
  let fail = true;
  const s = setup(async () => {
    if (fail) throw new McpError("Can't reach SecFlash", 'unreachable');
    return CLEAN;
  });
  s.runner.checkNow(job('a', 'x'));
  await s.clock.advance(0);
  assert.equal(s.state()?.problem, 'unreachable');
  assert.equal(s.state()?.waiting, 1);
  fail = false;
  await s.clock.advance(15_000);
  assert.equal(s.sent.length, 2);
  assert.equal(s.state()?.problem, '');
  assert.deepEqual(s.results, ['a']);
});

test("the server's own limit fills the window and the file waits", async () => {
  let calls = 0;
  const s = setup(async () => {
    calls++;
    if (calls === 1) throw new McpError('This token checked files 30 times in the last minute. Wait a moment.', 'refused');
    return CLEAN;
  });
  s.runner.checkNow(job('a', 'x'));
  await s.clock.advance(0);
  assert.equal(s.state()?.waiting, 1);
  await s.clock.advance(59_000);
  assert.equal(calls, 1);
  await s.clock.advance(1_000);
  assert.equal(calls, 2);
});

test('a denied token stops; a refused file is reported and not resent', async () => {
  const denied = setup(async () => {
    throw new McpError('SecFlash refused the token', 'denied');
  });
  denied.runner.checkNow(job('a', 'x'));
  await denied.clock.advance(60_000);
  assert.equal(denied.sent.length, 1);
  assert.equal(denied.state()?.problem, 'denied');

  const big = setup(async () => {
    throw new McpError('The file is 600,000 bytes; at most 512,000 are checked.', 'refused');
  });
  big.runner.saved(job('a', 'x'));
  await big.clock.advance(2000);
  big.runner.saved(job('a', 'x'));
  await big.clock.advance(2000);
  assert.equal(big.sent.length, 1);
  assert.equal(big.failures.length, 1);
});

test('forget drops a waiting save', async () => {
  const s = setup();
  s.runner.saved(job('a', 'x'));
  s.runner.forget('a');
  await s.clock.advance(5000);
  assert.equal(s.sent.length, 0);
});

test('at most two checks run at once; a newer save waits for its own file', async () => {
  const gates: (() => void)[] = [];
  const s = setup(() => new Promise((r) => gates.push(() => r(CLEAN))));
  s.runner.checkNow(job('a', '1'));
  s.runner.checkNow(job('b', '1'));
  s.runner.checkNow(job('c', '1'));
  s.runner.checkNow(job('a', '2'));
  await s.clock.advance(0);
  assert.deepEqual(s.sent.map((j) => `${j.key}${j.content}`), ['a1', 'b1']);
  gates.shift()?.();
  await s.clock.advance(0);
  assert.deepEqual(s.sent.map((j) => `${j.key}${j.content}`), ['a1', 'b1', 'c1']);
  gates.shift()?.();
  await s.clock.advance(0);
  assert.deepEqual(s.sent.map((j) => `${j.key}${j.content}`), ['a1', 'b1', 'c1', 'a2']);
});
