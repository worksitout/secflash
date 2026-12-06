// Decides when a saved file is sent to check_file: a pause after the last save of each file (a burst
// of saves sends one check), no resend of text already checked, at most 28 files a minute (past
// that, the newest version of each file waits), at most 2 checks at once, and a pause and retry
// when SecFlash can't be reached or is busy. No VS Code here, so it runs under node --test.
// Uses: node:crypto, ./findings, ./limiter, ./mcp (McpError). Used by: src/extension.ts, tests.

import { createHash } from 'node:crypto';
import type { CheckAnswer } from './findings';
import { RateLimiter } from './limiter';
import { McpError } from './mcp';

export interface Job {
  key: string; // the document's identity (its URI)
  path: string; // relative to the workspace folder, sent to SecFlash
  content: string;
  appId?: number | null; // the SecFlash app whose code scope applies
  force?: boolean; // checked even when the text was checked before
}

export interface Clock {
  now(): number;
  set(fn: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

export const realClock: Clock = {
  now: () => Date.now(),
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
};

export type Problem = '' | 'unreachable' | 'denied';

export interface RunnerState {
  waiting: number; // files queued for a free place
  running: number;
  problem: Problem;
  detail: string; // why, for the tooltip; never holds the token
}

export interface RunnerHooks {
  check(job: Job): Promise<CheckAnswer>;
  result(key: string, answer: CheckAnswer): void;
  /** SecFlash would not check this file (too big, not text, check failed). */
  failed(key: string, message: string): void;
  state(state: RunnerState): void;
}

interface Queued extends Job {
  hash: string;
}

const SERVER_LIMIT = 'times in the last minute';
const SERVER_BUSY = 'is busy';

export function digest(path: string, content: string): string {
  return createHash('sha256').update(path).update('\u0000').update(content).digest('hex');
}

export class CheckRunner {
  debounceMs = 1500;
  maxRunning = 2;
  retryMs = 15_000;
  private readonly timers = new Map<string, unknown>();
  private readonly pending = new Map<string, Queued>();
  private readonly running = new Set<string>();
  private readonly hashes = new Map<string, string>();
  private wake: unknown = null;
  private pausedUntil = 0;
  private problem: Problem = '';
  private detail = '';

  constructor(
    private readonly hooks: RunnerHooks,
    readonly limiter = new RateLimiter(),
    private readonly clock: Clock = realClock,
  ) {}

  /** A file was saved: check it once its saves stop for debounceMs. */
  saved(job: Job): void {
    this.cancelTimer(job.key);
    const handle = this.clock.set(() => {
      this.timers.delete(job.key);
      this.enqueue(job);
    }, this.debounceMs);
    this.timers.set(job.key, handle);
  }

  /** Check a file now (the Check this file command), even if its text was checked before. */
  checkNow(job: Job): void {
    this.cancelTimer(job.key);
    this.enqueue({ ...job, force: true });
  }

  /** A file was closed: drop what is waiting for it and what is known about it. */
  forget(key: string): void {
    this.cancelTimer(key);
    this.pending.delete(key);
    this.hashes.delete(key);
    this.emit();
  }

  /** The server or token changed: everything gets checked again and old problems are cleared. */
  reset(): void {
    this.hashes.clear();
    this.pausedUntil = 0;
    this.problem = '';
    this.detail = '';
    this.pump();
  }

  get state(): RunnerState {
    return { waiting: this.pending.size, running: this.running.size, problem: this.problem, detail: this.detail };
  }

  private cancelTimer(key: string): void {
    const t = this.timers.get(key);
    if (t !== undefined) this.clock.clear(t);
    this.timers.delete(key);
  }

  private enqueue(job: Job): void {
    const hash = digest(job.path, job.content);
    if (!job.force && this.hashes.get(job.key) === hash) return;
    this.pending.delete(job.key); // the newest version goes to the back of the line
    this.pending.set(job.key, { ...job, hash });
    this.pump();
  }

  private sleepUntil(at: number): void {
    if (this.wake !== null) this.clock.clear(this.wake);
    this.wake = this.clock.set(() => {
      this.wake = null;
      this.pump();
    }, Math.max(0, at - this.clock.now()));
  }

  private pump(): void {
    const now = this.clock.now();
    if (now < this.pausedUntil) {
      if (this.pending.size) this.sleepUntil(this.pausedUntil);
      this.emit();
      return;
    }
    for (const [key, job] of [...this.pending]) {
      if (this.running.size >= this.maxRunning) break;
      if (this.running.has(key)) continue; // its newer version goes after this check ends
      if (!this.limiter.tryTake(now)) {
        this.sleepUntil(now + this.limiter.waitMs(now));
        break;
      }
      this.pending.delete(key);
      void this.run(job);
    }
    this.emit();
  }

  private requeue(job: Queued): void {
    if (!this.pending.has(job.key)) this.pending.set(job.key, job);
  }

  private async run(job: Queued): Promise<void> {
    this.running.add(job.key);
    this.emit();
    try {
      const answer = await this.hooks.check(job);
      this.problem = '';
      this.detail = '';
      // An incomplete answer (the Opengrep part didn't run) is checked again on the next save.
      if (answer.complete) this.hashes.set(job.key, job.hash);
      else this.hashes.delete(job.key);
      this.hooks.result(job.key, answer);
    } catch (exc) {
      this.handle(job, exc);
    } finally {
      this.running.delete(job.key);
      this.pump();
    }
  }

  private handle(job: Queued, exc: unknown): void {
    const message = exc instanceof Error ? exc.message : String(exc);
    const now = this.clock.now();
    if (!(exc instanceof McpError)) {
      this.hashes.set(job.key, job.hash);
      this.hooks.failed(job.key, message);
      return;
    }
    switch (exc.kind) {
      case 'unreachable':
        this.problem = 'unreachable';
        this.detail = message;
        this.pausedUntil = now + this.retryMs;
        this.requeue(job);
        return;
      case 'denied':
        this.problem = 'denied';
        this.detail = message;
        return;
      case 'refused':
        if (message.includes(SERVER_LIMIT)) {
          this.limiter.fill(now); // the token's own minute is used up (a hook may share it)
          this.requeue(job);
        } else if (message.includes(SERVER_BUSY)) {
          this.pausedUntil = now + 5_000;
          this.requeue(job);
        } else {
          this.hashes.set(job.key, job.hash); // the same text would be refused again
          this.hooks.failed(job.key, message);
        }
        return;
      default:
        this.hooks.failed(job.key, message);
    }
  }

  private emit(): void {
    this.hooks.state(this.state);
  }
}
