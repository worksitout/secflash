// A sliding-window rate limiter: at most `limit` takes in any `windowMs`. SecFlash takes 30 files a
// minute per token; the add-on keeps to 28 so a pre-commit hook on the same token has room.
// Uses: nothing. Used by: src/core/runner.ts, src/test/unit/limiter.test.ts.

export class RateLimiter {
  private taken: number[] = [];

  constructor(readonly limit = 28, readonly windowMs = 60_000) {}

  private prune(now: number): void {
    while (this.taken.length && this.taken[0] <= now - this.windowMs) this.taken.shift();
  }

  /** Take one place if there is one; false when the window is full. */
  tryTake(now: number): boolean {
    this.prune(now);
    if (this.taken.length >= this.limit) return false;
    this.taken.push(now);
    return true;
  }

  /** Milliseconds until a place frees up (0 when one is free now). */
  waitMs(now: number): number {
    this.prune(now);
    if (this.taken.length < this.limit) return 0;
    return this.taken[0] + this.windowMs - now;
  }

  /** Hold every place for a while, after the server said its own limit was reached. */
  fill(now: number): void {
    this.prune(now);
    while (this.taken.length < this.limit) this.taken.push(now);
  }
}
