// Sign in with the browser, the part with no VS Code in it: asks SecFlash for a code
// (POST /api/device/start), gives back the code and the page to open, then polls /api/device/poll
// at the interval SecFlash gives (slower when told) until the person allows or denies it in the
// dashboard, the code expires or the person cancels. The token is returned, never shown or logged.
// Uses: ./mcp (FetchLike, mask). Used by: src/extension.ts, src/test/unit/device.test.ts.

import { type FetchLike, mask } from './mcp';

const HEADERS = { 'Content-Type': 'application/json', Accept: 'application/json', 'X-SecFlash': '1' };
const MAX_MISSES = 5; // polls in a row that may fail on the network before giving up

export interface Started {
  deviceCode: string;
  userCode: string; // XXXX-XXXX
  link: string; // the page to open
  interval: number; // seconds
  expiresIn: number; // seconds
}

export class SignInError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SignInError';
  }
}

/** The SecFlash address without /api/mcp and without a trailing slash. */
export function baseOf(endpoint: string): string {
  return endpoint.replace(/\/+$/, '').replace(/\/api\/mcp$/, '');
}

/** SecFlash's own link when it is a web address, else the page built from the address. */
export function linkFor(base: string, verifyUrl: unknown, userCode: string): string {
  if (typeof verifyUrl === 'string') {
    try {
      const u = new URL(verifyUrl);
      if (u.protocol === 'https:' || u.protocol === 'http:') return verifyUrl;
    } catch {
      // not a web address: build it
    }
  }
  return `${base}/device?code=${encodeURIComponent(userCode)}`;
}

async function post(fetchFn: FetchLike, url: string, body: unknown): Promise<{ status: number; doc: Record<string, unknown> }> {
  const r = await fetchFn(url, { method: 'POST', headers: HEADERS, body: JSON.stringify(body) });
  let doc: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(await r.text());
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) doc = parsed as Record<string, unknown>;
  } catch {
    // not JSON: doc stays empty
  }
  return { status: r.status, doc };
}

export async function start(fetchFn: FetchLike, base: string, name: string): Promise<Started> {
  let res: { status: number; doc: Record<string, unknown> };
  try {
    res = await post(fetchFn, `${base}/api/device/start`, { client: 'vscode', name });
  } catch (err) {
    throw new SignInError(`Couldn't reach SecFlash at ${base}: ${mask(String((err as Error)?.message ?? err))}`);
  }
  if (res.status === 404 || res.status === 405) {
    throw new SignInError("This SecFlash doesn't offer sign-in with the browser yet. Use SecFlash: Set token instead.");
  }
  const { doc } = res;
  if (res.status !== 200 || typeof doc.device_code !== 'string' || typeof doc.user_code !== 'string') {
    const why = typeof doc.detail === 'string' ? doc.detail : `it answered ${res.status}`;
    throw new SignInError(`SecFlash couldn't start the sign-in: ${why}`);
  }
  return {
    deviceCode: doc.device_code,
    userCode: doc.user_code,
    link: linkFor(base, doc.verify_url, doc.user_code),
    interval: Math.max(1, Number(doc.interval) || 5),
    expiresIn: Math.max(1, Number(doc.expires_in) || 600),
  };
}

export interface Waiting {
  sleep(seconds: number): Promise<void>;
  now(): number; // milliseconds
  cancelled(): boolean;
}

export const realWaiting = (isCancelled: () => boolean): Waiting => ({
  sleep: (s) => new Promise((done) => setTimeout(done, s * 1000)),
  now: () => Date.now(),
  cancelled: isCancelled,
});

/** The token once the person allows the sign-in; SignInError when denied, expired or lost;
 * null when cancelled. */
export async function waitForToken(fetchFn: FetchLike, base: string, s: Started, w: Waiting): Promise<string | null> {
  const deadline = w.now() + s.expiresIn * 1000;
  let interval = s.interval;
  let misses = 0;
  while (w.now() < deadline) {
    await w.sleep(interval);
    if (w.cancelled()) return null;
    let res: { status: number; doc: Record<string, unknown> };
    try {
      res = await post(fetchFn, `${base}/api/device/poll`, { device_code: s.deviceCode });
    } catch {
      if (++misses >= MAX_MISSES) throw new SignInError(`Lost SecFlash at ${base} while waiting.`);
      continue;
    }
    const { status, doc } = res;
    if (status === 200 && typeof doc.token === 'string' && doc.token.startsWith('sfm_')) return doc.token;
    const error = doc.error;
    if (error === 'authorization_pending') {
      misses = 0;
      continue;
    }
    if (error === 'slow_down') {
      misses = 0;
      interval = Math.max(interval + 5, Number(doc.interval) || 0);
      continue;
    }
    if (error === 'access_denied') throw new SignInError('The sign-in was denied in the browser.');
    if (error === 'expired_token') throw new SignInError('The code expired before it was allowed. Run SecFlash: Sign in again.');
    if (status >= 500) {
      if (++misses >= MAX_MISSES) throw new SignInError(`SecFlash answered ${status} while waiting.`);
      continue;
    }
    throw new SignInError(`SecFlash gave an answer this add-on doesn't know (${status}).`);
  }
  throw new SignInError('The code expired before it was allowed. Run SecFlash: Sign in again.');
}
