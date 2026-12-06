// API client: typed openapi-fetch client on /api. Adds the X-SecFlash header to every change
// (the server's CSRF check), tells the app when a session has ended (401) and reports whether the
// API could be reached at all (lib/apiStatus, for the "can't reach SecFlash" banner) and whether
// the install is suspended (lib/suspended: a 503 the server gives on purpose).
// Uses: openapi-fetch, src/api/schema.d.ts (made by `pnpm gen:api`), lib/apiStatus, lib/suspended.
// Used by: src/api/hooks.ts, tests.
import createClient, { type Middleware } from 'openapi-fetch'
import { reportApiFailure, reportApiOk, reportApiStatus } from '@/lib/apiStatus'
import { reportSuspended, SUSPENDED_HEADER } from '@/lib/suspended'
import type { paths } from './schema'

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS'])
// Wrong password or code is an answer for the form, not an ended session.
const NO_REDIRECT = ['/api/auth/login', '/api/auth/two-factor', '/api/auth/me', '/api/auth/setup']

let unauthorized: (() => void) | null = null
export function onUnauthorized(fn: (() => void) | null) {
  unauthorized = fn
}

export const csrf: Middleware = {
  onRequest({ request }) {
    if (!SAFE.has(request.method.toUpperCase())) request.headers.set('X-SecFlash', '1')
    return request
  },
  onResponse({ request, response }) {
    const path = new URL(request.url).pathname
    if (response.status === 401 && !NO_REDIRECT.includes(path)) unauthorized?.()
    const suspended = response.headers.has(SUSPENDED_HEADER)
    reportSuspended(suspended)
    if (suspended) reportApiOk()
    else reportApiStatus(response.status)
    return response
  },
  onError() {
    // fetch itself failed (server down, network gone): nothing answered. The error is rethrown.
    reportApiFailure()
  },
}

export function createApi(baseUrl = window.location.origin, fetchImpl?: typeof fetch) {
  // Read the global fetch on each request, not once here: the demo build replaces it at start-up.
  const useFetch: typeof fetch = fetchImpl ?? ((input, init) => globalThis.fetch(input, init))
  const client = createClient<paths>({ baseUrl, fetch: useFetch, credentials: 'same-origin' })
  client.use(csrf)
  return client
}

export const api = createApi()

/** Error thrown for any non-2xx answer; `detail` is the server's message. */
export class ApiError extends Error {
  status: number
  detail: unknown
  /** The whole error body, for answers that carry more than `detail`. */
  body: unknown
  constructor(status: number, detail: unknown, body?: unknown) {
    super(typeof detail === 'string' ? detail : `request failed (${status})`)
    this.status = status
    this.detail = detail
    this.body = body
  }
}

/** Unwrap an openapi-fetch result: the data, or throw an ApiError. */
export async function call<T>(
  p: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  const { data, error, response } = await p
  if (!response.ok) {
    const detail = (error as { detail?: unknown } | undefined)?.detail
    throw new ApiError(response.status, detail, error)
  }
  return data as T
}
