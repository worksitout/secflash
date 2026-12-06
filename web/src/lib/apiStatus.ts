// Whether the SecFlash API can be reached: the API client reports every answer (ok) and every
// network failure or gateway error (502/503/504) here; two failures in a row mark the API as down
// until an answer comes back. Also decides which failed queries are worth a quiet retry.
// Uses: React useSyncExternalStore. Used by: api/client middleware, ApiDownBanner, QueryError,
// App (query retry).
import { useSyncExternalStore } from 'react'

/** Failures in a row before the banner shows: one blip is not an outage. */
export const DOWN_AFTER = 2
const GATEWAY = new Set([502, 503, 504])

let failures = 0
let down = false
const listeners = new Set<() => void>()

function set(next: boolean) {
  if (next === down) return
  down = next
  for (const l of listeners) l()
}

export function reportApiFailure() {
  failures += 1
  if (failures >= DOWN_AFTER) set(true)
}

export function reportApiOk() {
  failures = 0
  set(false)
}

/** The answer's status says whether the API itself answered (a proxy's 502-504 means it didn't). */
export function reportApiStatus(status: number) {
  if (GATEWAY.has(status)) reportApiFailure()
  else reportApiOk()
}

export function isApiDown(): boolean {
  return down
}

export function useApiDown(): boolean {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb)
      return () => listeners.delete(cb)
    },
    () => down,
  )
}

/** A network failure (fetch threw) or a gateway error; not an answer the API gave on purpose. */
export function isUnreachable(err: unknown): boolean {
  // An ApiError carries the answer's status; anything else (a TypeError from fetch) had none.
  const status = (err as { status?: unknown } | null)?.status
  return typeof status !== 'number' || GATEWAY.has(status)
}

/** Query retry rule: up to two quiet retries, only when the API couldn't be reached. A 4xx or a
 * real 500 is an answer, so it shows at once. */
export function retryUnreachable(count: number, err: unknown): boolean {
  return count < 2 && isUnreachable(err)
}

/** Tests only: back to "up" with no failures counted. */
export function resetApiStatus() {
  failures = 0
  down = false
}
