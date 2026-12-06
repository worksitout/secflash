// Whether this SecFlash is suspended (the hosted version: its hosting service switched it off).
// The API then answers every request 503 with the X-SecFlash-Suspended header; the API client
// reports each answer here, and App shows the one Suspended page while it holds.
// Uses: React useSyncExternalStore. Used by: api/client middleware, App, SuspendedPage.
import { useSyncExternalStore } from 'react'

export const SUSPENDED_HEADER = 'X-SecFlash-Suspended'

let suspended = false
const listeners = new Set<() => void>()

export function reportSuspended(next: boolean) {
  if (next === suspended) return
  suspended = next
  for (const l of listeners) l()
}

export function isSuspended(): boolean {
  return suspended
}

export function useSuspended(): boolean {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb)
      return () => listeners.delete(cb)
    },
    () => suspended,
  )
}
