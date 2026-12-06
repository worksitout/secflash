// Rows per page: the one choice a viewer makes in any list footer (25, 50 or 100), remembered in
// this browser under one key for the whole app. Until something is picked every list keeps its
// own default. usePageSize gives a list the size to ask the API for; rowChoices the sizes its
// footer offers.
// Uses: react, localStorage. Used by: the paging hooks in src/api, ListFooter, Pager, Reports,
// App Overview, components/useLoadMore.
import { useSyncExternalStore } from 'react'

export const PAGE_SIZES = [25, 50, 100]
/** Each list's own page size, used until the viewer picks one. */
export const LIST_ROWS = {
  alerts: 25,
  cloud: 25,
  logs: 25,
  reports: 25,
  inventory: 50,
  threats: 50,
  issues: 100,
  overviewIssues: 10,
} as const
const KEY = 'secflash.rows'
/** The most a list asks for at once. Every list endpoint allows it (the lowest cap is 200), so a
 *  stored number above it is ignored rather than sent. */
const MAX = 100

const listeners = new Set<() => void>()
/** The choice when the browser wouldn't store it (a private window): kept until the page reloads. */
let unsaved: number | null = null

function read(): number | null {
  try {
    const raw = localStorage.getItem(KEY)
    const n = Number(raw)
    if (raw !== null && Number.isInteger(n) && n >= 1 && n <= MAX) return n
  } catch {
    // Storage is off: fall through to what was picked in this visit.
  }
  return unsaved
}

function subscribe(onChange: () => void) {
  listeners.add(onChange)
  window.addEventListener('storage', onChange)
  return () => {
    listeners.delete(onChange)
    window.removeEventListener('storage', onChange)
  }
}

/** Remember the choice and tell every list on screen. */
export function setPageSize(size: number) {
  try {
    localStorage.setItem(KEY, String(size))
    unsaved = null
  } catch {
    unsaved = size
  }
  listeners.forEach((l) => l())
}

/** How many rows a list asks for at a time: the viewer's choice, else the list's own default. */
export function usePageSize(fallback: number): number {
  return useSyncExternalStore(subscribe, read, () => null) ?? fallback
}

/** The sizes a footer offers: 25, 50 and 100, plus the list's default and the size in use when
 *  they are other numbers (App Overview pages by 10). */
export function rowChoices(fallback: number, current: number): number[] {
  return [...new Set([...PAGE_SIZES, fallback, current])].sort((a, b) => a - b)
}
