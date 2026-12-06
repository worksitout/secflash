// ScanFinishedToasts: shows "Report of <app> finished · View report" when a report the person can
// see (the project picked in the switcher) finishes, once per report. Reports already finished
// when the page loaded never toast; re-checks of one issue don't either (the issue page shows
// those), nor cancelled reports (the person cancelled them).
// It reads the reports list the dashboard already polls (same query as the Reports page), no new
// endpoint. Renders nothing.
// Uses: hooks.useScans, sonner, react-router. Used by: ShellLayout.
import { useEffect, useRef } from 'react'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { useScans } from '@/api/hooks'
import type { Scan } from '@/api/types'
import { isLiveStatus } from '@/lib/scanStatus'

export interface WatchState {
  /** Highest scan id in the first list seen; null until the first list arrives. */
  base: number | null
  live: Set<number>
  told: Set<number>
}

export const newWatchState = (): WatchState => ({ base: null, live: new Set(), told: new Set() })

const isLive = (s: Scan) => isLiveStatus(s.status)

/** The scans that finished since the last list (updates `st`). A scan counts when it was seen
 * running, or is newer than everything on the first list (it started and ended between polls). */
export function newlyFinished(st: WatchState, scans: Scan[]): Scan[] {
  if (st.base === null) {
    st.base = scans.reduce((m, s) => Math.max(m, s.id), 0)
    for (const s of scans) if (isLive(s)) st.live.add(s.id)
    return []
  }
  const out: Scan[] = []
  for (const s of scans) {
    if (isLive(s)) {
      st.live.add(s.id)
      continue
    }
    const watched = st.live.has(s.id) || s.id > st.base
    st.live.delete(s.id)
    if (!watched || st.told.has(s.id) || s.kind === 'recheck' || s.status === 'cancelled') continue
    st.told.add(s.id)
    out.push(s)
  }
  return out
}

// The Reports page asks for 25 rows with no filters, so this shares its query and cache.
const LIST_SIZE = 25

export function ScanFinishedToasts() {
  const scans = useScans(undefined, LIST_SIZE)
  const navigate = useNavigate()
  const state = useRef<WatchState>(newWatchState())

  useEffect(() => {
    if (!scans.data) return
    for (const s of newlyFinished(state.current, scans.data)) {
      const app = s.app_name || 'an app'
      const action = { label: 'View report', onClick: () => void navigate(`/reports/${s.id}`) }
      if (s.status === 'failed') toast.error(`Report of ${app} failed`, { action })
      else toast.success(`Report of ${app} finished`, { action })
    }
  }, [scans.data, navigate])

  return null
}
