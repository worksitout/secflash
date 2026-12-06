// Row selection for bulk actions: which ids are ticked, out of the rows on screen. Ticks of rows
// that left the list (filtered out, fixed by a scan) drop away on their own, so an action only
// ever reaches rows the person can see.
// Uses: react. Used by: IssueList, IssuesPage, AlertsPage.
import { useCallback, useMemo, useState } from 'react'

export interface Selection {
  /** Picked ids that are still on screen, in screen order. */
  ids: number[]
  has: (id: number) => boolean
  toggle: (id: number) => void
  /** Tick every row on screen, or untick them all when they all are. */
  toggleAll: () => void
  clear: () => void
  all: boolean
  some: boolean
}

export function useSelection(visible: number[]): Selection {
  const [picked, setPicked] = useState<Set<number>>(() => new Set())
  const ids = useMemo(() => visible.filter((id) => picked.has(id)), [visible, picked])
  const shown = useMemo(() => new Set(ids), [ids])
  const all = visible.length > 0 && ids.length === visible.length
  const toggle = useCallback(
    (id: number) =>
      setPicked((cur) => {
        const next = new Set(cur)
        if (next.has(id)) next.delete(id)
        else next.add(id)
        return next
      }),
    [],
  )
  const toggleAll = useCallback(() => setPicked(all ? new Set() : new Set(visible)), [all, visible])
  const clear = useCallback(() => setPicked(new Set()), [])
  return {
    ids,
    has: (id) => shown.has(id),
    toggle,
    toggleAll,
    clear,
    all,
    some: ids.length > 0,
  }
}
