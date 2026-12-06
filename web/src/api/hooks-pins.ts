// React Query hooks for pinned apps: the ids the signed-in person pinned to the top of their app
// lists (GET /api/pins), and pinning or unpinning one. The server answers each change with the
// new list, which replaces the cached one. pinnedFirst puts the pinned rows on top, each group in
// the order it already had.
// Uses: @tanstack/react-query, src/api/client. Used by: AppAccordion, rowActions.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'

const KEY = ['pins']

/** The ids of the apps this person pinned; empty while it loads. */
export function usePinnedApps(): Set<number> {
  const pins = useQuery({ queryKey: KEY, queryFn: () => call(api.GET('/api/pins')) })
  return new Set(pins.data?.app_ids ?? [])
}

export function usePinApp() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, pinned }: { id: number; pinned: boolean }) => {
      const params = { path: { app_id: id } }
      return call(
        pinned
          ? api.PUT('/api/pins/apps/{app_id}', { params })
          : api.DELETE('/api/pins/apps/{app_id}', { params }),
      )
    },
    onSuccess: (data) => qc.setQueryData(KEY, data),
  })
}

export function pinnedFirst<T extends { id: number }>(rows: T[], pinned: Set<number>): T[] {
  if (pinned.size === 0) return rows
  return [...rows.filter((r) => pinned.has(r.id)), ...rows.filter((r) => !pinned.has(r.id))]
}
