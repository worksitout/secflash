// React Query hooks for Trash and Archive: what is in Trash, Restore and Delete forever (admins),
// plus the archive, restore-from-archive and rename calls the row menus use. Each refreshes every
// list that could show the thing.
// Uses: @tanstack/react-query, src/api/client.ts, hooks.useRefreshAll. Used by: TrashTab, rowActions.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import { useRefreshAll } from './hooks'

export type TrashKind = 'app' | 'project' | 'report'

export const useTrash = () =>
  useQuery({ queryKey: ['trash'], queryFn: () => call(api.GET('/api/trash')) })

function useRefreshTrash() {
  const refreshAll = useRefreshAll()
  const qc = useQueryClient()
  return () => {
    refreshAll()
    void qc.invalidateQueries({ queryKey: ['trash'] })
  }
}

type Item = { kind: TrashKind; id: number }

export function useRestoreFromTrash() {
  const refresh = useRefreshTrash()
  return useMutation({
    mutationFn: ({ kind, id }: Item) =>
      call(
        api.POST('/api/trash/{kind}/{item_id}/restore', {
          params: { path: { kind, item_id: id } },
        }),
      ),
    onSuccess: refresh,
  })
}

export function useDeleteForever() {
  const refresh = useRefreshTrash()
  return useMutation({
    mutationFn: ({ kind, id }: Item) =>
      call(api.DELETE('/api/trash/{kind}/{item_id}', { params: { path: { kind, item_id: id } } })),
    onSuccess: refresh,
  })
}

/** Move an app, a project or a report to Trash (the DELETE calls), refreshing Trash too. */
export function useMoveToTrash() {
  const refresh = useRefreshTrash()
  return useMutation({
    mutationFn: ({ kind, id }: Item) => {
      if (kind === 'app')
        return call(api.DELETE('/api/apps/{app_id}', { params: { path: { app_id: id } } }))
      if (kind === 'project')
        return call(
          api.DELETE('/api/projects/{project_id}', { params: { path: { project_id: id } } }),
        )
      return call(api.DELETE('/api/scans/{scan_id}', { params: { path: { scan_id: id } } }))
    },
    onSuccess: refresh,
  })
}

export function useRenameApp() {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: ({ id, name }: { id: number; name: string }) =>
      call(api.PATCH('/api/apps/{app_id}', { params: { path: { app_id: id } }, body: { name } })),
    onSuccess: refresh,
  })
}

export function useRenameReport() {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: ({ id, label }: { id: number; label: string }) =>
      call(
        api.PATCH('/api/scans/{scan_id}', { params: { path: { scan_id: id } }, body: { label } }),
      ),
    onSuccess: refresh,
  })
}
