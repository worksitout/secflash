// React Query mutations for one scan: retry (a new scan with the same checks and options), cancel
// (queued checks dropped, a running one stopped by the worker) and delete (finished scans only).
// Each refreshes every list that could show the scan.
// Uses: @tanstack/react-query, src/api/client.ts, hooks.useRefreshAll. Used by: ScanActions.
import { useMutation } from '@tanstack/react-query'
import { api, call } from './client'
import { useRefreshAll } from './hooks'

const path = (id: number) => ({ params: { path: { scan_id: id } } })

export function useRetryScan() {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (id: number) => call(api.POST('/api/scans/{scan_id}/retry', path(id))),
    onSuccess: refresh,
  })
}

export function useCancelScan() {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (id: number) => call(api.POST('/api/scans/{scan_id}/cancel', path(id))),
    onSuccess: refresh,
  })
}

export function useDeleteScan() {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (id: number) => call(api.DELETE('/api/scans/{scan_id}', path(id))),
    onSuccess: refresh,
  })
}
