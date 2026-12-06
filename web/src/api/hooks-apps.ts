// React Query hooks for copies and moves of an app: Duplicate (a new app with the same settings),
// a new preview (a short-lived child at a staging or PR preview address), Keep 7 more days and
// Change address.
// Uses: @tanstack/react-query, src/api/client.ts, hooks (useRefreshAll). Used by:
// DuplicateAppDialog, PreviewsBlock, AppAccordion (preview rows), ChangeAddressDialog.
import { useMutation } from '@tanstack/react-query'
import { api, call } from './client'
import { useRefreshAll } from './hooks'

export function useDuplicateApp(appId: number) {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (body: { url: string; name: string; project_id: number | null }) =>
      call(
        api.POST('/api/apps/{app_id}/duplicate', {
          params: { path: { app_id: appId } },
          body,
        }),
      ),
    onSuccess: refresh,
  })
}

export function useCreatePreview(appId: number) {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (body: { url: string; days: number | null }) =>
      call(
        api.POST('/api/apps/{app_id}/previews', {
          params: { path: { app_id: appId } },
          body,
        }),
      ),
    onSuccess: refresh,
  })
}

export function useKeepPreview() {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (id: number) =>
      call(api.POST('/api/apps/{app_id}/keep', { params: { path: { app_id: id } } })),
    onSuccess: refresh,
  })
}

/** Move an app to a new address (admins only; the API runs the SSRF guard again). */
export function useChangeAddress(appId: number) {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (body: { url: string; remove_custom_header: boolean }) =>
      call(
        api.POST('/api/apps/{app_id}/address', {
          params: { path: { app_id: appId } },
          body,
        }),
      ),
    onSuccess: refresh,
  })
}
