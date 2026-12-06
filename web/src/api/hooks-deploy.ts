// React Query hooks for an app's deploy hook: whether one is set, making a new address (shown once)
// and removing it. Uses: @tanstack/react-query, src/api/client. Used by: DeployHookBlock.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'

const params = (id: number) => ({ params: { path: { app_id: id } } })
const key = (id: number) => ['deploy-hook', id]

export const useDeployHook = (id: number) =>
  useQuery({
    queryKey: key(id),
    queryFn: () => call(api.GET('/api/apps/{app_id}/deploy-hook', params(id))),
  })

export function useMakeDeployHook(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => call(api.POST('/api/apps/{app_id}/deploy-hook', params(id))),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key(id) }),
  })
}

export function useRevokeDeployHook(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => call(api.DELETE('/api/apps/{app_id}/deploy-hook', params(id))),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key(id) }),
  })
}
