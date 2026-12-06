// React Query hooks for heartbeats (Monitoring, Heartbeats): the list for the picked project or
// app (polled each minute, so late and down show without a reload), and the admin changes: make
// one, change or pause it, give it a new ping address, remove it. Making one and a new address
// answer with the ping address, shown once.
// Uses: @tanstack/react-query, src/api/client. Used by: pages/monitoring (HeartbeatsPage,
// HeartbeatDialog).
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type HeartbeatList = components['schemas']['HeartbeatList']
export type Heartbeat = components['schemas']['HeartbeatOut']
export type HeartbeatInput = components['schemas']['HeartbeatIn']
export type HeartbeatCreated = components['schemas']['HeartbeatCreated']

const KEY = ['heartbeats']

export const useHeartbeats = (projectId: number | null, appId: number | null) =>
  useQuery({
    queryKey: [...KEY, projectId, appId],
    refetchInterval: 60_000,
    queryFn: () =>
      call(
        api.GET('/api/heartbeats', {
          params: { query: { project_id: projectId ?? undefined, app_id: appId ?? undefined } },
        }),
      ),
  })

function useRefresh() {
  const qc = useQueryClient()
  return () => void qc.invalidateQueries({ queryKey: KEY })
}

export function useCreateHeartbeat() {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: (body: HeartbeatInput) => call(api.POST('/api/heartbeats', { body })),
    onSuccess: refresh,
  })
}

export function useSaveHeartbeat() {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: ({ id, body }: { id: number; body: HeartbeatInput }) =>
      call(
        api.PUT('/api/heartbeats/{heartbeat_id}', { params: { path: { heartbeat_id: id } }, body }),
      ),
    onSuccess: refresh,
  })
}

export function useNewPingAddress() {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: (id: number) =>
      call(
        api.POST('/api/heartbeats/{heartbeat_id}/address', {
          params: { path: { heartbeat_id: id } },
        }),
      ),
    onSuccess: refresh,
  })
}

export function useDeleteHeartbeat() {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: (id: number) =>
      call(
        api.DELETE('/api/heartbeats/{heartbeat_id}', { params: { path: { heartbeat_id: id } } }),
      ),
    onSuccess: refresh,
  })
}
