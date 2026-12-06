// React Query hooks for servers (list, one server, add, edit, remove). The list always includes
// the box SecFlash runs on, which the API adds on first read. Also starts and reads audits, and
// lists protections and starts their Verify (a job; polled while one is running), and reads the
// updates and backup watch with its two actions (backup alert hours, restore-test record).
// Uses: @tanstack/react-query, src/api/client.ts. Used by: ServersPage, ServerPage, AddServerDialog,
// ProtectionCards, WatchParts.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'

export const useServers = () =>
  useQuery({ queryKey: ['servers'], queryFn: () => call(api.GET('/api/servers')) })

export const useServerUptime = (id: number) =>
  useQuery({
    queryKey: ['server-uptime', id],
    refetchInterval: 60_000,
    queryFn: () =>
      call(api.GET('/api/servers/{server_id}/uptime', { params: { path: { server_id: id } } })),
  })

export const useServer = (id: number) =>
  useQuery({
    enabled: Number.isFinite(id),
    queryKey: ['server', id],
    queryFn: () =>
      call(api.GET('/api/servers/{server_id}', { params: { path: { server_id: id } } })),
  })

function useRefreshServers() {
  const qc = useQueryClient()
  return () => {
    for (const key of ['servers', 'server']) void qc.invalidateQueries({ queryKey: [key] })
  }
}

export function useAddServer() {
  const refresh = useRefreshServers()
  return useMutation({
    mutationFn: (body: { name: string; host: string; ssh_port: number }) =>
      call(api.POST('/api/servers', { body })),
    onSuccess: refresh,
  })
}

export function useUpdateServer() {
  const refresh = useRefreshServers()
  return useMutation({
    mutationFn: ({
      id,
      ...body
    }: {
      id: number
      name?: string
      ssh_port?: number
      schedule_hours?: number
    }) =>
      call(api.PATCH('/api/servers/{server_id}', { params: { path: { server_id: id } }, body })),
    onSuccess: refresh,
  })
}

export function useDeleteServer() {
  const refresh = useRefreshServers()
  return useMutation({
    mutationFn: (id: number) =>
      call(api.DELETE('/api/servers/{server_id}', { params: { path: { server_id: id } } })),
    onSuccess: refresh,
  })
}

const live = (status?: string) => status === 'queued' || status === 'running'

/** The server's newest audit (null before the first), polled while one is queued or running. */
export const useLatestAudit = (id: number) =>
  useQuery({
    enabled: Number.isFinite(id),
    queryKey: ['server-audit', id],
    queryFn: () =>
      call(
        api.GET('/api/servers/{server_id}/audits/latest', {
          params: { path: { server_id: id } },
        }),
      ),
    refetchInterval: (q) => (live(q.state.data?.status) ? 3000 : false),
  })

export function useStartAudit() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      call(api.POST('/api/servers/{server_id}/audits', { params: { path: { server_id: id } } })),
    onSuccess: (_, id) => {
      void qc.invalidateQueries({ queryKey: ['server-audit', id] })
      void qc.invalidateQueries({ queryKey: ['servers'] })
    },
  })
}

/** Protections and harden steps of one server with their last Verify; polled while verifying. */
export const useProtections = (id: number) =>
  useQuery({
    enabled: Number.isFinite(id),
    queryKey: ['server-protections', id],
    queryFn: () =>
      call(
        api.GET('/api/servers/{server_id}/protections', { params: { path: { server_id: id } } }),
      ),
    refetchInterval: (q) => (q.state.data?.some((p) => p.verifying) ? 3000 : false),
  })

export function useVerifyProtections() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, ids }: { id: number; ids?: string[] }) =>
      call(
        api.POST('/api/servers/{server_id}/protections/verify', {
          params: { path: { server_id: id } },
          body: { ids: ids ?? null },
        }),
      ),
    onSuccess: (data, { id }) => qc.setQueryData(['server-protections', id], data),
  })
}

/** The updates and backup watch of the box SecFlash runs on; other servers have none (null). */
export const useServerWatch = (id: number, enabled = true) =>
  useQuery({
    enabled: enabled && Number.isFinite(id),
    queryKey: ['server-watch', id],
    refetchInterval: 5 * 60_000,
    queryFn: () =>
      call(api.GET('/api/servers/{server_id}/watch', { params: { path: { server_id: id } } })),
  })

/** Hours after which an old backup alerts; 0 turns that alert off. Admins only. */
export function useSetBackupAlert() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, hours }: { id: number; hours: number }) =>
      call(
        api.PUT('/api/servers/{server_id}/watch/backup-alert', {
          params: { path: { server_id: id } },
          body: { hours },
        }),
      ),
    onSuccess: (data, { id }) => qc.setQueryData(['server-watch', id], data),
  })
}

/** Records that someone ran the restore test by hand: the date and their user ID. */
export function useRecordRestoreTest() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      call(
        api.POST('/api/servers/{server_id}/watch/restore-test', {
          params: { path: { server_id: id } },
        }),
      ),
    onSuccess: (data, id) => qc.setQueryData(['server-watch', id], data),
  })
}
