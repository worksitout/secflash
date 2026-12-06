// React Query hooks for the Schedules page: everything timed, and saving one timing (a check, or
// uptime per app or server). Saving answers with the whole board, so the page updates at once.
// Uses: @tanstack/react-query, src/api/client. Used by: pages/monitoring (SchedulesPage).
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ScheduleBoard } from './types'
import { api, call } from './client'

const KEY = ['schedules']

export const useSchedules = () =>
  useQuery({
    queryKey: KEY,
    queryFn: () => call(api.GET('/api/schedules')),
    refetchInterval: 60_000,
  })

export function useSaveSchedule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ key, minutes }: { key: string; minutes: number }) =>
      call(api.PUT('/api/schedules/{key}', { params: { path: { key } }, body: { minutes } })),
    onSuccess: (board: ScheduleBoard) => qc.setQueryData(KEY, board),
  })
}

export function useSaveUptime() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ kind, id, minutes }: { kind: 'app' | 'server'; id: number; minutes: number }) =>
      kind === 'app'
        ? call(
            api.PUT('/api/schedules/uptime/apps/{app_id}', {
              params: { path: { app_id: id } },
              body: { minutes },
            }),
          )
        : call(
            api.PUT('/api/schedules/uptime/servers/{server_id}', {
              params: { path: { server_id: id } },
              body: { minutes },
            }),
          ),
    onSuccess: (board: ScheduleBoard) => {
      qc.setQueryData(KEY, board)
      // The app's own pages say how often uptime is checked.
      void qc.invalidateQueries({ queryKey: ['apps'] })
    },
  })
}
