// React Query hooks for the DMARC reports: what the stored reports show for a time range (any
// signed-in person), and the report mailbox (admins only on the server): read it (never the
// password), save it, and Test the connection, polled until the job has answered.
// Uses: @tanstack/react-query, src/api/client. Used by: DmarcSection, DmarcMailboxBlock.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type DmarcData = components['schemas']['DmarcOut']
export type DmarcSender = components['schemas']['DmarcSender']
export type DmarcMailbox = components['schemas']['DmarcMailboxOut']
export type DmarcMailboxIn = components['schemas']['DmarcMailboxIn']
export const DMARC_RANGES = [7, 30, 90] as const
export type DmarcRange = (typeof DMARC_RANGES)[number]

const path = (id: number) => ({ params: { path: { app_id: id } } })
const boxKey = (id: number) => ['dmarc-mailbox', id]

export const useDmarc = (id: number, days: DmarcRange) =>
  useQuery({
    queryKey: ['dmarc', id, days],
    queryFn: () =>
      call(
        api.GET('/api/apps/{app_id}/dmarc', {
          params: { path: { app_id: id }, query: { days } },
        }),
      ),
  })

export const useDmarcMailbox = (id: number, enabled = true) =>
  useQuery({
    queryKey: boxKey(id),
    enabled,
    queryFn: () => call(api.GET('/api/apps/{app_id}/dmarc/mailbox', path(id))),
    // A test is a job on the queue: look again until it has answered.
    refetchInterval: (q) => (q.state.data?.test_status === 'queued' ? 2000 : false),
  })

export function useSaveDmarcMailbox(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: DmarcMailboxIn) =>
      call(api.PUT('/api/apps/{app_id}/dmarc/mailbox', { ...path(id), body })),
    onSuccess: (data) => {
      qc.setQueryData(boxKey(id), data)
      void qc.invalidateQueries({ queryKey: ['dmarc', id] })
    },
  })
}

export function useTestDmarcMailbox(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => call(api.POST('/api/apps/{app_id}/dmarc/mailbox/test', path(id))),
    onSuccess: (data) => qc.setQueryData(boxKey(id), data),
  })
}
