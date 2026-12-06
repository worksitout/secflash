// React Query hooks for an app's two test accounts (the logged-in visit): what is set (never a
// secret), save one, remove one. Admins only on the server.
// Uses: @tanstack/react-query, src/api/client. Used by: TestAccountsBlock.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type TestAccounts = components['schemas']['TestAccountsOut']
export type TestAccount = components['schemas']['TestAccountOut']
export type TestAccountIn = components['schemas']['TestAccountIn']
export type Slot = 'a' | 'b'

const key = (id: number) => ['test-accounts', id]
const at = (id: number, slot: Slot) => ({ params: { path: { app_id: id, slot } } })

export const useTestAccounts = (id: number, enabled = true) =>
  useQuery({
    queryKey: key(id),
    enabled,
    queryFn: () =>
      call(api.GET('/api/apps/{app_id}/test-accounts', { params: { path: { app_id: id } } })),
  })

export function useSaveTestAccount(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ slot, body }: { slot: Slot; body: TestAccountIn }) =>
      call(api.PUT('/api/apps/{app_id}/test-accounts/{slot}', { ...at(id, slot), body })),
    onSuccess: (data) => qc.setQueryData(key(id), data),
  })
}

export function useRemoveTestAccount(id: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (slot: Slot) =>
      call(api.DELETE('/api/apps/{app_id}/test-accounts/{slot}', at(id, slot))),
    onSuccess: (data) => qc.setQueryData(key(id), data),
  })
}
