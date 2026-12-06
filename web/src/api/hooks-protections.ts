// React Query hooks for the Protections page: its one read (the categories and every tool with its
// state; polled while a check is running) and Check now, which queues a read-only job and answers
// with the page again.
// Uses: @tanstack/react-query, src/api/client.ts. Used by: pages/protections.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type ProtectionsData = components['schemas']['ProtectionsPage']
export type Tool = components['schemas']['ProtectionToolOut']
export type ToolCategory = components['schemas']['ProtectionCategoryOut']

const KEY = ['protections']

export const useProtectionsPage = () =>
  useQuery({
    queryKey: KEY,
    queryFn: () => call(api.GET('/api/protections')),
    refetchInterval: (q) => (q.state.data?.tools.some((t) => t.checking) ? 3000 : false),
  })

export function useCheckProtection() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      call(api.POST('/api/protections/{tool_id}/check', { params: { path: { tool_id: id } } })),
    onSuccess: (data) => qc.setQueryData(KEY, data),
  })
}
