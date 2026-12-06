// React Query hooks for the first-run checklist on Home: each step and whether it is done (from
// what is really set up), and hiding it or bringing it back for yourself.
// Uses: @tanstack/react-query, src/api/client.ts. Used by: components/FirstRunChecklist.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from './schema'
import { api, call } from './client'

export type FirstRun = components['schemas']['FirstRun']
export type FirstRunStep = components['schemas']['FirstRunStep']

export const useFirstRun = () =>
  useQuery({
    queryKey: ['first-run'],
    queryFn: () => call(api.GET('/api/home/first-run')),
    // Steps tick themselves as things get set up (a report finishing, a key saved elsewhere).
    refetchInterval: 30_000,
  })

export function useHideFirstRun() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (hidden: boolean) => call(api.PUT('/api/home/first-run', { body: { hidden } })),
    onSuccess: (data) => qc.setQueryData(['first-run'], data),
  })
}
