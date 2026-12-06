// React Query hooks for the metrics endpoint's token (admins): whether one exists, making one (the
// token comes back once and is kept nowhere here) and revoking it.
// Uses: @tanstack/react-query, src/api/client. Used by: MetricsCard.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type Metrics = components['schemas']['MetricsOut']

const KEY = ['metrics-settings']

export const useMetrics = () =>
  useQuery({ queryKey: KEY, queryFn: () => call(api.GET('/api/settings/metrics')) })

export function useCreateMetricsToken() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => call(api.POST('/api/settings/metrics/token')),
    // The answer holds the token, so only its public part goes into the cache.
    onSuccess: ({ token: _, ...rest }) => qc.setQueryData(KEY, rest),
  })
}

export function useRevokeMetricsToken() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => call(api.DELETE('/api/settings/metrics/token')),
    onSuccess: (data) => qc.setQueryData(KEY, data),
  })
}
