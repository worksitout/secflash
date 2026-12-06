// React Query hooks for Settings → General: the data retention setting (how long raw scan data is
// kept, what that covers, the last cleanup) and saving it. Admins only on the API side.
// Uses: @tanstack/react-query, src/api/client.ts. Used by: pages/settings/GeneralTab.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from './schema'
import { api, call } from './client'

export type Retention = components['schemas']['RetentionOut']
/** Days to keep raw data, or null for forever. */
export type RetentionDays = Retention['days']

export const useRetention = () =>
  useQuery({
    queryKey: ['retention'],
    queryFn: () => call(api.GET('/api/settings/retention')),
  })

export function useSaveRetention() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (days: RetentionDays) =>
      call(api.PUT('/api/settings/retention', { body: { days } })),
    onSuccess: (data) => qc.setQueryData(['retention'], data),
  })
}
