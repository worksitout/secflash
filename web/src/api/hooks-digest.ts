// React Query hooks for the weekly digest: the admin settings (on/off, day, hour, time zone,
// channels), "Send a test digest now" (queued for the worker) and each person's own opt-in to the
// digest email. Uses: @tanstack/react-query, src/api/client.ts.
// Used by: pages/settings (DigestCard, DigestOptInCard).
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from './schema'
import { api, call } from './client'

export type DigestSettings = components['schemas']['DigestOut']
export type DigestIn = components['schemas']['DigestIn']
export type MyDigest = components['schemas']['MyDigestOut']

export const useDigest = () =>
  useQuery({ queryKey: ['digest'], queryFn: () => call(api.GET('/api/digest')) })

export function useSaveDigest() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: DigestIn) => call(api.PUT('/api/digest', { body })),
    onSuccess: (data) => {
      qc.setQueryData(['digest'], data)
      void qc.invalidateQueries({ queryKey: ['my-digest'] })
    },
  })
}

export function useSendTestDigest() {
  return useMutation({ mutationFn: () => call(api.POST('/api/digest/test')) })
}

export const useMyDigest = () =>
  useQuery({ queryKey: ['my-digest'], queryFn: () => call(api.GET('/api/auth/account/digest')) })

export function useSaveMyDigest() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (opted_in: boolean) =>
      call(api.PUT('/api/auth/account/digest', { body: { opted_in } })),
    onSuccess: (data) => {
      qc.setQueryData(['my-digest'], data)
      void qc.invalidateQueries({ queryKey: ['digest'] })
    },
  })
}
