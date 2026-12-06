// React Query hooks for people and sessions: pending invites (list, revoke, resend for a new
// link), your own login sessions (list, log one out, log out every other one) and an admin logging
// someone out everywhere. Uses: @tanstack/react-query, src/api/client.ts.
// Used by: pages/settings (UsersTab, SessionsCard).
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from './schema'
import { api, call } from './client'

export type PendingInvite = components['schemas']['PendingInvite']

export const useInvites = () =>
  useQuery({ queryKey: ['invites'], queryFn: () => call(api.GET('/api/auth/invites')) })

export function useRevokeInvite() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      call(api.DELETE('/api/auth/invites/{invite_id}', { params: { path: { invite_id: id } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['invites'] }),
  })
}

export function useResendInvite() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      call(
        api.POST('/api/auth/invites/{invite_id}/resend', {
          params: { path: { invite_id: id } },
        }),
      ),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['invites'] }),
  })
}

export const useMySessions = () =>
  useQuery({ queryKey: ['sessions'], queryFn: () => call(api.GET('/api/auth/sessions')) })

export function useEndSession() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      call(api.DELETE('/api/auth/sessions/{session_id}', { params: { path: { session_id: id } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['sessions'] }),
  })
}

export function useEndOtherSessions() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => call(api.POST('/api/auth/sessions/end-others')),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['sessions'] }),
  })
}

export function useEndUserSessions() {
  return useMutation({
    mutationFn: (userId: number) =>
      call(
        api.DELETE('/api/auth/users/{user_id}/sessions', {
          params: { path: { user_id: userId } },
        }),
      ),
  })
}
