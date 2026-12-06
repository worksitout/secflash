// React Query hooks for Sign in with your provider (OpenID Connect): whether it is set up and its
// button (login page), your own link (Account), the admin's settings, Test and everyone's links
// (Users), and the two trips to the provider (sign in, link), which leave the page.
// Uses: @tanstack/react-query, src/api/client.ts. Used by: LoginPage, ProviderLinkCard,
// ProviderLoginCard, UsersTab.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from './schema'
import { api, call } from './client'

export type ProviderSettings = components['schemas']['ProviderSettings']
export type ProviderSettingsIn = components['schemas']['ProviderSettingsIn']
export type ProviderLink = components['schemas']['LinkOut']
export type ProviderTest = components['schemas']['ProviderTestOut']

export const useProviderPublic = () =>
  useQuery({
    queryKey: ['oidc', 'public'],
    queryFn: () => call(api.GET('/api/auth/oidc/public')),
    staleTime: 60_000,
  })

export const useMyProviderLink = () =>
  useQuery({ queryKey: ['oidc', 'me'], queryFn: () => call(api.GET('/api/auth/oidc/me')) })

export const useProviderSettings = () =>
  useQuery({
    queryKey: ['oidc', 'settings'],
    queryFn: () => call(api.GET('/api/auth/oidc/settings')),
  })

export const useProviderLinks = (enabled = true) =>
  useQuery({
    queryKey: ['oidc', 'links'],
    queryFn: () => call(api.GET('/api/auth/oidc/links')),
    enabled,
  })

export function useSaveProviderSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: ProviderSettingsIn) => call(api.PUT('/api/auth/oidc/settings', { body })),
    onSuccess: (data) => {
      qc.setQueryData(['oidc', 'settings'], data)
      void qc.invalidateQueries({ queryKey: ['oidc'] })
    },
  })
}

export const useTestProvider = () =>
  useMutation({ mutationFn: () => call(api.POST('/api/auth/oidc/test')) })

export function useUnlinkProvider() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => call(api.DELETE('/api/auth/oidc/link')),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['oidc'] }),
  })
}

export function useRemoveProviderLink() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (userId: number) =>
      call(api.DELETE('/api/auth/oidc/links/{user_id}', { params: { path: { user_id: userId } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['oidc'] }),
  })
}

/** Go to the provider to sign in; `next` is the page to come back to (e.g. the MCP consent page). */
export async function startProviderLogin(next: string) {
  const { url } = await call(api.POST('/api/auth/oidc/start', { body: { next } }))
  window.location.assign(url)
}

/** Go to the provider once to link it to the logged-in account. */
export async function startProviderLink() {
  const { url } = await call(api.POST('/api/auth/oidc/link'))
  window.location.assign(url)
}

/** What the callback's ?provider_error= means, in words. */
export function providerErrorText(code: string, name: string): string {
  const who = name || 'your provider'
  switch (code) {
    case 'not_linked':
      return "This account isn't linked to anyone in SecFlash. Sign in with your password and link it from Account."
    case 'expired':
      return 'That sign-in expired or was already used. Start again.'
    case 'cancelled':
      return `The sign-in was cancelled at ${who}.`
    case 'locked':
      return 'Too many tries, wait 15 minutes'
    case 'taken':
      return `That ${who} account is already linked to someone else in SecFlash.`
    case 'already_linked':
      return `Your ${who} account is already linked.`
    default:
      return `Signing in with ${who} didn't work. Try again; the reason is in Settings → Logs.`
  }
}
