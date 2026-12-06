// React Query hooks for the scan switches (Settings → Advanced, admins). Deep image scans:
// whether a code scan reads a base image's libraries, keys and settings too. Key checks: whether
// a code scan sends each key it finds to the service that issued it, to ask if it still works.
// Package health: whether each dependency's repo is looked up on OpenSSF Scorecard once a day.
// Uses: @tanstack/react-query, src/api/client.
// Used by: pages/settings (ImageScansCard, KeyChecksCard, PackageHealthCard).
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type ImageScans = components['schemas']['ImageScans']
export type KeyChecks = components['schemas']['KeyChecks']
export type PackageHealthState = components['schemas']['PackageHealthState']

const KEY = ['image-scans']
const KEY_CHECKS = ['key-checks']
const PACKAGE_HEALTH = ['package-health']

export const useImageScans = () =>
  useQuery({ queryKey: KEY, queryFn: () => call(api.GET('/api/settings/image-scans')) })

export function useSaveImageScans() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (deep: boolean) => call(api.PUT('/api/settings/image-scans', { body: { deep } })),
    onSuccess: (data) => qc.setQueryData(KEY, data),
  })
}

export const useKeyChecks = () =>
  useQuery({ queryKey: KEY_CHECKS, queryFn: () => call(api.GET('/api/settings/key-checks')) })

export function useSaveKeyChecks() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (live: boolean) => call(api.PUT('/api/settings/key-checks', { body: { live } })),
    onSuccess: (data) => qc.setQueryData(KEY_CHECKS, data),
  })
}

export const usePackageHealth = () =>
  useQuery({
    queryKey: PACKAGE_HEALTH,
    queryFn: () => call(api.GET('/api/settings/package-health')),
  })

export function useSavePackageHealth() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (on: boolean) => call(api.PUT('/api/settings/package-health', { body: { on } })),
    onSuccess: (data) => {
      qc.setQueryData(PACKAGE_HEALTH, data)
      // The Dependencies lists show or hide the Health column with the switch.
      void qc.invalidateQueries({ queryKey: ['apps'] })
    },
  })
}
