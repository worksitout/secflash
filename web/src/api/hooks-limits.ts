// React Query hook for the plan's limits: how many apps, reports a day and people this install
// may have, how long it may keep raw data, whether attack-style checks run, and what is used.
// Read-only: limits are set by the hosting service, never in the dashboard.
// Uses: @tanstack/react-query, src/api/client. Used by: PlanLimitsCard, NewScanDialog.
import { useQuery } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type PlanLimits = components['schemas']['LimitsOut']

export const useLimits = () =>
  useQuery({ queryKey: ['limits'], queryFn: () => call(api.GET('/api/limits')) })

/** False only once the limits say so: while loading, nothing is held back. */
export const useAttackChecksOff = () => useLimits().data?.attack_checks === false
