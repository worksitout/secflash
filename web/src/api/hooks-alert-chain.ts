// React Query hooks for the alert follow-ups: the admin settings (the timed test alert, sending an
// unopened critical alert again, reminding about an open issue).
// Uses: @tanstack/react-query, src/api/client.ts.
// Used by: pages/settings (FollowUpCard), pages/alerts (ReminderSwitch, TestAlertSwitch).
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from './schema'
import { api, call } from './client'

export type AlertChain = components['schemas']['ChainOut']
export type AlertChainIn = components['schemas']['ChainIn']
export type TestAlert = components['schemas']['AlertTestOut']
export type FollowUp = components['schemas']['FollowUpOut']

/** `enabled: false` for people who may not read it (members), so nothing asks and fails. */
export const useAlertChain = (enabled = true) =>
  useQuery({
    queryKey: ['alert-chain'],
    queryFn: () => call(api.GET('/api/alerts/chain')),
    enabled,
  })

/** The saved settings as the body a save sends. */
export function chainBody(data: AlertChain): Required<AlertChainIn> {
  return {
    test_enabled: data.test.enabled,
    test_days: data.test.days,
    repeat_hours: data.follow_up.repeat_hours,
    repeat_channel: data.follow_up.repeat_channel ?? null,
    reminder_days: data.follow_up.reminder_days,
  }
}

export function useSaveAlertChain() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: AlertChainIn) => call(api.PUT('/api/alerts/chain', { body })),
    onSuccess: (data) => {
      qc.setQueryData(['alert-chain'], data)
      void qc.invalidateQueries({ queryKey: ['schedules'] })
    },
  })
}
