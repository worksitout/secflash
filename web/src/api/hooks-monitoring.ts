// React Query hooks for Monitoring's own API: what changed in the last 30 days, the pull request
// reviews, each app's code (last scan, open code issues, advisories), how the hourly app checks are
// doing, the setup steps (ticked from what is really set up), and marking the wizard finished or
// opening it again. The feed, the reviews and the code rows are asked for inside Monitoring's scope
// (the picked project and app), so the server cuts its lists inside that scope.
// Uses: @tanstack/react-query, src/api/client.ts, lib/project, lib/monitorScope.
// Used by: pages/monitoring.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useMonitorScope } from '@/lib/monitorScope'
import { useProject } from '@/lib/project'
import type { components } from './schema'
import { api, call } from './client'

export type FeedRow = components['schemas']['FeedRow']
export type DriftStatus = components['schemas']['DriftStatus']
export type ReviewRow = components['schemas']['ReviewRow']
export type ReviewItem = components['schemas']['ReviewItem']
export type ReviewPackage = components['schemas']['ReviewPackage']
export type MonitoringSetup = components['schemas']['MonitoringSetup']
export type SetupStep = components['schemas']['SetupStep']
export type SetupItem = components['schemas']['SetupItem']

export type CodeWatch = components['schemas']['CodeWatch']

/** The scope as the API takes it; nothing picked sends no parameter. */
function useScopeQuery() {
  const { projectId } = useProject()
  const { appId } = useMonitorScope()
  return { project_id: projectId ?? undefined, app_id: appId ?? undefined }
}

export const useMonitorFeed = () => {
  const query = useScopeQuery()
  return useQuery({
    queryKey: ['monitor-feed', query],
    queryFn: () => call(api.GET('/api/monitoring/feed', { params: { query } })),
    refetchInterval: 60_000,
  })
}

export const useReviews = () => {
  const query = useScopeQuery()
  return useQuery({
    queryKey: ['monitor-reviews', query],
    queryFn: () => call(api.GET('/api/monitoring/reviews', { params: { query } })),
    refetchInterval: 60_000,
  })
}

/** Each app with code in the scope: its last code scan, open code issues and open advisories. */
export const useCodeWatch = () => {
  const query = useScopeQuery()
  return useQuery({
    queryKey: ['monitor-code', query],
    queryFn: () => call(api.GET('/api/monitoring/code', { params: { query } })),
    refetchInterval: 60_000,
  })
}

export const useDriftStatus = () =>
  useQuery({
    queryKey: ['monitor-drift'],
    queryFn: () => call(api.GET('/api/monitoring/drift')),
    refetchInterval: 60_000,
  })

export const useMonitoringSetup = () =>
  useQuery({
    queryKey: ['monitoring-setup'],
    queryFn: () => call(api.GET('/api/monitoring/setup')),
    // Steps tick themselves as things get set up, including behind the wizard.
    refetchInterval: 30_000,
  })

export function useFinishMonitoringSetup() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (finished: boolean) =>
      call(api.PUT('/api/monitoring/setup', { body: { finished } })),
    onSuccess: (data) => qc.setQueryData(['monitoring-setup'], data),
  })
}
