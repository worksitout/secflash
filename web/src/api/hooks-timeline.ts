// React Query hook for the app timeline: score, deploys and pushes, changes, issues and outages of
// one app over the last 7, 30 or 90 days, from one route.
// Uses: @tanstack/react-query, src/api/client, src/api/schema. Used by: pages/app (AppTimeline,
// TimelineDetail, timelineData), demo/fixtures/timeline.
import { useQuery } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type Timeline = components['schemas']['Timeline']
export type TimelineDays = 7 | 30 | 90

export const useTimeline = (appId: number, days: TimelineDays) =>
  useQuery({
    queryKey: ['apps', appId, 'timeline', days],
    queryFn: () =>
      call(
        api.GET('/api/apps/{app_id}/timeline', {
          params: { path: { app_id: appId }, query: { days } },
        }),
      ),
    // Keep the lanes on screen while another range loads, so the card doesn't jump.
    placeholderData: (prev) => prev,
  })
