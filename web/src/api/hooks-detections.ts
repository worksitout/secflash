// React Query hook for Monitoring's Detections: what the host watch saw change on the box in the
// last 30 days, with how the watch itself is doing (running, off, not set up, the last look failed).
// Uses: @tanstack/react-query, src/api/client.ts.
// Used by: pages/monitoring (Detections, Overview, Coverage), lib/detections.
import { useQuery } from '@tanstack/react-query'
import type { components } from './schema'
import { api, call } from './client'

export type Detection = components['schemas']['DetectionOut']
export type WatchState = components['schemas']['WatchState']

export const useDetections = () =>
  useQuery({
    queryKey: ['detections'],
    queryFn: () => call(api.GET('/api/detections')),
    refetchInterval: 60_000,
  })
