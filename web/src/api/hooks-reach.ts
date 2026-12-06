// React Query hook for Home's "Alert delivery": whether a problem would reach a person, one line
// each for the alert channels, the timed test alert, updates, backups, the restore test, unopened
// critical alerts and the site content watch (GET /api/home/reach; anyone logged in).
// Uses: @tanstack/react-query, src/api/client.ts. Used by: pages/home/ReachBlock.
import { useQuery } from '@tanstack/react-query'
import type { components } from './schema'
import { api, call } from './client'

export type Reach = components['schemas']['Reach']
export type ReachLine = components['schemas']['ReachLine']

export const useReach = () =>
  useQuery({
    queryKey: ['reach'],
    queryFn: () => call(api.GET('/api/home/reach')),
    // Lines change by themselves: a send fails, a test alert goes out, a watch looks.
    refetchInterval: 60_000,
  })
