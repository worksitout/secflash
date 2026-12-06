// React Query hooks for threats: the packages to act on (one row per package, by view), one
// package's advisories, the plain list of threats by state (Watching) and the summary counts with
// each feed's health, kept to the selected project and, inside Monitoring, to the app its scope
// picker names (lib/monitorScope). Every list is paged by the API with limit and offset: "Load
// more" asks for the next page, and total is the honest count. The hourly sync fills them, so they
// refresh once a minute.
// Uses: @tanstack/react-query, src/api/client, lib/project, lib/monitorScope.
// Used by: pages/monitoring.
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { LIST_ROWS, usePageSize } from '@/lib/pageSize'
import { useMonitorScope } from '@/lib/monitorScope'
import { useProject } from '@/lib/project'
import { api, call } from './client'

export type ThreatState = 'affects' | 'may_affect' | 'watching' | 'fixed'
export type ThreatView = 'update' | 'no_fix' | 'fixed'

const REFRESH = 60_000
/** Rows asked for at a time. */
export const THREAT_PAGE = LIST_ROWS.threats

interface Paged {
  total: number
  items: unknown[]
}

/** The offset of the next page, or undefined when everything is loaded. */
const nextOffset = (last: Paged, pages: Paged[]) => {
  const loaded = pages.reduce((n, p) => n + p.items.length, 0)
  return loaded < last.total && last.items.length > 0 ? loaded : undefined
}

export function useThreatSummary() {
  const { projectId } = useProject()
  const { appId } = useMonitorScope()
  return useQuery({
    queryKey: ['threats', 'summary', projectId, appId],
    queryFn: () =>
      call(
        api.GET('/api/threats/summary', {
          params: { query: { project_id: projectId ?? undefined, app_id: appId ?? undefined } },
        }),
      ),
    refetchInterval: REFRESH,
  })
}

/** One row per package: to update, with no fix yet, or fixed. */
export function useThreatPackages(view: ThreatView, enabled = true) {
  const { projectId } = useProject()
  const { appId } = useMonitorScope()
  const size = usePageSize(THREAT_PAGE)
  return useInfiniteQuery({
    queryKey: ['threats', 'packages', view, projectId, appId, size],
    enabled,
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      call(
        api.GET('/api/threats/packages', {
          params: {
            query: {
              view,
              project_id: projectId ?? undefined,
              app_id: appId ?? undefined,
              limit: size,
              offset: pageParam,
            },
          },
        }),
      ),
    getNextPageParam: nextOffset,
    refetchInterval: REFRESH,
  })
}

/** The advisories about one package, worst first; asked for only once its row is opened. */
export function usePackageAdvisories(ecosystem: string, name: string, enabled: boolean) {
  const { projectId } = useProject()
  const { appId } = useMonitorScope()
  const size = usePageSize(THREAT_PAGE)
  return useInfiniteQuery({
    queryKey: ['threats', 'advisories', ecosystem, name, projectId, appId, size],
    enabled,
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      call(
        api.GET('/api/threats/packages/advisories', {
          params: {
            query: {
              ecosystem,
              name,
              project_id: projectId ?? undefined,
              app_id: appId ?? undefined,
              limit: size,
              offset: pageParam,
            },
          },
        }),
      ),
    getNextPageParam: nextOffset,
  })
}

/** Threats one by one, in these states (the Watching tab). */
export function useThreats(states: ThreatState[], enabled = true) {
  const { projectId } = useProject()
  const { appId } = useMonitorScope()
  const size = usePageSize(THREAT_PAGE)
  return useInfiniteQuery({
    queryKey: ['threats', 'list', states, projectId, appId, size],
    enabled,
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      call(
        api.GET('/api/threats', {
          params: {
            query: {
              state: states,
              project_id: projectId ?? undefined,
              app_id: appId ?? undefined,
              limit: size,
              offset: pageParam,
            },
          },
        }),
      ),
    getNextPageParam: nextOffset,
    refetchInterval: REFRESH,
  })
}
