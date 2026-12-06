// React Query hooks for the Inventory page: an app's short lists, its visitor data map, its attack
// surface map and a page-by-page list of packages (an app's dependencies, a server's packages), with
// search, a filter and Load more. Nothing here starts a scan; reports and the daily newest-version
// check fill these.
// Uses: @tanstack/react-query, src/api/client, src/api/schema. Used by: pages/app (InventoryPage,
// InventoryDependencies, SurfaceMap, ThirdParties), lib/dataMap, pages/servers (ServerInventory,
// ServerPackages).
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'
import { LIST_ROWS, usePageSize } from '@/lib/pageSize'

export type PackagePage = components['schemas']['PackagePage']
export type PackageRow = components['schemas']['PackageOut']
export type NotReadFolder = components['schemas']['NotReadFolder']
export type PackageThreat = components['schemas']['PackageThreat']
export type InventoryLists = components['schemas']['InventoryLists']
export type DataMap = components['schemas']['DataMap']
export type DataMapFlow = components['schemas']['DataMapFlow']
export type SurfaceMap = components['schemas']['SurfaceMap']
export type PackageFilter = 'all' | 'threat' | 'outdated' | 'dev' | 'low_health'

/** Rows asked for at a time. */
export const INVENTORY_PAGE = LIST_ROWS.inventory

const nextOffset = (last: PackagePage, pages: PackagePage[]) => {
  const loaded = pages.reduce((n, p) => n + p.items.length, 0)
  return loaded < last.total && last.items.length > 0 ? loaded : undefined
}

export const useInventoryLists = (appId: number) =>
  useQuery({
    queryKey: ['apps', appId, 'inventory'],
    queryFn: () =>
      call(api.GET('/api/apps/{app_id}/inventory', { params: { path: { app_id: appId } } })),
  })

/** The visitor data map: who sends which kind of data to which company. */
export const useDataMap = (appId: number, enabled = true) =>
  useQuery({
    queryKey: ['apps', appId, 'inventory', 'data-map'],
    enabled,
    queryFn: () =>
      call(
        api.GET('/api/apps/{app_id}/inventory/data-map', { params: { path: { app_id: appId } } }),
      ),
  })

export const useSurfaceMap = (appId: number) =>
  useQuery({
    queryKey: ['apps', appId, 'surface-map'],
    queryFn: () =>
      call(
        api.GET('/api/apps/{app_id}/inventory/surface-map', {
          params: { path: { app_id: appId } },
        }),
      ),
  })

export const useDependencies = (appId: number, q: string, filter: PackageFilter) => {
  const size = usePageSize(INVENTORY_PAGE)
  return useInfiniteQuery({
    queryKey: ['apps', appId, 'dependencies', q, filter, size],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      call(
        api.GET('/api/apps/{app_id}/inventory/dependencies', {
          params: {
            path: { app_id: appId },
            query: { q, filter, limit: size, offset: pageParam },
          },
        }),
      ),
    getNextPageParam: nextOffset,
    // Keep the rows on screen while a new search loads, so the page doesn't jump.
    placeholderData: (prev) => prev,
  })
}

export const useServerPackages = (serverId: number, q: string, filter: PackageFilter) => {
  const size = usePageSize(INVENTORY_PAGE)
  return useInfiniteQuery({
    queryKey: ['server', serverId, 'packages', q, filter, size],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      call(
        api.GET('/api/servers/{server_id}/inventory/packages', {
          params: {
            path: { server_id: serverId },
            query: { q, filter, limit: size, offset: pageParam },
          },
        }),
      ),
    getNextPageParam: nextOffset,
    placeholderData: (prev) => prev,
  })
}
