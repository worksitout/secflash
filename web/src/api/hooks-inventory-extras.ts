// React Query hooks for Inventory's Routes and AI tabs: the routes the code declares against what
// the scans reached and the OpenAPI file, and the AI the repo uses. Both read what the newest code
// scan stored; nothing here starts a scan.
// Uses: @tanstack/react-query, src/api/client, src/api/schema. Used by: pages/app (InventoryRoutes,
// InventoryAi).
import { useQuery } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type RouteCoverage = components['schemas']['RouteCoverage']
export type RouteRow = components['schemas']['RouteRow']
export type RouteReason = components['schemas']['RouteReason']
export type AiInventory = components['schemas']['AiInventory']
export type AiPackage = components['schemas']['AiPackage']
export type AiModel = components['schemas']['AiModel']
export type AiTool = components['schemas']['AiTool']
export type AiMcpServer = components['schemas']['AiMcpServer']
export type PackageHealth = components['schemas']['PackageHealthOut']

export const useRouteCoverage = (appId: number) =>
  useQuery({
    queryKey: ['apps', appId, 'inventory', 'routes'],
    queryFn: () =>
      call(api.GET('/api/apps/{app_id}/inventory/routes', { params: { path: { app_id: appId } } })),
  })

export const useAiInventory = (appId: number) =>
  useQuery({
    queryKey: ['apps', appId, 'inventory', 'ai'],
    queryFn: () =>
      call(api.GET('/api/apps/{app_id}/inventory/ai', { params: { path: { app_id: appId } } })),
  })
