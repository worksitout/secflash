// React Query hooks for an app's Visuals page: the data paths graph (up to 200 paths, for the
// zoomable canvas), what sits in one folder of the code, the open issues each report kept in a
// time frame, and the files the newest code scan read per language. One route each.
// Uses: @tanstack/react-query, src/api/client, src/api/schema.
// Used by: pages/app/visuals (DataPaths, CodeByFolder, OpenIssuesChart, CodeRead),
// demo/fixtures/visuals.
import { useQuery } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

/** An entry's names and route may be missing: data made before the API had them (the tests'
 * fixtures) leaves them out, and the page reads them as "none". */
export type PathEntry = Omit<components['schemas']['PathEntry'], 'names' | 'route'> & {
  names?: string[]
  route?: string | null
}
export type DataPathsData = Omit<components['schemas']['DataPaths'], 'entries'> & {
  entries: PathEntry[]
}
/** The graph as the API sends it, every field there (the demo answers with this). */
export type DataPathsResponse = components['schemas']['DataPaths']
export type PathEdge = components['schemas']['PathEdge']
export type PathMiddle = components['schemas']['PathMiddle']
export type CodeFoldersData = components['schemas']['CodeFolders']
export type FolderBlock = components['schemas']['FolderBlock']
export type OpenIssuePoints = components['schemas']['OpenIssuePoints']
export type CodeReadData = components['schemas']['CodeRead']
export type LanguageRead = components['schemas']['LanguageRead']

/** The most paths the page asks for: every split can show them on the canvas. */
export const PATHS_LIMIT = 200

export const useDataPaths = (appId: number) =>
  useQuery({
    queryKey: ['apps', appId, 'visuals', 'paths', PATHS_LIMIT],
    queryFn: () =>
      call(
        api.GET('/api/apps/{app_id}/visuals/paths', {
          params: { path: { app_id: appId }, query: { limit: PATHS_LIMIT } },
        }),
      ),
  })

export const useCodeFolders = (appId: number, path: string) =>
  useQuery({
    queryKey: ['apps', appId, 'visuals', 'folders', path],
    queryFn: () =>
      call(
        api.GET('/api/apps/{app_id}/visuals/folders', {
          params: { path: { app_id: appId }, query: { path } },
        }),
      ),
    // Keep the blocks on screen while the next folder loads.
    placeholderData: (prev) => prev,
  })

/** since and until are yyyy-mm-dd days; null leaves that end open. */
export const useOpenIssuePoints = (appId: number, since: string | null, until: string | null) =>
  useQuery({
    queryKey: ['apps', appId, 'visuals', 'open-issues', since, until],
    queryFn: () =>
      call(
        api.GET('/api/apps/{app_id}/visuals/open-issues', {
          params: {
            path: { app_id: appId },
            query: { since: since ?? undefined, until: until ?? undefined },
          },
        }),
      ),
    placeholderData: (prev) => prev,
  })

export const useCodeRead = (appId: number) =>
  useQuery({
    queryKey: ['apps', appId, 'visuals', 'languages'],
    queryFn: () =>
      call(
        api.GET('/api/apps/{app_id}/visuals/languages', { params: { path: { app_id: appId } } }),
      ),
  })
