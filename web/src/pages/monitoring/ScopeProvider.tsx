// ScopeProvider: works out Monitoring's scope (lib/monitorScope) for every page under it and keeps
// its three places in step: the URL (?project=&app=), the main sidebar's project switcher and the
// remembered app. A link's scope is written to the switcher once; picking in the scope picker sets
// all three at once. Inside it the data hooks read the scope's project (ProjectScope) and app.
// Uses: react, react-router, hooks (useApps), hooks-projects, lib/monitorScope, lib/project.
// Used by: MonitoringLayout.
import { type ReactNode, useCallback, useEffect, useMemo, useRef } from 'react'
import { useSearchParams } from 'react-router'
import { useApps } from '@/api/hooks'
import { useProjects } from '@/api/hooks-projects'
import {
  type MonitorScope,
  MonitorScopeContext,
  type MonitorScopeState,
  readScopeParams,
  readStoredApp,
  resolveScope,
  sameScope,
  storeApp,
  writeScopeParams,
} from '@/lib/monitorScope'
import { ProjectScope } from '@/lib/project'

export function ScopeProvider({
  switcher,
  children,
}: {
  /** The main sidebar's project switcher, read outside Monitoring's own project scope. */
  switcher: { projectId: number | null; setProjectId: (id: number | null) => void }
  children: ReactNode
}) {
  const [params, setParams] = useSearchParams()
  // Asked for under all projects (MonitoringLayout), so the picker lists every one.
  const allApps = useApps().data
  const allProjects = useProjects().data
  const lists = useMemo(
    () =>
      allApps && allProjects
        ? { projects: allProjects, apps: allApps.filter((a) => !a.parent_id) }
        : undefined,
    [allApps, allProjects],
  )
  const inUrl = readScopeParams(params)
  const scope = resolveScope(inUrl, switcher.projectId, readStoredApp(), lists)
  const { projectId, appId } = scope
  const { setProjectId } = switcher
  const ready = Boolean(lists)

  // The URL says the scope in force, so a copied link keeps it and a stale id leaves.
  const said = (key: string, id: number | null) => params.get(key) === (id ? String(id) : null)
  const stale = ready && !(said('project', projectId) && said('app', appId))
  useEffect(() => {
    if (stale) setParams(writeScopeParams(params, { projectId, appId }), { replace: true })
  }, [stale, params, projectId, appId, setParams])

  // A scope that arrived in the URL (a link) moves the switcher and the remembered app, once per
  // URL: a pick sets them itself, and must not be undone while the URL catches up.
  const handled = useRef<string | null>(null)
  const urlKey = inUrl ? `${inUrl.projectId}:${inUrl.appId}` : ''
  useEffect(() => {
    if (!ready || handled.current === urlKey) return
    handled.current = urlKey
    if (!urlKey) return
    if (switcher.projectId !== projectId) setProjectId(projectId)
    storeApp({ projectId, appId })
  }, [ready, urlKey, projectId, appId, switcher.projectId, setProjectId])

  const pick = useCallback(
    (next: MonitorScope) => {
      if (sameScope(next, { projectId, appId })) return
      setProjectId(next.projectId)
      storeApp(next)
      setParams(writeScopeParams(params, next), { replace: true })
    },
    [projectId, appId, params, setParams, setProjectId],
  )

  const state = useMemo<MonitorScopeState>(
    () => ({
      projectId,
      appId,
      projects: lists?.projects ?? [],
      apps: lists?.apps ?? [],
      projectName: lists?.projects.find((p) => p.id === projectId)?.name ?? '',
      appName: lists?.apps.find((a) => a.id === appId)?.name ?? '',
      pick,
    }),
    [projectId, appId, lists, pick],
  )

  return (
    <MonitorScopeContext.Provider value={state}>
      <ProjectScope projectId={projectId}>{children}</ProjectScope>
    </MonitorScopeContext.Provider>
  )
}
