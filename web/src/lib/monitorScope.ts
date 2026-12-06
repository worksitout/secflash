// Monitoring's scope: all projects, one project, or one app inside a project. It lives in the URL
// (?project=<id>&app=<id>, so a link keeps it). The project is the same one the main sidebar's
// switcher holds (lib/project): a link's project is written to the switcher, and without one in
// the URL the switcher's is used, so the two can't disagree. The app is Monitoring's own and is
// remembered in the browser beside the project it belongs to; it comes back only while the
// switcher is still on that project. Outside Monitoring the scope reads as nothing picked.
// Uses: react. Used by: pages/monitoring (ScopeProvider, ScopePicker, the pages), the Monitoring
// data hooks (hooks-monitoring, hooks-threats).
import { createContext, useContext } from 'react'

export interface MonitorScope {
  projectId: number | null
  appId: number | null
}

export interface ScopeProject {
  id: number
  name: string
}

export interface ScopeApp {
  id: number
  name: string
  project_id: number
}

export interface MonitorScopeState extends MonitorScope {
  /** Every project and app (previews left out) the picker lists; empty until they load. */
  projects: ScopeProject[]
  apps: ScopeApp[]
  /** The picked project's and app's names, once the lists have them. */
  projectName: string
  appName: string
  pick: (scope: MonitorScope) => void
}

export const NO_SCOPE: MonitorScope = { projectId: null, appId: null }

const ScopeContext = createContext<MonitorScopeState>({
  ...NO_SCOPE,
  projects: [],
  apps: [],
  projectName: '',
  appName: '',
  pick: () => {},
})

export const MonitorScopeContext = ScopeContext
export const useMonitorScope = () => useContext(ScopeContext)

const KEY = 'secflash.monitorApp'

const id = (raw: string | null): number | null => {
  const n = Number(raw)
  return raw && Number.isInteger(n) && n > 0 ? n : null
}

/** The scope a URL names; null when it names none (the switcher's project then applies). */
export function readScopeParams(params: URLSearchParams): MonitorScope | null {
  const scope = { projectId: id(params.get('project')), appId: id(params.get('app')) }
  return scope.projectId === null && scope.appId === null ? null : scope
}

/** The same query with the scope written in; a repo or server picked inside the old scope goes. */
export function writeScopeParams(params: URLSearchParams, scope: MonitorScope): URLSearchParams {
  const next = new URLSearchParams(params)
  const before = readScopeParams(params) ?? NO_SCOPE
  if (before.projectId !== scope.projectId || before.appId !== scope.appId) {
    next.delete('repo')
    next.delete('server')
  }
  for (const [key, value] of [
    ['project', scope.projectId],
    ['app', scope.appId],
  ] as const) {
    if (value === null) next.delete(key)
    else next.set(key, String(value))
  }
  return next
}

/** The app picked last time, with its project. */
export function readStoredApp(): MonitorScope | null {
  try {
    const [project, app] = (localStorage.getItem(KEY) ?? '').split(':')
    const scope = { projectId: id(project), appId: id(app) }
    return scope.projectId !== null && scope.appId !== null ? scope : null
  } catch {
    return null
  }
}

export function storeApp(scope: MonitorScope): void {
  try {
    if (scope.projectId !== null && scope.appId !== null)
      localStorage.setItem(KEY, `${scope.projectId}:${scope.appId}`)
    else localStorage.removeItem(KEY)
  } catch {
    // private window or blocked storage: the app just isn't remembered
  }
}

/**
 * The scope in force. The URL wins; without one, the switcher's project and the remembered app
 * when it belongs to that project. Once the lists are known, an app sets its own project, and an
 * app or project that no longer exists falls back a level.
 */
export function resolveScope(
  url: MonitorScope | null,
  switcherProject: number | null,
  stored: MonitorScope | null,
  lists?: { projects: ScopeProject[]; apps: ScopeApp[] },
): MonitorScope {
  let scope: MonitorScope = url ?? {
    projectId: switcherProject,
    appId: stored && stored.projectId === switcherProject ? stored.appId : null,
  }
  if (!lists) return scope
  const app = lists.apps.find((a) => a.id === scope.appId)
  scope = app ? { projectId: app.project_id, appId: app.id } : { ...scope, appId: null }
  if (scope.projectId !== null && !lists.projects.some((p) => p.id === scope.projectId))
    return NO_SCOPE
  return scope
}

export const sameScope = (a: MonitorScope, b: MonitorScope) =>
  a.projectId === b.projectId && a.appId === b.appId
