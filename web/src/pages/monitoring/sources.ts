// useMonitorSources: what the filter bar's dropdowns list: the real projects, apps (previews left
// out), connected repos and servers, inside Monitoring's scope: the picked project's apps and
// repos, or the one picked app and its repo. Until they've loaded `ready` is false, so a filter in
// the URL isn't dropped for being unknown.
// Uses: hooks (useApps), hooks-projects, hooks-servers, lib/monitorScope, ./types.
// Used by: useMonitorView, FilterBar, RepoUpdatesPage.
import { useApps } from '@/api/hooks'
import { useProjects } from '@/api/hooks-projects'
import { useServers } from '@/api/hooks-servers'
import { useMonitorScope } from '@/lib/monitorScope'
import type { MonitorSource } from './types'

export interface MonitorSources {
  ready: boolean
  projects: string[]
  apps: MonitorSource[]
  repos: MonitorSource[]
  servers: MonitorSource[]
}

export function useMonitorSources(): MonitorSources {
  const apps = useApps()
  const projects = useProjects()
  const servers = useServers()
  const { appId } = useMonitorScope()
  const names = new Map((projects.data ?? []).map((p) => [p.id, p.name]))
  const mine = (apps.data ?? []).filter((a) => !a.parent_id && (appId === null || a.id === appId))
  const project = (id?: number | null) => (id ? (names.get(id) ?? '') : '')
  const repoNames = new Map(
    mine.filter((a) => a.repo).map((a) => [a.repo as string, project(a.project_id)]),
  )
  return {
    ready: Boolean(apps.data && projects.data && servers.data),
    projects: [...names.values()],
    apps: mine.map((a) => ({ type: 'app', name: a.name, project: project(a.project_id) })),
    repos: [...repoNames].map(([name, p]) => ({ type: 'repo', name, project: p })),
    servers: (servers.data ?? []).map((s) => ({ type: 'server', name: s.name, project: '' })),
  }
}
