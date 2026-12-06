// What Monitoring's Overview lists as being watched, worked out from data the app already loads:
// one row per site (Home's summaries), per repo (the code rows joined to the same apps), per
// server and per hosting account, the worst thing each module has to say, and the rows grouped by
// project when every project shows. Pure functions, so the page and its tests agree.
// Uses: api/types, hooks-cloud, hooks-detections, hooks-monitoring (types), lib/monitorScope.
// Used by: WatchModules, its tests.
import type { CloudProvider } from '@/api/hooks-cloud'
import type { Detection } from '@/api/hooks-detections'
import type { CodeWatch } from '@/api/hooks-monitoring'
import type { HomeData, UptimeDay } from '@/api/types'
import type { MonitorScope, ScopeProject } from '@/lib/monitorScope'

export type Tone = 'critical' | 'medium' | 'neutral'

export interface Headline {
  text: string
  tone: Tone
}

export interface SiteRow {
  id: number
  projectId: number
  name: string
  host: string
  /** Uptime is being checked. */
  watched: boolean
  up: boolean | null
  uptime30: number | null
  days: UptimeDay[]
  sslDays: number | null
  lastReport: string | null
}

export interface RepoRow {
  id: number
  projectId: number
  name: string
  /** owner/name, or what was uploaded when no repo is linked. */
  repo: string
  lastScan: string | null
  open: { critical: number; medium: number; info: number }
  advisories: number
}

export interface ServerRow {
  id: number
  name: string
  host: string
  healthAt: string | null
  healthFailed: boolean
  lastAudit: string | null
  /** Detections on it that nobody marked as expected; null while they aren't known. */
  detections: number | null
}

export interface HostingRow {
  provider: string
  name: string
  checkedAt: string | null
  failed: boolean
  toFix: number
}

/** A certificate this close to its end is the module's worst state. */
export const CERT_SOON_DAYS = 14

const inScope = (home: HomeData, scope: MonitorScope) =>
  home.apps.filter((a) => scope.appId === null || a.app.id === scope.appId)

/** Apps with a website. */
export function siteRows(home: HomeData, scope: MonitorScope): SiteRow[] {
  return inScope(home, scope)
    .filter((a) => a.app.url)
    .map((a) => ({
      id: a.app.id,
      projectId: a.app.project_id,
      name: a.app.name,
      host: a.app.host ?? '',
      watched: a.uptime.available,
      up: a.uptime.available ? a.uptime.healthy : null,
      uptime30: a.uptime.uptime_30d,
      days: a.uptime.days ?? [],
      sslDays: a.ssl_days_left,
      lastReport: a.app.last_scan_at ?? null,
    }))
}

/** Apps with code: the server's code rows, named from the same apps Sites lists. */
export function repoRows(home: HomeData, code: CodeWatch[], scope: MonitorScope): RepoRow[] {
  const apps = new Map(inScope(home, scope).map((a) => [a.app.id, a.app]))
  return code.flatMap((c) => {
    const app = apps.get(c.app_id)
    if (!app) return []
    return [
      {
        id: app.id,
        projectId: app.project_id,
        name: app.name,
        repo: app.repo || 'Uploaded code',
        lastScan: c.last_scan_at,
        open: c.open_issues,
        advisories: c.advisories,
      },
    ]
  })
}

interface ServerLike {
  id: number
  name: string
  host: string
  health: Record<string, unknown>
  health_at: string | null
  last_audit_at: string | null
}

export function serverRows(servers: ServerLike[], detections?: Detection[]): ServerRow[] {
  return servers.map((s) => ({
    id: s.id,
    name: s.name,
    host: s.host,
    healthAt: s.health_at,
    healthFailed: Boolean(s.health?.error),
    lastAudit: s.last_audit_at,
    detections: detections
      ? detections.filter((d) => d.server_id === s.id && d.status === 'new').length
      : null,
  }))
}

/** Connected hosting accounts (GitHub's check reads repo settings, not a hosting account). */
export function hostingRows(cloud: CloudProvider[]): HostingRow[] {
  return cloud
    .filter((c) => c.connected && c.hosting !== false)
    .map((c) => ({
      provider: c.provider,
      name: c.name,
      checkedAt: c.checked_at,
      failed: c.status === 'failed',
      toFix: c.findings.length,
    }))
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

export function sitesHeadline(rows: SiteRow[]): Headline {
  const watched = rows.filter((r) => r.watched)
  const down = watched.filter((r) => r.up === false).length
  if (down) return { text: `${down} of ${watched.length} down`, tone: 'critical' }
  const certs = rows.flatMap((r) => (r.sslDays === null ? [] : [r.sslDays]))
  const soonest = certs.length ? Math.min(...certs) : null
  if (soonest !== null && soonest < 0) return { text: 'Certificate expired', tone: 'critical' }
  if (soonest !== null && soonest <= CERT_SOON_DAYS)
    return { text: `Certificate ends in ${plural(soonest, 'day')}`, tone: 'medium' }
  return { text: watched.length ? `${watched.length} up` : 'Uptime not watched', tone: 'neutral' }
}

export function reposHeadline(rows: RepoRow[]): Headline {
  const sum = (key: 'critical' | 'medium') => rows.reduce((n, r) => n + r.open[key], 0)
  const critical = sum('critical')
  if (critical) return { text: `${critical} critical`, tone: 'critical' }
  const medium = sum('medium')
  if (medium) return { text: `${medium} medium`, tone: 'medium' }
  const advisories = rows.reduce((n, r) => n + r.advisories, 0)
  if (advisories) return { text: plural(advisories, 'advisory', 'advisories'), tone: 'medium' }
  const unscanned = rows.filter((r) => !r.lastScan).length
  if (unscanned) return { text: `${unscanned} not scanned yet`, tone: 'neutral' }
  return { text: 'No open code issues', tone: 'neutral' }
}

export function serversHeadline(rows: ServerRow[]): Headline | null {
  const failed = rows.filter((r) => r.healthFailed).length
  if (failed) return { text: `${plural(failed, 'reading')} failed`, tone: 'critical' }
  const detections = rows.reduce((n, r) => n + (r.detections ?? 0), 0)
  if (detections) return { text: `${plural(detections, 'detection')} to look at`, tone: 'medium' }
  return null
}

export function hostingHeadline(rows: HostingRow[]): Headline | null {
  const failed = rows.filter((r) => r.failed).length
  if (failed) return { text: `${plural(failed, 'check')} failed`, tone: 'critical' }
  const toFix = rows.reduce((n, r) => n + r.toFix, 0)
  if (toFix) return { text: `${toFix} to fix`, tone: 'medium' }
  return null
}

export interface Group<T> {
  /** The project the rows belong to; null when the list isn't split by project. */
  project: ScopeProject | null
  rows: T[]
}

/** With every project showing, the rows under their project's name (A to Z); else one list. */
export function byProject<T extends { projectId: number }>(
  rows: T[],
  scope: MonitorScope,
  projects: ScopeProject[],
): Group<T>[] {
  if (scope.projectId !== null || projects.length === 0) return [{ project: null, rows }]
  const known = new Set(projects.map((p) => p.id))
  const groups: Group<T>[] = [...projects]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((project) => ({ project, rows: rows.filter((r) => r.projectId === project.id) }))
    .filter((g) => g.rows.length > 0)
  // A project the list doesn't have yet (just made): its rows still show.
  const rest = rows.filter((r) => !known.has(r.projectId))
  return rest.length ? [...groups, { project: null, rows: rest }] : groups
}
