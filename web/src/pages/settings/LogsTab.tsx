// LogsTab (Settings → Logs): everything that happened, newest first: scans, issues, alerts, apps
// and projects, account and settings, including what the AI assistant did over MCP. Each entry
// names the person who did it (logged in, or through their MCP token). Filter by type, who
// (people, SecFlash or the AI assistant), person, app and text; the filters live in the URL
// (?type=scans&who=mcp&person=3&app=2&q=zap) like Issues and Scans; follows the project switcher. "Load more" shows older entries, 25 at a time. Events of a
// deleted app stay, marked "deleted app (name)". Export downloads the filtered log as CSV or JSON.
// Uses: Ago, hooks (useActivity, useApps, usePeople), lib/eventKinds, lib/project, ClearFilters, EmptyState,
// ExportMenu, QueryError, LiveRegion (the result count), ui/*.
// Used by: SettingsPage (the logs section).
import { History } from 'lucide-react'
import { useMemo } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useActivity, useApps, usePeople } from '@/api/hooks'
import { Ago } from '@/components/Ago'
import { ClearFilters } from '@/components/ClearFilters'
import { EmptyState } from '@/components/EmptyState'
import { ExportMenu, exportUrl } from '@/components/ExportMenu'
import { LiveRegion, countText } from '@/components/LiveRegion'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { SearchInput } from '@/components/ui/search'
import { ACTORS, EVENT_GROUPS, actorLabel } from '@/lib/eventKinds'
import { useProject } from '@/lib/project'
import { cn } from '@/lib/utils'
import { LoadMoreFooter } from '@/components/ListFooter'
import { LIST_ROWS } from '@/lib/pageSize'

export interface LogFilterState {
  type: string
  who: string
  person: string
  app: string
  q: string
}

const KEYS: (keyof LogFilterState)[] = ['type', 'who', 'person', 'app', 'q']

export function readLogFilters(params: URLSearchParams): LogFilterState {
  const f = { type: '', who: '', person: '', app: '', q: '' }
  for (const k of KEYS) f[k] = params.get(k) ?? ''
  if (f.app && !/^\d+$/.test(f.app)) f.app = ''
  if (f.person && !/^\d+$/.test(f.person)) f.person = ''
  return f
}

export function writeLogFilters(f: LogFilterState): URLSearchParams {
  const params = new URLSearchParams()
  for (const k of KEYS) if (f[k].trim()) params.set(k, k === 'q' ? f[k].trim() : f[k])
  return params
}

/** An event whose app was deleted since: the log keeps it and names the app it was. */
const deletedAppLabel = (name: string) => `deleted app (${name})`

export function LogsTab() {
  const [params, setParams] = useSearchParams()
  const filters = readLogFilters(params)
  const apps = useApps()
  const people = usePeople()
  const kinds = EVENT_GROUPS.find((g) => g.id === filters.type)?.kinds
  const events = useActivity({
    kinds,
    actor: filters.who,
    user_id: filters.person ? Number(filters.person) : undefined,
    app_id: filters.app ? Number(filters.app) : undefined,
    q: filters.q,
  })
  const pages = events.data?.pages
  const rows = useMemo(() => pages?.flat() ?? [], [pages])
  const filtered = KEYS.some((k) => filters[k] !== '')

  const update = (patch: Partial<LogFilterState>) =>
    setParams(writeLogFilters({ ...filters, ...patch }), { replace: true })
  const clear = () => {
    setParams({}, { replace: true })
  }

  const { projectId } = useProject()
  const exportHref = (format: string) =>
    exportUrl('/api/events/export', {
      kind: kinds,
      actor: filters.who || undefined,
      user_id: filters.person ? Number(filters.person) : undefined,
      app_id: filters.app ? Number(filters.app) : undefined,
      q: filters.q,
      project_id: projectId,
      format,
    })

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <SearchInput
          label="Search logs"
          placeholder="Search what happened"
          value={filters.q}
          onChange={(q) => update({ q })}
          className="w-60"
        />
        <Select
          aria-label="Type"
          value={filters.type}
          onValueChange={(v) => update({ type: v })}
          className="w-52"
        >
          <option value="">All types</option>
          {EVENT_GROUPS.map((g) => (
            <option key={g.id} value={g.id}>
              {g.label}
            </option>
          ))}
        </Select>
        <Select
          aria-label="Who"
          value={filters.who}
          onValueChange={(v) => update({ who: v })}
          className="w-44"
        >
          <option value="">Everyone</option>
          {ACTORS.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </Select>
        <Select
          aria-label="Person"
          value={filters.person}
          onValueChange={(v) => update({ person: v })}
          className="w-52"
        >
          <option value="">Any person</option>
          {people.data?.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </Select>
        <Select
          aria-label="App"
          value={filters.app}
          onValueChange={(v) => update({ app: v })}
          className="w-44"
        >
          <option value="">All apps</option>
          {apps.data?.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </Select>
        {filtered && <ClearFilters onClick={clear} />}
        <div className="ml-auto">
          <ExportMenu
            files={[
              { label: 'CSV', href: exportHref('csv') },
              { label: 'JSON', href: exportHref('json') },
            ]}
          />
        </div>
      </div>

      <LiveRegion
        text={
          events.data
            ? `${countText(rows.length, 'entry', !!events.hasNextPage, 'entries')} shown`
            : ''
        }
      />
      {events.isLoading && <ListSkeleton rows={6} />}
      <QueryError query={events} what="the logs" />
      {events.data && rows.length === 0 && (
        <EmptyState
          icon={History}
          title={filtered ? 'Nothing matches' : 'No activity yet'}
          text={
            filtered
              ? 'Try another type, person, app or search.'
              : 'Reports, new and fixed issues, alerts, and changes to apps and settings will be listed here.'
          }
          action={
            filtered ? (
              <Button variant="secondary" onClick={clear}>
                Clear filters
              </Button>
            ) : undefined
          }
        />
      )}
      {rows.length > 0 && (
        <Card>
          {rows.map((e) => (
            <div
              key={e.id}
              className="flex items-center gap-4 border-b border-line px-5 py-3 text-sm last:border-b-0"
            >
              <span className="min-w-0 flex-1 truncate">{e.message}</span>
              {e.app_id !== null ? (
                <Link to={`/apps/${e.app_id}/overview`} className="shrink-0 text-xs text-muted">
                  Open app
                </Link>
              ) : (
                e.app_name && (
                  <span className="max-w-48 shrink-0 truncate text-xs text-muted">
                    {deletedAppLabel(e.app_name)}
                  </span>
                )
              )}
              <span
                className="w-44 shrink-0 truncate text-xs text-muted"
                title={e.user_name || undefined}
              >
                {e.user_name}
              </span>
              <span
                className={cn(
                  'w-28 shrink-0 rounded-full px-2 py-0.5 text-center text-xs',
                  e.actor === 'mcp' ? 'bg-brand text-brand-ink' : 'bg-raised text-muted',
                )}
              >
                {actorLabel(e.actor)}
              </span>
              <Ago iso={e.at} className="w-28 shrink-0 text-right text-xs text-muted" />
            </div>
          ))}
          <LoadMoreFooter
            rows={LIST_ROWS.logs}
            shown={rows.length}
            more={!!events.hasNextPage}
            busy={events.isFetchingNextPage}
            onMore={() => void events.fetchNextPage()}
          />
        </Card>
      )}
    </div>
  )
}
