// The Routes tab of an app's Inventory: every route the code declares (OWASP Noir, read by the code
// scan) against what the scans reached and the repo's OpenAPI file. A line with the commit and the
// newest scan, five figures, reach by part of the app, why routes were not reached, then the route
// table with search, filter chips and Load more. Everything is in one answer, so search and filters
// work on the page.
// Uses: api/hooks-inventory-extras, components (StatStrip, inventory/InventoryTable, EmptyState,
// QueryError, skeletons, ListFooter, report/Codes chip style), ui (card, chip-tabs, search),
// lib/utils. Used by: InventoryPage.
import { Route } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { type RouteCoverage, type RouteRow, useRouteCoverage } from '@/api/hooks-inventory-extras'
import { EmptyState, StateNote } from '@/components/EmptyState'
import { InventoryTable, MONO, Muted } from '@/components/inventory/InventoryTable'
import { LoadMoreFooter } from '@/components/ListFooter'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { StatCell, StatStrip } from '@/components/StatStrip'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { SearchInput } from '@/components/ui/search'
import { LIST_ROWS } from '@/lib/pageSize'
import { cn, dateOnly, dateTime } from '@/lib/utils'

export const ROUTE_CHIP =
  'inline-flex h-5 shrink-0 items-center rounded-sm border border-line bg-raised px-1.5 font-mono text-[0.7188rem] font-medium whitespace-nowrap text-muted'

type RouteFilter = 'all' | 'not_reached' | 'missing' | 'only'

function matches(row: RouteRow, filter: RouteFilter): boolean {
  if (filter === 'not_reached')
    return row.in_code && ['not_reached', 'answered_404'].includes(row.state)
  if (filter === 'missing') return row.openapi === 'missing'
  if (filter === 'only') return row.openapi === 'only'
  return true
}

function ScanState({ row }: { row: RouteRow }) {
  if (row.state === 'reached')
    return (
      <span className="text-meta inline-flex items-center gap-1.5 font-medium whitespace-nowrap text-ok">
        <span aria-hidden className="size-2 shrink-0 bg-ok" />
        Reached
      </span>
    )
  if (row.state === 'answered_404' && !row.in_code) return <Muted>Answered 404</Muted>
  if (row.state === 'not_reached' || row.state === 'answered_404')
    return (
      <>
        <span className="text-meta inline-flex items-center gap-1.5 font-medium whitespace-nowrap text-medium">
          <span aria-hidden className="size-2 shrink-0 bg-medium" />
          Not reached
        </span>
        {row.reason && (
          <span className="mt-0.5 block text-xs text-muted">
            {row.needs ? `Needs the ${row.needs} role` : row.reason}
          </span>
        )}
      </>
    )
  return <Muted>{row.in_code ? 'Not scanned yet' : 'Not reached'}</Muted>
}

function SpecCell({ row }: { row: RouteRow }) {
  if (row.openapi === 'listed') return <Muted>Listed</Muted>
  if (row.openapi === 'missing') return <span className="text-medium-text">Missing</span>
  return <span className="text-info-text">Only here</span>
}

function cells(row: RouteRow, spec: boolean) {
  const params = row.params.map((p) => `${p.where}: ${p.names}`).join(' · ')
  return [
    <span key="route" className="flex items-center gap-2">
      <span className={ROUTE_CHIP}>{row.method}</span>
      <span className="font-mono text-table break-all">{row.path}</span>
    </span>,
    params ? (
      <span key="params" className={cn(MONO, 'text-muted')}>
        {params}
      </span>
    ) : (
      <Muted key="params">None</Muted>
    ),
    row.in_code ? (
      <span key="code" className={cn(MONO, 'text-muted')}>
        {row.file}
        {row.line ? `:${row.line}` : ''}
      </span>
    ) : (
      <Muted key="code">Not in the code</Muted>
    ),
    <ScanState key="scan" row={row} />,
    ...(spec ? [<SpecCell key="spec" row={row} />] : []),
  ]
}

function Parts({ data }: { data: RouteCoverage }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Reached, by part of the app</CardTitle>
        <span className="text-xs text-muted">
          {data.reached} of {data.routes}
        </span>
      </CardHeader>
      <ul className="divide-y divide-line text-sm">
        {data.parts.map((p) => (
          <li
            key={p.part}
            className="grid grid-cols-[9rem_minmax(0,1fr)_4.5rem] items-center gap-4 px-5 py-2.5"
          >
            <span className="truncate font-mono text-xs" title={p.part}>
              {p.part}
            </span>
            <div
              role="meter"
              aria-label={`${p.part} reached`}
              aria-valuemin={0}
              aria-valuemax={p.total}
              aria-valuenow={p.reached}
              className="relative h-1.5 overflow-hidden rounded-sm bg-raised"
            >
              <span
                className="absolute inset-y-0 left-0 bg-kind-1"
                style={{ width: `${p.total ? Math.round((100 * p.reached) / p.total) : 0}%` }}
              />
            </div>
            <span className="text-right font-mono text-xs text-muted">
              {p.reached} of {p.total}
            </span>
          </li>
        ))}
        {data.parts_left_out > 0 && (
          <li className="px-5 py-2.5 text-xs text-muted">
            {data.parts_left_out} more parts in the table below
          </li>
        )}
      </ul>
    </Card>
  )
}

function Reasons({ data, appId }: { data: RouteCoverage; appId: number }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          Why {data.not_reached} route{data.not_reached === 1 ? ' was' : 's were'} not reached
        </CardTitle>
      </CardHeader>
      <ul className="divide-y divide-line text-sm">
        {data.reasons.map((r) => (
          <li key={r.key} className="flex items-start gap-4 px-5 py-3">
            <span className="w-8 shrink-0 font-heading text-xl leading-6 font-extrabold tabular-nums">
              {r.count}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block font-medium">{r.title}</span>
              <span className="block text-xs break-words text-muted">{r.line}</span>
            </span>
          </li>
        ))}
      </ul>
      {data.needs_login && (
        <div className="border-t border-line px-5 py-3">
          <Link to={`/apps/${appId}/settings#test-login`} className="text-sm font-medium">
            Add a test login in App settings
          </Link>
        </div>
      )}
    </Card>
  )
}

export function InventoryRoutes({ appId }: { appId: number }) {
  const query = useRouteCoverage(appId)
  const [q, setQ] = useState('')
  const [filter, setFilter] = useState<RouteFilter>('all')
  const [shown, setShown] = useState<number>(LIST_ROWS.inventory)
  if (query.isError) return <QueryError query={query} what="the routes" />
  if (!query.data) return <CardSkeleton lines={6} />
  const data = query.data
  if (!data.read)
    return (
      <EmptyState
        icon={Route}
        title="No routes read yet"
        text="A report with the code scan lists every route in the linked repo and how much of it the scans reached."
      />
    )
  const spec = data.openapi !== ''
  const needle = q.trim().toLowerCase()
  const searched = needle
    ? data.rows.filter((r) => r.path.toLowerCase().includes(needle))
    : data.rows
  const rows = searched.filter((r) => matches(r, filter))
  const count = (f: RouteFilter) => searched.filter((r) => matches(r, f)).length
  return (
    <div className="space-y-4">
      <p className="flex flex-wrap items-center gap-4 text-body">
        {data.repo && (
          <span>
            <span className="text-muted">From the code:</span>{' '}
            <span className="font-mono text-xs">{data.repo}</span>
            {data.commit && (
              <>
                {' '}
                at <span className="font-mono text-xs">{data.commit}</span>
              </>
            )}
            , {dateOnly(data.code_at)}
          </span>
        )}
        <span>
          <span className="text-muted">Scan:</span>{' '}
          {data.scanned ? `report of ${dateTime(data.scanned_at)}` : 'none yet'}
        </span>
        <Link to="/docs/inventory-code#routes" className="text-meta text-muted hover:text-fg">
          How routes are found
        </Link>
      </p>
      <StatStrip>
        <StatCell label="Routes in the code" value={data.routes} severity={null} />
        <StatCell
          label="Reached by the scan"
          value={data.scanned ? data.reached : null}
          unit={`of ${data.routes}`}
          severity={data.scanned ? (data.reached < data.routes ? 'medium' : 'ok') : null}
        />
        {spec && (
          <StatCell
            label={`Not in ${data.openapi}`}
            value={data.not_in_openapi}
            unit={data.not_in_openapi === 1 ? 'route' : 'routes'}
            severity={data.not_in_openapi ? 'medium' : 'ok'}
          />
        )}
        {spec && (
          <StatCell
            label={`Only in ${data.openapi}`}
            value={data.only_in_openapi}
            unit={data.only_in_openapi === 1 ? 'route' : 'routes'}
            severity={data.only_in_openapi ? 'info' : 'ok'}
          />
        )}
        <StatCell label="Parameters" value={data.params} severity={null} />
      </StatStrip>
      {data.routes > 0 && data.scanned && (
        <div className={cn('grid gap-4', data.reasons.length > 0 && 'grid-cols-2')}>
          <Parts data={data} />
          {data.reasons.length > 0 && <Reasons data={data} appId={appId} />}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-4 pt-2">
        <SearchInput
          className="w-72"
          value={q}
          onChange={(v) => {
            setQ(v)
            setShown(LIST_ROWS.inventory)
          }}
          label="Search routes"
          placeholder="Search"
        />
        <ChipTabs
          label="Show"
          value={filter}
          onChange={(v) => {
            setFilter(v as RouteFilter)
            setShown(LIST_ROWS.inventory)
          }}
          tabs={[
            { value: 'all', label: 'All', count: searched.length },
            ...(data.scanned
              ? [{ value: 'not_reached', label: 'Not reached', count: count('not_reached') }]
              : []),
            ...(spec
              ? [
                  { value: 'missing', label: `Not in ${data.openapi}`, count: count('missing') },
                  { value: 'only', label: `Only in ${data.openapi}`, count: count('only') },
                ]
              : []),
          ]}
        />
      </div>
      {rows.length === 0 ? (
        <StateNote tone="neutral">No routes match.</StateNote>
      ) : (
        <InventoryTable
          label="Routes"
          head={['Route', 'Parameters', 'In the code', 'Scan', ...(spec ? [data.openapi] : [])]}
          rows={rows.slice(0, shown).map((r) => cells(r, spec))}
          footer={
            <LoadMoreFooter
              rows={LIST_ROWS.inventory}
              shown={Math.min(shown, rows.length)}
              total={rows.length}
              more={shown < rows.length}
              busy={false}
              onMore={() => setShown((n) => n + LIST_ROWS.inventory)}
            />
          }
        />
      )}
    </div>
  )
}
