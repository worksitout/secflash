// The Dependencies tab of an app's Inventory: every package from the code scan and the pages, with
// search, filter chips with real counts and Load more. The Latest column and the Outdated chip show
// once the daily newest-version check has an answer; the Health column and the Low health chip once
// the package health lookup (Settings, Advanced, off unless an admin turned it on) has one. Says
// when only the site's libraries are known.
// Uses: api/hooks-inventory, NotReadFolders, components/inventory/InventoryTable, EmptyState,
// NewScanDialog, QueryError, SeverityBadge, skeletons, ui/chip-tabs, ui/search, lib/utils,
// lucide-react. Used by: InventoryPage.
import { Package } from 'lucide-react'
import { useState } from 'react'
import { type PackageFilter, type PackageRow, useDependencies } from '@/api/hooks-inventory'
import { EmptyState, StateNote } from '@/components/EmptyState'
import { InventoryTable, MONO, Muted, ThreatCell } from '@/components/inventory/InventoryTable'
import { NewScanButton } from '@/components/NewScanDialog'
import { NotReadFolders } from './NotReadFolders'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { SearchInput } from '@/components/ui/search'
import { LoadMoreFooter } from '@/components/ListFooter'
import { LIST_ROWS } from '@/lib/pageSize'
import { Logo } from '@/components/Logo'
import { SeverityDot } from '@/components/SeverityBadge'
import { ago } from '@/lib/utils'

/** Shipped or dev, then direct or indirect where the lockfile tells; "seen on the site" otherwise. */
export function usedIn(row: PackageRow): string {
  const kind = row.exposure === 'dev' ? 'Dev' : 'Shipped'
  if (row.direct !== null && row.direct !== undefined)
    return `${kind}, ${row.direct ? 'direct' : 'indirect'}`
  return row.found_in.includes('code') ? kind : `${kind}, seen on the site`
}

/** The licence, marked when it is the registry's answer for this version, not the lockfile's. */
export function licenceOf(row: PackageRow): string {
  if (!row.licence) return 'Not known'
  return row.licence_from_registry ? `${row.licence} (registry)` : row.licence
}

function Latest({ row }: { row: PackageRow }) {
  if (row.outdated) return <span className={MONO}>{row.latest}</span>
  return <Muted>{row.latest ? 'Up to date' : 'Not known'}</Muted>
}

/** The dot beside a Scorecard score: 7 and up is good, under 4 is low health. */
export function healthTone(score: number): string {
  return score >= 7 ? 'ok' : score >= 4 ? 'medium' : 'critical'
}

const HEALTH_STATE: Record<string, string> = {
  unlisted: 'Not on a public registry',
  no_repo: 'No repo listed',
  not_scored: 'Not scored by OpenSSF',
}

export function Health({ row }: { row: PackageRow }) {
  const h = row.health
  if (!h) return <Muted>Not looked up yet</Muted>
  if (h.score === null || h.score === undefined)
    return <Muted>{HEALTH_STATE[h.state] ?? 'Not known'}</Muted>
  return (
    <span className="flex items-start gap-2">
      <span className="inline-flex items-center gap-1.5 pt-0.5">
        <SeverityDot severity={healthTone(h.score)} />
        <span className="font-mono text-xs font-medium text-fg">{h.score.toFixed(1)}</span>
      </span>
      {h.note && <span className="text-xs text-muted">{h.note}</span>}
    </span>
  )
}

function cells(row: PackageRow, latest: boolean, health: boolean) {
  return [
    <span
      key="name"
      className="flex items-center gap-2.5 font-mono text-table"
      title={row.ecosystem}
    >
      <Logo name={row.ecosystem} kind="package" bare />
      {row.name}
    </span>,
    <span key="version" className={MONO}>
      {row.version || 'Not known'}
    </span>,
    ...(latest ? [<Latest key="latest" row={row} />] : []),
    <Muted key="used">{usedIn(row)}</Muted>,
    <Muted key="licence">{licenceOf(row)}</Muted>,
    ...(health ? [<Health key="health" row={row} />] : []),
    <ThreatCell key="threat" threats={row.threats} />,
  ]
}

function NoPackages({ appId, preview }: { appId: number; preview: boolean }) {
  if (preview)
    return (
      <EmptyState
        icon={Package}
        title="Previews keep no package list"
        text="A preview is a short-lived copy, so its packages stay out. Open the parent app's Inventory."
      />
    )
  return (
    <EmptyState
      icon={Package}
      title="No packages listed yet"
      text="A report with the code scan lists every package in the linked repo. A report with the page visit lists the libraries your pages load."
      action={<NewScanButton appId={appId} />}
    />
  )
}

export function InventoryDependencies({ appId, preview }: { appId: number; preview: boolean }) {
  const [q, setQ] = useState('')
  const [filter, setFilter] = useState<PackageFilter>('all')
  const query = useDependencies(appId, q, filter)
  const pages = query.data?.pages
  const first = pages?.[0]
  if (query.isError) return <QueryError query={query} what="the dependencies" />
  if (!pages || !first) return <CardSkeleton lines={6} />
  const searching = q !== '' || filter !== 'all'
  if (first.counts.all === 0 && !searching)
    return (
      <div className="space-y-4">
        <NoPackages appId={appId} preview={preview} />
        <NotReadFolders folders={first.not_read} />
      </div>
    )
  const rows = pages.flatMap((p) => p.items)
  const latest = first.latest_ready
  const health = first.health_ready
  const { counts } = first
  return (
    <div className="space-y-4">
      {!first.code_scanned && (
        <StateNote tone="info">
          These are only the libraries your pages load. Link a repo and run a report with the code
          scan to list every package.
        </StateNote>
      )}
      <div className="flex flex-wrap items-center gap-4">
        <SearchInput
          className="w-72"
          value={q}
          onChange={setQ}
          label="Search dependencies"
          placeholder="Search"
        />
        <ChipTabs
          label="Show"
          value={filter}
          onChange={(v) => setFilter(v as PackageFilter)}
          tabs={[
            { value: 'all', label: 'All', count: counts.all },
            { value: 'threat', label: 'Has a threat', count: counts.threat },
            ...(latest ? [{ value: 'outdated', label: 'Outdated', count: counts.outdated }] : []),
            ...(health
              ? [{ value: 'low_health', label: 'Low health', count: counts.low_health ?? 0 }]
              : []),
            { value: 'dev', label: 'Dev only', count: counts.dev },
          ]}
        />
      </div>
      <NotReadFolders folders={first.not_read} />
      {rows.length === 0 ? (
        <StateNote tone="neutral">No packages match.</StateNote>
      ) : (
        <>
          <InventoryTable
            label="Dependencies"
            head={[
              'Package',
              'Version',
              ...(latest ? ['Latest'] : []),
              'Used in',
              'Licence',
              ...(health ? ['Health'] : []),
              'Threat',
            ]}
            rows={rows.map((row) => cells(row, latest, health))}
            footer={
              <LoadMoreFooter
                rows={LIST_ROWS.inventory}
                shown={rows.length}
                total={first.total}
                more={query.hasNextPage}
                busy={query.isFetchingNextPage}
                onMore={() => void query.fetchNextPage()}
              />
            }
          />
          {health && (
            <p className="text-meta text-muted">
              Health from OpenSSF Scorecard, 0 to 10, looked up {ago(first.health_at)}.
            </p>
          )}
        </>
      )}
    </div>
  )
}
