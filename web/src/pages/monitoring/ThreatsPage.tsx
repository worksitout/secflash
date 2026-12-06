// ThreatsPage (/monitoring/threats): known holes in what you run, from the hourly threat sync,
// one row per package to act on, in four tabs: To update (a fix exists; ranked exploited first,
// then severity, then how many advisories), No fix yet, Watching (serious holes that aren't on
// your stack, one row per advisory) and Fixed. A row opens its advisories as a list. Tab counts
// are packages (Watching: advisories) and the line above the list says what is counted. A failed
// feed shows above the list and older data stays. Severity, the time range and search narrow the
// rows on screen; every list loads a page at a time with "Showing x of y". Empty states say
// plainly that no match isn't the same as safe.
// Uses: hooks-threats, MonitoringFrame, useMonitorView, lib/monitorFilters, ui/button, ui/card,
// EmptyState, FeedNotes, QueryError, skeletons, ThreatPackageRow, ThreatRow, ThreatsFooter,
// threatText. Used by: src/App.tsx routes.
import { SearchX, ShieldQuestion } from 'lucide-react'
import {
  type ThreatView,
  useThreatPackages,
  useThreatSummary,
  useThreats,
} from '@/api/hooks-threats'
import type { Threat, ThreatPackage, ThreatSummary } from '@/api/types'
import { EmptyState } from '@/components/EmptyState'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { filterRows, isMonitorFiltered } from '@/lib/monitorFilters'
import { FeedNotes } from './FeedNotes'
import { MonitoringFrame } from './MonitoringLayout'
import { ThreatPackageRow } from './ThreatPackageRow'
import { ThreatRow } from './ThreatRow'
import { ThreatsFooter } from './ThreatsFooter'
import { NO_MATCH_TEXT, advisories, threatBadge } from './threatText'
import type { MonitorRow } from './types'
import { useMonitorView } from './useMonitorView'

const VIEW: Record<string, ThreatView> = { update: 'update', 'no-fix': 'no_fix', fixed: 'fixed' }
const WATCHING = ['watching' as const]

function Empty({ tab, summary }: { tab: string; summary?: ThreatSummary }) {
  if (tab === 'watching')
    return (
      <EmptyState
        icon={ShieldQuestion}
        title="Nothing to watch right now"
        text="Serious new holes that aren’t on your stack show up here."
      />
    )
  if (tab === 'fixed')
    return (
      <EmptyState
        icon={ShieldQuestion}
        title="Nothing fixed yet"
        text="A package moves here when a newer scan or audit no longer finds the affected version."
      />
    )
  if (tab === 'no-fix')
    return (
      <EmptyState
        icon={ShieldQuestion}
        title="Nothing is waiting for a fix"
        text="Packages with a known hole and no fixed version to update to show up here."
      />
    )
  if (summary?.inventory_items === 0)
    return (
      <EmptyState
        icon={ShieldQuestion}
        title="Nothing to compare yet"
        text="Threats are matched against what you run. Run a code scan, a report or a server audit first."
      />
    )
  return (
    <EmptyState icon={ShieldQuestion} title="Nothing matched your inventory" text={NO_MATCH_TEXT} />
  )
}

const source = { type: 'feed' as const, name: '', project: '' }

/** A package as the filters see it: its worst severity, open until fixed. */
function packageRow(p: ThreatPackage): MonitorRow {
  return {
    id: `${p.ecosystem}/${p.name}`,
    severity: threatBadge(p.severity),
    title: p.name,
    source,
    at: p.exposed_since ?? p.fixed_at ?? '',
    openUntilFixed: true,
    fixedAt: p.fixed_at ?? undefined,
    words: [p.name, p.ecosystem, p.version, p.code, ...p.where.map((w) => w.source_name)].join(' '),
  }
}

/** A watched threat as the filters see it. */
function threatRow(t: Threat): MonitorRow {
  return {
    id: String(t.id),
    severity: threatBadge(t.severity),
    title: t.ref,
    source,
    at: t.first_seen_at,
    words: [t.summary, t.code, t.ref, ...t.cves].join(' '),
  }
}

export function ThreatsPage() {
  const view = useMonitorView('threats')
  const summary = useThreatSummary()
  const watching = view.tab === 'watching'
  const packages = useThreatPackages(VIEW[view.tab] ?? 'update', !watching)
  const threats = useThreats(WATCHING, watching)
  const query = watching ? threats : packages
  const packageItems = watching ? [] : (packages.data?.pages ?? []).flatMap((p) => p.items)
  const threatItems = watching ? (threats.data?.pages ?? []).flatMap((p) => p.items) : []
  const loaded = watching ? threatItems.length : packageItems.length
  const first = query.data?.pages[0]
  const total = first?.total ?? 0
  const rows = watching ? threatItems.map(threatRow) : packageItems.map(packageRow)
  const kept = new Set(filterRows(rows, view.filters).map((r) => r.id))
  const shownPackages = packageItems.filter((p) => kept.has(`${p.ecosystem}/${p.name}`))
  const shownThreats = threatItems.filter((t) => kept.has(String(t.id)))
  const shown = watching ? shownThreats.length : shownPackages.length
  const s = summary.data
  const counts = s
    ? {
        update: s.packages?.update ?? 0,
        'no-fix': s.packages?.no_fix ?? 0,
        watching: s.watching,
        fixed: s.packages?.fixed ?? 0,
      }
    : undefined
  const carried = !watching && packages.data ? packages.data.pages[0].advisories : 0
  return (
    <MonitoringFrame view={view} rows={rows} tabCounts={counts}>
      <FeedNotes summary={s} />
      {query.isLoading ? (
        <ListSkeleton rows={3} />
      ) : !query.data ? (
        <QueryError query={query} what="threats" />
      ) : loaded === 0 ? (
        <Empty tab={view.tab} summary={s} />
      ) : shown === 0 ? (
        <EmptyState
          icon={SearchX}
          title="No threat matches these filters"
          text="Try a longer time range or another filter."
          action={
            isMonitorFiltered(view.filters) ? (
              <Button variant="secondary" onClick={view.clear}>
                Clear filters
              </Button>
            ) : undefined
          }
        />
      ) : (
        <>
          <p className="text-sm text-muted">
            {watching
              ? `${advisories(total)}, none on your stack.`
              : `${total.toLocaleString('en-US')} package${total === 1 ? '' : 's'} with ${advisories(carried)} between them, the ones to act on first on top.`}
          </p>
          <Card className="divide-y divide-line overflow-hidden">
            {watching
              ? shownThreats.map((t) => <ThreatRow key={t.id} t={t} />)
              : shownPackages.map((p) => (
                  <ThreatPackageRow key={`${p.ecosystem}/${p.name}`} p={p} />
                ))}
            <ThreatsFooter
              shown={loaded}
              total={total}
              what={watching ? 'advisories' : 'packages'}
              more={query.hasNextPage ? () => query.fetchNextPage() : undefined}
              loading={query.isFetchingNextPage}
            />
          </Card>
        </>
      )}
    </MonitoringFrame>
  )
}

export default ThreatsPage
