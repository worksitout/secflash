// The attack surface map on Inventory > Domains: one card with the domain's counts, an "Only
// problems" filter, the column map (domain, names, firewall or proxy, server or host, what
// answers), a legend, and when each part was read. A box with a problem opens the issue panel; a
// server opens in place to its containers. No data says so in plain words, never as "fine".
// Uses: api/hooks-inventory, components/maps, EmptyState, QueryError, NewScanDialog, Ago, ui (card,
// chip-tabs), MapIssueSheet, surfaceMapData, react-router. Used by: InventoryLists (DomainsTab).
import { Network } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router'
import { type SurfaceMap as MapData, useSurfaceMap } from '@/api/hooks-inventory'
import { Ago } from '@/components/Ago'
import { EmptyState, StateNote } from '@/components/EmptyState'
import { ColumnMap } from '@/components/maps/ColumnMap'
import { MapLegend } from '@/components/maps/MapLegend'
import { NewScanButton } from '@/components/NewScanDialog'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { Card } from '@/components/ui/card'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { MapIssueSheet } from './MapIssueSheet'
import {
  clickTarget,
  problemFilter,
  problemIds,
  SURFACE_COLUMNS,
  surfaceEdges,
  surfaceNodes,
  TONE_WORDS,
} from './surfaceMapData'

/** Tallest the map gets before it scrolls inside the card, in px. */
const MAP_HEIGHT = 640

const LEGEND = [
  { label: TONE_WORDS.critical, tone: 'critical' as const },
  { label: TONE_WORDS.warning, tone: 'warning' as const },
  { label: TONE_WORDS.info, tone: 'info' as const },
  { label: TONE_WORDS.ok, tone: 'ok' as const },
  { label: TONE_WORDS.muted, tone: 'muted' as const },
  { label: 'Points at nothing', line: 'dashed' as const, lineTone: 'warning' as const },
]

const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? '' : 's'}`

function Parts({ parts }: { parts: MapData['parts'] }) {
  return (
    <ul
      aria-label="When each part was read"
      className="flex max-w-xl flex-wrap justify-end gap-x-5 gap-y-1 text-xs text-muted"
    >
      {parts.map((p) => (
        <li key={p.id} className="flex flex-wrap gap-x-2">
          <span className="text-fg">{p.label}</span>
          {p.state === 'read' ? <Ago iso={p.as_of} prefix="Read " /> : <span>Not checked</span>}
          {p.note && <span>{p.note}</span>}
        </li>
      ))}
    </ul>
  )
}

function Drawn({ map }: { map: MapData }) {
  const navigate = useNavigate()
  const [only, setOnly] = useState(false)
  const [opened, setOpened] = useState<{ finding: number; from: string } | null>(null)
  const nodes = useMemo(() => surfaceNodes(map), [map])
  const edges = useMemo(() => surfaceEdges(map), [map])
  const problems = useMemo(() => problemIds(map).length, [map])
  const filter = useMemo(
    () => (only && problems > 0 ? problemFilter(map, edges) : null),
    [only, problems, map, edges],
  )
  const select = (id: string) => {
    const target = clickTarget(map, id)
    if (!target) return
    if ('to' in target) navigate(target.to)
    else setOpened({ finding: target.finding, from: id })
  }
  const { counts } = map
  return (
    <Card className="max-[1439px]:-mx-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3">
        <p className="font-mono text-xs text-muted">
          {[
            map.domain,
            count(counts.names, 'name'),
            count(counts.places, 'place'),
            count(counts.ports, 'open port'),
          ].join(' · ')}
        </p>
        <ChipTabs
          label="Show"
          value={only ? 'problems' : 'all'}
          onChange={(v) => setOnly(v === 'problems')}
          tabs={[
            { value: 'all', label: 'Everything' },
            { value: 'problems', label: 'Only problems', count: problems },
          ]}
        />
      </div>
      <div className="px-3 pt-2 pb-5">
        {only && problems === 0 && (
          <StateNote tone="good" className="mt-3 mb-1">
            Nothing on the map needs fixing.
          </StateNote>
        )}
        <ColumnMap
          label="Attack surface map"
          columns={SURFACE_COLUMNS}
          nodes={nodes}
          edges={edges}
          filter={filter}
          onSelect={select}
          maxHeight={MAP_HEIGHT}
        />
      </div>
      <div className="flex flex-wrap items-start justify-between gap-x-8 gap-y-4 border-t border-line px-5 py-4">
        <MapLegend items={LEGEND} />
        <Parts parts={map.parts} />
      </div>
      {opened && (
        <MapIssueSheet
          findingId={opened.finding}
          onClose={() => setOpened(null)}
          returnFocus={() =>
            document.querySelector<HTMLElement>(
              `[data-map-node="${CSS.escape(opened.from)}"] button`,
            )
          }
        />
      )}
    </Card>
  )
}

export function SurfaceMap({ appId }: { appId: number }) {
  const query = useSurfaceMap(appId)
  const map = query.data
  if (query.isError && !map) return <QueryError query={query} what="the attack surface map" />
  if (!map) return <CardSkeleton lines={8} />
  if (!map.checked)
    return (
      <EmptyState
        icon={Network}
        title="No map yet"
        text="A report with the attack surface check finds your domain's names and where each one points. The map is drawn from that."
        action={<NewScanButton appId={appId} />}
      />
    )
  return <Drawn map={map} />
}
