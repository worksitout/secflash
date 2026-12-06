// DataMapView: the visitor data map on Inventory → Third parties. Three columns (Comes from, Sent
// by, Goes to) on the shared column map, a consent filter (before any choice, after no, after yes:
// only the phases that were measured), a "Needs a look" filter that dims the rest, and a pop-up
// behind every box. Every line is Proven (thick) or Seen; nothing is drawn without one of them.
// Uses: api/hooks-inventory (type), components/maps (ColumnMap, MapLegend), ui/chip-tabs,
// EmptyState, NewScanDialog, Ago, lib/dataMap, DataMapDialog, Logo.
// Used by: pages/app/ThirdParties.
import { Share2 } from 'lucide-react'
import { type ReactNode, useMemo, useState } from 'react'
import type { DataMap } from '@/api/hooks-inventory'
import { Ago } from '@/components/Ago'
import { EmptyState } from '@/components/EmptyState'
import { ColumnMap } from '@/components/maps/ColumnMap'
import { MapLegend } from '@/components/maps/MapLegend'
import type { MapColumn } from '@/components/maps/types'
import { NewScanButton } from '@/components/NewScanDialog'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { VisitBlocked } from '@/components/VisitBlocked'
import {
  consentLine,
  drawDataMap,
  flowsIn,
  measuredPhases,
  type Phase,
  PHASE_LABEL,
} from '@/lib/dataMap'
import { DataMapDialog } from './DataMapDialog'
import { Logo } from '@/components/Logo'

const COLUMNS: MapColumn[] = [
  { id: 'from', title: 'Comes from', align: 'top' },
  { id: 'by', title: 'Sent by' },
  { id: 'to', title: 'Goes to' },
]

const logo = (id: string, name: string) => <Logo id={id} name={name} paper fill />

export function DataMapView({
  appId,
  map,
  switcher,
}: {
  appId: number
  map: DataMap
  /** The Map / Table switch, shown first in the filter row. */
  switcher: ReactNode
}) {
  const phases = measuredPhases(map)
  const [asked, setPhase] = useState<Phase>('before')
  const phase = phases.includes(asked) ? asked : 'before'
  const [onlyLook, setOnlyLook] = useState(false)
  const [box, setBox] = useState<string | null>(null)
  const flows = useMemo(() => flowsIn(map, phase), [map, phase])
  const drawing = useMemo(() => drawDataMap(map, flows, logo), [map, flows])
  const look = flows.filter((f) => f.needs_look).length

  if (!map.visited && map.blocked)
    return (
      <div className="space-y-4">
        {switcher}
        <VisitBlocked block={map.blocked} />
      </div>
    )
  if (!map.visited)
    return (
      <div className="space-y-4">
        {switcher}
        <EmptyState
          icon={Share2}
          title="No data map yet"
          text="A report with the page visit draws it: which script sends which kind of visitor data to which company."
          action={<NewScanButton appId={appId} />}
        />
      </div>
    )
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 border-y border-line py-2.5">
        {switcher}
        {phases.length > 1 && (
          <ChipTabs
            label="Consent"
            value={phase}
            onChange={(v) => setPhase(v as Phase)}
            tabs={phases.map((p) => ({
              value: p,
              label: PHASE_LABEL[p],
              count: flowsIn(map, p).length,
            }))}
          />
        )}
        <ChipTabs
          label="Show"
          value={onlyLook ? 'look' : 'all'}
          onChange={(v) => setOnlyLook(v === 'look')}
          tabs={[
            { value: 'all', label: 'All', count: flows.length },
            { value: 'look', label: 'Needs a look', count: look, severity: 'medium' },
          ]}
        />
      </div>
      <VisitBlocked block={map.blocked} shown="This map is" />
      <p className="text-sm text-muted">
        {consentLine(map)} {map.pages} page{map.pages === 1 ? '' : 's'} visited
        {map.checked_at && (
          <>
            {' '}
            <Ago iso={map.checked_at} />
          </>
        )}
        .
      </p>
      <div className="surface rounded-lg border border-line bg-card p-5">
        {flows.length === 0 ? (
          <p className="py-10 text-center text-sm text-muted">
            {map.flows.length === 0
              ? 'Your pages sent nothing to other companies.'
              : `Nothing was sent to other companies ${PHASE_LABEL[phase].toLowerCase()}.`}
          </p>
        ) : (
          <>
            <ColumnMap
              label="Visitor data map"
              columns={COLUMNS}
              nodes={drawing.nodes}
              edges={drawing.edges}
              filter={onlyLook ? drawing.needsLook : null}
              onSelect={setBox}
              density="roomy"
            />
            <MapLegend
              className="mt-4"
              items={[
                { label: 'Proven', line: 'thick' },
                { label: 'Seen', line: 'solid' },
                { label: 'Needs a look', tone: 'warning' },
              ]}
            />
          </>
        )}
      </div>
      <DataMapDialog appId={appId} map={map} boxId={box} onClose={() => setBox(null)} />
    </div>
  )
}
