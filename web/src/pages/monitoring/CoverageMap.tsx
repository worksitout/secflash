// CoverageMap: the full ATT&CK matrix as 15 columns in a horizontal scroll area (DragScroll: one
// scrollbar at the bottom, drag to scroll, arrow keys once focused). Five columns fill the area's
// width and a sixth peeks in, whatever the width. Each column has its tactic, how many of its
// techniques are live and a thin meter; each technique is a TechniqueCell. A filter chip narrows
// the cells; the search box matches a name or ID, and says so when nothing does. Clicking a cell
// asks the page to open its panel.
// Uses: DragScroll, EmptyState (StateNote), ui/chip-tabs, charts (Meter), TechniqueCell,
// lib/attackCoverage, lib/attackMatrix, lib/utils. Used by: CoveragePage.
import { type ReactNode, useState } from 'react'
import { DragScroll } from '@/components/DragScroll'
import { StateNote } from '@/components/EmptyState'
import { ChipTabs } from '@/components/ui/chip-tabs'
import {
  COVERAGE,
  type CellState,
  STATE_LABEL,
  cellState,
  tacticSummary,
} from '@/lib/attackCoverage'
import { ATTACK_TACTICS } from '@/lib/attackMatrix'
import { cn } from '@/lib/utils'
import { Meter } from './charts'
import { CELL, type PickTechnique, TechniqueCell } from './TechniqueCell'

const LEGEND: CellState[] = ['watching', 'partly', 'planned', 'cant-see', 'hit']
const NO_HITS: ReadonlySet<string> = new Set()

export const NO_SEARCH_MATCH = 'Nothing matches this search.'

const FILTERS: { value: string; label: string; keep: (s: CellState) => boolean }[] = [
  { value: 'all', label: 'All techniques', keep: () => true },
  { value: 'live', label: 'What we watch today', keep: (s) => s !== 'planned' && s !== 'cant-see' },
  { value: 'planned', label: 'Planned', keep: (s) => s === 'planned' },
  { value: 'none', label: "What we can't see", keep: (s) => s === 'cant-see' },
]

function matches(name: string, q: string) {
  const text = q.trim().toLowerCase()
  return !text || `${name} ${COVERAGE[name]?.id ?? ''}`.toLowerCase().includes(text)
}

export function CoverageMap({
  hits = NO_HITS,
  q,
  legendNote,
  onPick,
}: {
  /** Techniques a real detection landed on. */
  hits?: ReadonlySet<string>
  q: string
  /** A line about the legend, shown as a thin strip under it. */
  legendNote?: ReactNode
  onPick: PickTechnique
}) {
  const [filter, setFilter] = useState('all')
  const keep = FILTERS.find((f) => f.value === filter)?.keep ?? (() => true)
  const shows = (name: string) => matches(name, q) && keep(cellState(name, hits))
  return (
    <>
      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-y border-line py-2.5">
          <ChipTabs
            label="Show"
            tabs={FILTERS.map(({ value, label }) => ({ value, label }))}
            value={filter}
            onChange={setFilter}
          />
          <ul className="ml-auto flex flex-wrap gap-3 text-xs text-muted">
            {LEGEND.map((s) => (
              <li key={s} className="inline-flex items-center gap-1.5">
                <span aria-hidden className={cn('size-3 rounded-sm border', CELL[s])} />
                {STATE_LABEL[s]}
              </li>
            ))}
          </ul>
        </div>
        {legendNote && (
          <StateNote tone="info" strip className="ml-auto w-fit">
            {legendNote}
          </StateNote>
        )}
      </div>
      {!ATTACK_TACTICS.some((t) => t.techniques.some(shows)) && (
        <StateNote tone="neutral">{NO_SEARCH_MATCH}</StateNote>
      )}
      <DragScroll label="MITRE ATT&CK matrix" className="[&_button]:cursor-[inherit]">
        {/* Five columns and four gaps, plus a gap and a third of the sixth, fill the width. */}
        <div className="grid grid-flow-col auto-cols-[max(10.5rem,calc((100%_-_2.5rem)_/_5.33))] gap-2">
          {ATTACK_TACTICS.map((tactic) => {
            const s = tacticSummary(tactic, hits)
            return (
              <div key={tactic.id} className="flex min-w-0 flex-col gap-1.5">
                <div className="rounded-md border border-line bg-subhead px-3 py-2.5">
                  <div className="font-heading text-sm font-extrabold">{tactic.name}</div>
                  <div className="text-xs text-muted">
                    {s.seen} of {s.total} live
                  </div>
                  <Meter value={s.seen} max={s.total} className="mt-2" />
                </div>
                {tactic.techniques.filter(shows).map((name) => (
                  <TechniqueCell
                    key={name}
                    name={name}
                    tactic={tactic}
                    state={cellState(name, hits)}
                    onPick={onPick}
                    className="w-full"
                  />
                ))}
              </div>
            )
          })}
        </div>
      </DragScroll>
    </>
  )
}
