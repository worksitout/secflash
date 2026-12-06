// CoverageTactics: Coverage's By tactic table. One row per ATT&CK tactic with how many of its
// techniques are live and a count per state; a row opens in place to list that tactic's techniques
// grouped by state, each a TechniqueCell that opens the same panel as on the map.
// Uses: lucide-react, EmptyState (StateNote), ui/card, charts (Meter), CoverageMap (NO_SEARCH_MATCH),
// TechniqueCell, lib/attackCoverage, lib/attackMatrix, lib/utils. Used by: CoveragePage.
import { ChevronRight } from 'lucide-react'
import { Fragment, useState } from 'react'
import { StateNote } from '@/components/EmptyState'
import { Card } from '@/components/ui/card'
import {
  COVERAGE,
  type CoverageLevel,
  STATE_LABEL,
  cellState,
  tacticSummary,
} from '@/lib/attackCoverage'
import { ATTACK_TACTICS, type AttackTactic } from '@/lib/attackMatrix'
import { cn } from '@/lib/utils'
import { Meter } from './charts'
import { NO_SEARCH_MATCH } from './CoverageMap'
import { type PickTechnique, TechniqueCell } from './TechniqueCell'

const TH = 'px-5 py-2.5 text-xs font-medium text-muted'
const TD = 'border-t border-line px-5 py-2.5'

type Group = CoverageLevel | 'planned' | 'cant-see'
const GROUPS: Group[] = ['watching', 'partly', 'planned', 'cant-see']

/** The group a technique sits in: a hit one stays with its level, and keeps its Hit look. */
function groupOf(name: string): Group {
  const e = COVERAGE[name]
  if (!e) return 'cant-see'
  return e.live ? e.level : 'planned'
}

function Techniques({
  tactic,
  hits,
  onPick,
}: {
  tactic: AttackTactic
  hits: ReadonlySet<string>
  onPick: PickTechnique
}) {
  return (
    <div className="space-y-3">
      {GROUPS.map((group) => {
        const names = tactic.techniques.filter((n) => groupOf(n) === group)
        if (names.length === 0) return null
        const label = `${STATE_LABEL[group]}: ${names.length}`
        return (
          <section key={group} aria-label={label}>
            <h3 className="mb-1.5 text-xs font-medium text-muted">{label}</h3>
            <div className="flex flex-wrap gap-1.5">
              {names.map((name) => (
                <TechniqueCell
                  key={name}
                  name={name}
                  tactic={tactic}
                  state={cellState(name, hits)}
                  onPick={onPick}
                />
              ))}
            </div>
          </section>
        )
      })}
    </div>
  )
}

export function CoverageTactics({
  q,
  hits,
  onPick,
}: {
  q: string
  /** Techniques a real detection landed on. */
  hits: ReadonlySet<string>
  onPick: PickTechnique
}) {
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set())
  const text = q.trim().toLowerCase()
  const tactics = ATTACK_TACTICS.filter((t) => t.name.toLowerCase().includes(text))
  if (tactics.length === 0) return <StateNote tone="neutral">{NO_SEARCH_MATCH}</StateNote>
  const toggle = (id: string) =>
    setOpen((was) => {
      const next = new Set(was)
      if (!next.delete(id)) next.add(id)
      return next
    })
  return (
    <Card>
      <table className="w-full text-left text-sm">
        <thead>
          <tr>
            {['Tactic', 'Live', 'Watching', 'Partly', 'Planned', "Can't see"].map((h) => (
              <th key={h} scope="col" className={TH}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="tabular-nums">
          {tactics.map((t) => {
            const s = tacticSummary(t)
            const shown = open.has(t.id)
            return (
              <Fragment key={t.id}>
                <tr>
                  <th scope="row" className={`${TD} font-medium`}>
                    <button
                      type="button"
                      aria-expanded={shown}
                      aria-controls={`tactic-${t.id}`}
                      onClick={() => toggle(t.id)}
                      className="inline-flex cursor-pointer items-center gap-2 text-left hover:underline"
                    >
                      <ChevronRight
                        aria-hidden
                        className={cn('size-4 text-muted', shown && 'rotate-90')}
                      />
                      {t.name}
                    </button>
                  </th>
                  <td className={`${TD} w-56`}>
                    <span className="flex items-center gap-3">
                      <Meter value={s.seen} max={s.total} className="flex-1" />
                      <span className="text-xs text-muted">
                        {s.seen} of {s.total}
                      </span>
                    </span>
                  </td>
                  <td className={TD}>{s.watching}</td>
                  <td className={TD}>{s.partly}</td>
                  <td className={TD}>{s.planned}</td>
                  <td className={TD}>{s.cantSee}</td>
                </tr>
                {shown && (
                  <tr id={`tactic-${t.id}`}>
                    <td colSpan={6} className="border-t border-line bg-well px-5 py-4">
                      <Techniques tactic={t} hits={hits} onPick={onPick} />
                    </td>
                  </tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
    </Card>
  )
}
