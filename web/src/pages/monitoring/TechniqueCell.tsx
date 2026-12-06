// TechniqueCell: one ATT&CK technique as a real button, in one of five looks: Watching, Partly,
// Planned (dashed), Can't see and Hit. Words as well as colour: the state is in its accessible name.
// Clicking it asks its page to open the technique's panel (TechniqueSheet).
// Uses: lib/attackCoverage, lib/attackMatrix, lib/utils.
// Used by: CoverageMap, CoverageTactics, CoveragePage (the Picked type).
import { type CellState, STATE_LABEL } from '@/lib/attackCoverage'
import type { AttackTactic } from '@/lib/attackMatrix'
import { cn } from '@/lib/utils'

export const CELL: Record<CellState, string> = {
  watching: 'border-map-watching-line bg-map-watching text-map-watching-text',
  partly: 'border-map-partly-line bg-map-partly text-map-partly-text',
  planned: 'border-dashed border-muted text-muted',
  'cant-see': 'border-transparent bg-chip text-muted',
  hit: 'border-critical bg-map-hit font-semibold text-map-hit-text',
}

// Kept out of cn(): tailwind-merge reads the text-cell size as a colour and would drop it.
const BASE =
  'min-h-9 cursor-pointer rounded-md border px-3 py-1.5 text-left text-cell wrap-break-word hover:border-fg'

/** The technique whose panel is open, and the tactic it was opened under. */
export interface Picked {
  name: string
  tactic: AttackTactic
}

/** Opens a technique's panel; `from` is the button, so focus can go back to it. */
export type PickTechnique = (picked: Picked, from: HTMLElement) => void

export function TechniqueCell({
  name,
  tactic,
  state,
  onPick,
  className,
}: {
  name: string
  tactic: AttackTactic
  state: CellState
  onPick: PickTechnique
  className?: string
}) {
  return (
    <button
      type="button"
      aria-haspopup="dialog"
      data-state={state}
      onClick={(e) => onPick({ name, tactic }, e.currentTarget)}
      className={`${BASE} ${cn(CELL[state], className)}`}
    >
      {name}
      <span className="sr-only">: {STATE_LABEL[state]}</span>
    </button>
  )
}
