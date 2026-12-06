// What to fix, in the panel that opens at the right of a Data paths drawing (SidePanel): one entry
// per issue in the order of the numbers on the lines, with its
// number in a square of its severity colour, the title, the severity as coloured text and the place
// of the dangerous call in mono, then the first sentence of the issue's own fix. The issue that
// opened the panel is marked (card fill with a hairline) and scrolled into view. An entry opens the
// issue in the normal issue panel. No code is quoted: the scan never stores it.
// Uses: api (types, hooks-visuals types), visuals (meta, parts), lib/utils.
// Used by: visuals (PathGroup, DataPaths).
import { useEffect, useRef } from 'react'
import type { PathEdge } from '@/api/hooks-visuals'
import type { Finding } from '@/api/types'
import { cn } from '@/lib/utils'
import { firstSentence } from './meta'
import { SEV } from './parts'

export interface FixEntry {
  n: number
  edge: PathEdge
}

/** One entry per numbered issue, from the first path of each. */
export function fixEntries(edges: PathEdge[], numbers: Map<number, number>): FixEntry[] {
  const out = new Map<number, FixEntry>()
  for (const e of edges) {
    const n = numbers.get(e.finding_id)
    if (n !== undefined && !out.has(e.finding_id)) out.set(e.finding_id, { n, edge: e })
  }
  return [...out.values()].sort((a, b) => a.n - b.n)
}

export function FixList({
  entries,
  findings,
  onOpen,
  marked = null,
  className,
}: {
  entries: FixEntry[]
  /** The issues, once loaded: their fix text. */
  findings: Map<number, Finding>
  onOpen: (findingId: number) => void
  /** The issue to mark and scroll to. */
  marked?: number | null
  className?: string
}) {
  const on = useRef<HTMLLIElement>(null)
  useEffect(() => {
    on.current?.scrollIntoView?.({ block: 'nearest' })
  }, [marked])
  return (
    <ol aria-label="What to fix" className={cn('pb-2', className)}>
      {entries.map(({ n, edge }) => {
        const fix = findings.get(edge.finding_id)?.fix
        const sev = SEV[edge.severity]
        const here = edge.finding_id === marked
        return (
          <li
            key={edge.finding_id}
            ref={here ? on : undefined}
            aria-current={here || undefined}
            className={cn(here && 'bg-card shadow-[inset_0_0_0_1px_var(--line)]')}
          >
            <button
              type="button"
              onClick={() => onOpen(edge.finding_id)}
              className="flex w-full cursor-pointer gap-3 px-5 py-3.5 text-left hover:bg-hover"
            >
              <span
                aria-hidden
                className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md text-meta font-bold text-paper"
                style={{ background: sev.color }}
              >
                {n}
              </span>
              <span className="min-w-0">
                <span className="block font-semibold text-fg">
                  <span className="sr-only">{n}. </span>
                  {edge.title}
                </span>
                <span className="mt-0.5 mb-1.5 block text-meta text-muted">
                  <span className={cn('font-semibold', sev.text)}>{sev.label}</span>
                  <span aria-hidden> · </span>
                  <span className="font-mono break-all">{edge.end}</span>
                </span>
                {fix && <span className="block text-body text-fg">{firstSentence(fix)}</span>}
              </span>
            </button>
          </li>
        )
      })}
    </ol>
  )
}
