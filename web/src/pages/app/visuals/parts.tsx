// Shared parts of the Visuals page: the card every visual sits in (header with the title and the
// controls, a roomy body, a footer for the legend), the segmented switch, the legend's square
// mark, the hover tooltip, the severity colours, and the issue rows behind a picked folder block
// (the app's normal issue rows, each opening the normal issue panel). An empty state is a quiet
// line, labels only.
// Uses: api/hooks (useIssues), IssueRow, QueryError, ui (card, skeleton), lib/utils.
// Used by: pages/app/visuals (DataPaths, PathGroup, PathsDrawing, CodeByFolder, FolderTile,
// OpenIssuesChart, FixList, PathShapes, meta).
import type { ReactNode } from 'react'
import { useIssues } from '@/api/hooks'
import { IssueRow } from '@/components/IssueRow'
import { QueryError } from '@/components/QueryError'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'

export type Sev = 'critical' | 'medium' | 'info'
export const SEVERITIES: Sev[] = ['critical', 'medium', 'info']

export const SEV: Record<Sev, { label: string; color: string; text: string }> = {
  critical: { label: 'Critical', color: 'var(--critical)', text: 'text-critical-text' },
  medium: { label: 'Medium', color: 'var(--medium)', text: 'text-medium-text' },
  info: { label: 'Info', color: 'var(--info)', text: 'text-info-text' },
}

export const RANK: Record<Sev, number> = { critical: 2, medium: 1, info: 0 }

export function VisualCard({
  title,
  controls,
  footer,
  children,
  bodyClassName,
}: {
  title: ReactNode
  controls?: ReactNode
  footer?: ReactNode
  children: ReactNode
  bodyClassName?: string
}) {
  return (
    <Card className="rounded-xl">
      <CardHeader className="px-6 py-4">
        <CardTitle className="text-heading">{title}</CardTitle>
        {controls && <div className="flex items-center gap-3">{controls}</div>}
      </CardHeader>
      <CardBody className={cn('px-7 py-6', bodyClassName)}>{children}</CardBody>
      {footer && (
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-line px-6 py-3.5 text-meta text-muted">
          {footer}
        </div>
      )}
    </Card>
  )
}

/** A two- or three-way switch in a card header. */
export function Segmented<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string
  options: [T, string][]
  value: T
  onChange: (value: T) => void
}) {
  return (
    <div role="group" aria-label={label} className="flex rounded-md bg-raised p-0.5">
      {options.map(([v, text]) => (
        <button
          key={v}
          type="button"
          aria-pressed={v === value}
          onClick={() => onChange(v)}
          className={cn(
            'cursor-pointer rounded-sm px-3 py-1.5 text-meta font-medium text-muted transition-colors hover:text-fg',
            v === value && 'state-on',
          )}
        >
          {text}
        </button>
      ))}
    </div>
  )
}

/** The legend's small square mark. */
export function Mark({ color, className }: { color: string; className?: string }) {
  return (
    <span
      aria-hidden
      className={cn('mr-2 inline-block size-2.5 shrink-0 rounded-sm align-baseline', className)}
      style={{ background: color }}
    />
  )
}

export function SeverityLegend() {
  return (
    <>
      {SEVERITIES.map((s) => (
        <span key={s}>
          <Mark color={SEV[s].color} />
          {SEV[s].label}
        </span>
      ))}
    </>
  )
}

export interface TipState {
  x: number
  y: number
  lines: string[]
}

/** The tooltip at the pointer (or by a focused element). */
export function Tip({ tip }: { tip: TipState | null }) {
  if (!tip) return null
  return (
    <div
      role="tooltip"
      className="pointer-events-none fixed z-50 max-w-80 rounded-md border border-line bg-raised px-3 py-2 text-meta shadow-[var(--pop-shadow)]"
      style={{ left: Math.min(tip.x + 14, window.innerWidth - 340), top: tip.y + 18 }}
    >
      {tip.lines.map((l, i) => (
        <div key={i} className={i === 0 ? 'font-medium text-fg' : 'font-mono text-muted'}>
          {l}
        </div>
      ))}
    </div>
  )
}

/** Where a tooltip goes for a focused element: under its box. */
export function tipAt(el: Element, lines: string[]): TipState {
  const r = el.getBoundingClientRect()
  return { x: r.left + r.width / 2, y: r.top + r.height / 2, lines }
}

/** A quiet line in place of a drawing with nothing to draw. */
export function Nothing({ children }: { children: ReactNode }) {
  return <p className="py-10 text-center text-body text-muted">{children}</p>
}

/** The rows of the issues named, in the order named (at most 200). */
export function IssueRows({ appId, ids }: { appId: number; ids: number[] }) {
  const query = useIssues({ app_id: appId, ids, limit: ids.length })
  if (query.isLoading)
    return (
      <div aria-busy="true" aria-label="Loading" className="space-y-3 p-5">
        <Skeleton className="h-5 w-2/3" />
        <Skeleton className="h-5 w-1/2" />
      </div>
    )
  if (query.isError)
    return (
      <div className="p-5">
        <QueryError query={query} what="the issues" bare />
      </div>
    )
  const asked = new Set(ids)
  const order = new Map(ids.map((id, i) => [id, i]))
  const rows = (query.data?.items ?? [])
    .filter((i) => asked.has(i.id))
    .sort((a, b) => (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0))
  return (
    <div>
      {rows.map((issue) => (
        <IssueRow key={issue.id} issue={issue} showApp={false} />
      ))}
    </div>
  )
}
