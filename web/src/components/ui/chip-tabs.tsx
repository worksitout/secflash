// ChipTabs: a row of pill-shaped toggle chips for one either/or filter with counts (All / Critical
// / Medium / Info on Issues). Off chips have a quiet see-through fill, the picked one takes the
// shared calm "on" look (state-on: raised neutral fill, 1px inner edge, semibold) and its count
// turns solid; a severity dot and the count sit inside. Shaped and filled unlike a
// dropdown (ui/select) so the two never read alike. Extra children (Clear filters) follow
// the chips in the same row. TimeRangeTabs is the one time control over a chart: "Last 30 days" and
// so on, offering only the ranges the page's data can answer.
// Uses: SeverityBadge (SeverityDot), lib/utils. Used by: IssuesPage, pages/app (TrendsSection,
// SpeedPage), pages/monitoring/FilterBar.
import type { ReactNode } from 'react'
import { SeverityDot } from '@/components/SeverityBadge'
import { cn } from '@/lib/utils'

export interface ChipTab {
  value: string
  label: string
  count?: number
  /** Shows that severity's dot before the label. */
  severity?: string
}

export function ChipTabs({
  label,
  tabs,
  value,
  onChange,
  className,
  children,
}: {
  /** The group's accessible name, e.g. "Severity". */
  label: string
  tabs: ChipTab[]
  value: string
  onChange: (value: string) => void
  className?: string
  children?: ReactNode
}) {
  return (
    <div className={cn('flex flex-wrap items-center gap-3', className)}>
      <div role="group" aria-label={label} className="flex flex-wrap items-center gap-1.5">
        {tabs.map((t) => {
          const on = t.value === value
          return (
            <button
              key={t.value}
              type="button"
              aria-pressed={on}
              onClick={() => onChange(t.value)}
              className={cn(
                'inline-flex h-8 cursor-pointer items-center gap-2 rounded-full pr-1.5 pl-3.5 text-sm font-medium transition-colors disabled:pointer-events-none disabled:opacity-50',
                t.count === undefined && 'pr-3.5',
                on
                  ? 'state-on'
                  : 'bg-chip text-muted hover:bg-chip-hover hover:text-fg active:bg-active-press',
              )}
            >
              {t.severity && <SeverityDot severity={t.severity} />}
              {t.label}
              {/* The space keeps the accessible name "Critical 2", not "Critical2". */}
              {t.count !== undefined && ' '}
              {t.count !== undefined && (
                <span
                  className={cn(
                    'min-w-6 rounded-full px-1.5 text-center font-mono text-xs leading-5',
                    on ? 'bg-fg text-page' : 'bg-chip-hover text-fg',
                  )}
                >
                  {t.count}
                </span>
              )}
            </button>
          )
        })}
      </div>
      {children}
    </div>
  )
}

export function TimeRangeTabs<T extends number>({
  ranges,
  value,
  onChange,
}: {
  /** The ranges on offer, in days. */
  ranges: readonly T[]
  value: T
  onChange: (days: T) => void
}) {
  return (
    <ChipTabs
      label="Time range"
      tabs={ranges.map((d) => ({ value: String(d), label: `Last ${d} days` }))}
      value={String(value)}
      onChange={(v) => onChange(Number(v) as T)}
    />
  )
}
