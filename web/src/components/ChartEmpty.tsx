// ChartEmpty: a chart with nothing to draw yet. It fills the chart's own box and is ruled like an
// empty plot, with the reason in the middle, so it reads as an empty chart and not a stray line.
// Uses: nothing. Used by: TrendCharts (score, open issues, uptime), TrendsSection.
import type { ReactNode } from 'react'

export function ChartEmpty({ children }: { children: ReactNode }) {
  return (
    <div
      data-chart-empty
      className="relative flex h-full items-center justify-center overflow-hidden rounded-md border border-dashed border-line bg-chip px-4 text-center text-meta text-muted"
    >
      {[25, 50, 75].map((y) => (
        <span
          key={y}
          aria-hidden
          style={{ top: `${y}%` }}
          className="absolute inset-x-0 border-t border-line opacity-60"
        />
      ))}
      <span className="relative rounded-sm bg-card px-2 py-0.5">{children}</span>
    </div>
  )
}
