// The lines of a column map: one SVG behind the boxes, stretched across the map's width (x is a
// percentage, y is pixels), with strokes that keep their width at any size. Problem lines are
// drawn over quiet ones, traced lines over both.
// Uses: components/maps (layout, types), lib/utils. Used by: components/maps/ColumnMap, MapLegend.
import { cn } from '@/lib/utils'
import { curve, type Line } from './layout'
import type { MapEdge, MapLineStyle, MapLineTone } from './types'

export const LINE_DASH: Record<MapLineStyle, string | undefined> = {
  solid: undefined,
  thick: undefined,
  dashed: '5 5',
  dashdot: '10 4 2 4',
}

export const LINE_WIDTH: Record<MapLineStyle, number> = {
  solid: 1.5,
  thick: 3,
  dashed: 1.5,
  dashdot: 1.5,
}

export const LINE_TONE: Record<MapLineTone, string> = {
  neutral: 'stroke-button-line',
  warning: 'stroke-medium',
  critical: 'stroke-critical',
}

const RANK: Record<MapLineTone, number> = { neutral: 0, warning: 1, critical: 2 }

export function MapEdges({
  edges,
  lines,
  height,
  kept,
  traced,
}: {
  edges: MapEdge[]
  lines: Line[]
  height: number
  /** Ids of the lines at full strength; null: all of them. */
  kept: ReadonlySet<string> | null
  /** True while a box is being traced: the kept lines turn to the text colour. */
  traced: boolean
}) {
  const lineOf = new Map(lines.map((l) => [l.id, l]))
  const rank = (e: MapEdge): number =>
    RANK[e.tone ?? 'neutral'] + (kept?.has(e.id) && traced ? 3 : 0)
  const ordered = [...edges].sort((a, b) => rank(a) - rank(b))
  return (
    <svg
      aria-hidden
      viewBox={`0 0 100 ${height}`}
      preserveAspectRatio="none"
      style={{ height }}
      className="pointer-events-none absolute inset-x-0 top-0 w-full fill-none"
    >
      {ordered.map((e) => {
        const line = lineOf.get(e.id)
        if (!line) return null
        const on = !kept || kept.has(e.id)
        const tone = e.tone ?? 'neutral'
        const style = e.style ?? 'solid'
        return (
          <path
            key={e.id}
            data-map-edge={e.id}
            data-dimmed={!on || undefined}
            d={curve(line)}
            vectorEffect="non-scaling-stroke"
            strokeWidth={LINE_WIDTH[style]}
            strokeDasharray={LINE_DASH[style]}
            strokeLinecap="round"
            className={cn(
              'transition-opacity',
              on && traced && tone === 'neutral' ? 'stroke-fg' : LINE_TONE[tone],
              !on && 'opacity-20',
            )}
          />
        )
      })}
    </svg>
  )
}
