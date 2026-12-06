// ColumnMap: boxes in fixed columns, left to right, with curved lines between them. Hovering or
// focusing a box traces its path, a filter dims the rest, a click selects a box or opens it in
// place. The layout is worked out from the data (components/maps/layout), with no graph library;
// everything is readable without hovering, so it prints as it shows.
// Uses: components/maps (layout, trace, MapBox, MapEdges, types), lib/utils.
// Used by: pages that draw a map (the attack surface map, the visitor data map).
import { useMemo, useState } from 'react'
import { cn } from '@/lib/utils'
import { type Box, layoutColumnMap } from './layout'
import { MapBox } from './MapBox'
import { MapEdges } from './MapEdges'
import { pathsThrough } from './trace'
import type { ColumnMapProps, MapEdge } from './types'

/** How far a column's faint lane reaches past its boxes on each side, in px. */
const LANE_OVERHANG = 8
/** Height of the row of column titles, in px (h-9). */
const TITLES_HEIGHT = 36

function keptEdges(edges: MapEdge[], nodes: ReadonlySet<string>): Set<string> {
  return new Set(edges.filter((e) => nodes.has(e.from) && nodes.has(e.to)).map((e) => e.id))
}

export function ColumnMap({
  label,
  columns,
  nodes,
  edges,
  filter,
  onSelect,
  density = 'compact',
  maxHeight,
  className,
}: ColumnMapProps) {
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set())
  const [traced, setTraced] = useState<string | null>(null)
  const layout = useMemo(
    () => layoutColumnMap(columns, nodes, edges, { density, open }),
    [columns, nodes, edges, density, open],
  )
  const kept = useMemo(() => {
    if (traced !== null) {
      const around = pathsThrough(edges, [traced])
      return { nodes: around, edges: keptEdges(edges, around) }
    }
    if (!filter) return null
    return { nodes: filter.nodes, edges: filter.edges ?? keptEdges(edges, filter.nodes) }
  }, [traced, filter, edges])
  // The titles stay put only while the map scrolls inside itself, and only then need a fill to
  // cover what passes under them. A map that fits keeps the card's own surface behind them.
  const scrolls = maxHeight !== undefined && layout.height + TITLES_HEIGHT > maxHeight
  const titles = useMemo(() => new Map(nodes.map((n) => [n.id, n.title])), [nodes])
  const leadsTo = useMemo(() => {
    const out = new Map<string, string[]>()
    for (const e of edges) {
      const title = titles.get(e.to)
      if (title) out.set(e.from, [...(out.get(e.from) ?? []), title])
    }
    return out
  }, [edges, titles])
  // Tab order: column by column, top to bottom.
  const ordered = useMemo(() => {
    const column = new Map(columns.map((c, i) => [c.id, i]))
    return nodes
      .filter((n) => layout.boxes.has(n.id))
      .map((n, i) => ({ n, i }))
      .sort(
        (a, b) =>
          (column.get(a.n.column) as number) - (column.get(b.n.column) as number) ||
          (layout.boxes.get(a.n.id)?.y ?? 0) - (layout.boxes.get(b.n.id)?.y ?? 0) ||
          a.i - b.i,
      )
      .map(({ n }) => n)
  }, [columns, nodes, layout])

  const toggle = (id: string) =>
    setOpen((was) => {
      const next = new Set(was)
      if (!next.delete(id)) next.add(id)
      return next
    })

  return (
    <div
      role="group"
      aria-label={label}
      style={{ maxHeight }}
      className={cn('overflow-y-auto print:max-h-none! print:overflow-visible', className)}
    >
      <div
        style={{ paddingInline: LANE_OVERHANG }}
        className={cn('h-9', scrolls && 'sticky top-0 z-10 bg-card print:static')}
      >
        <div className="relative h-full">
          {layout.columns.map((span, i) => (
            <div
              key={span.id}
              style={{ left: `${span.x}%`, width: `${span.w}%` }}
              className="absolute inset-y-0 flex items-center truncate text-xs font-medium text-muted"
            >
              {columns[i].title}
            </div>
          ))}
        </div>
      </div>
      <div style={{ paddingInline: LANE_OVERHANG }}>
        <div className="relative" style={{ height: layout.height }}>
          {layout.columns.map((span) => (
            <div
              key={span.id}
              aria-hidden
              style={{
                left: `calc(${span.x}% - ${LANE_OVERHANG}px)`,
                width: `calc(${span.w}% + ${LANE_OVERHANG * 2}px)`,
              }}
              className="absolute inset-y-0 rounded-md bg-chip"
            />
          ))}
          <MapEdges
            edges={edges}
            lines={layout.lines}
            height={layout.height}
            kept={kept ? kept.edges : null}
            traced={traced !== null}
          />
          {ordered.map((node) => (
            <MapBox
              key={node.id}
              node={node}
              box={layout.boxes.get(node.id) as Box}
              open={open.has(node.id)}
              dimmed={kept !== null && !kept.nodes.has(node.id)}
              leadsTo={leadsTo.get(node.id) ?? []}
              onTrace={setTraced}
              onToggle={toggle}
              onSelect={onSelect}
            />
          ))}
        </div>
      </div>
    </div>
  )
}
