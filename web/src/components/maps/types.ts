// The data a column map draws: columns left to right, boxes in a column, lines between boxes. The
// map knows nothing about what the boxes mean; the caller picks every word, tone and line style.
// Uses: react (types). Used by: components/maps (ColumnMap, MapBox, MapEdges, MapLegend, layout,
// trace) and every page that draws a column map.
import type { ReactNode } from 'react'

/** The colour of a box's dot and edge. `muted` is "not checked". No tone: no dot. */
export type MapTone = 'critical' | 'warning' | 'info' | 'ok' | 'muted'

/** How a line is drawn. Thick, dashed and dash-dot carry a meaning the legend names. */
export type MapLineStyle = 'solid' | 'thick' | 'dashed' | 'dashdot'

/** A line's colour: the quiet default, or a problem's colour. */
export type MapLineTone = 'neutral' | 'warning' | 'critical'

export interface MapColumn {
  id: string
  /** The header over the column. */
  title: string
  /** Relative width, 1 by default. */
  weight?: number
  /** `top` stacks the boxes from the top; `follow` (the default) puts each box level with the
   *  boxes it is joined to. The column with the most boxes is always stacked. */
  align?: 'top' | 'follow'
}

/** One row inside an opened box. */
export interface MapDetail {
  id: string
  title: string
  /** Right-hand text, in mono. */
  note?: string
  tone?: MapTone
  /** Said to screen readers with the dot, and shown as its tooltip. */
  toneLabel?: string
  /** A click or Enter on the row calls onSelect with the row's id. */
  selectable?: boolean
}

export interface MapNode {
  id: string
  /** The id of the column the box sits in. */
  column: string
  title: string
  subtitle?: string
  /** Short right-hand text, in mono (a count, a country). */
  note?: string
  tone?: MapTone
  /** Said to screen readers with the dot, and shown as its tooltip. */
  toneLabel?: string
  /** A logo tile's content instead of the dot (the tone then shows as a small dot on the tile). */
  logo?: ReactNode
  /** Title in mono: names, addresses and ports. */
  mono?: boolean
  /** `slot` is an empty place a line passes through (dashed outline, quiet words). */
  variant?: 'box' | 'slot'
  /** Rows shown inside the box when it is opened. A box with details opens on click. */
  details?: MapDetail[]
  /** False: a click does nothing (the box still traces its path on hover and focus). */
  selectable?: boolean
}

export interface MapEdge {
  id: string
  from: string
  to: string
  style?: MapLineStyle
  tone?: MapLineTone
}

/** What stays at full strength; everything else is dimmed. Without `edges`, a line stays when both
 *  its ends stay. */
export interface MapFilter {
  nodes: ReadonlySet<string>
  edges?: ReadonlySet<string>
}

export interface ColumnMapProps {
  /** The map's accessible name. */
  label: string
  columns: MapColumn[]
  /** Boxes in the order they should stack inside their column. */
  nodes: MapNode[]
  edges: MapEdge[]
  /** Dims what it leaves out. Hovering or focusing a box overrides it while it lasts. */
  filter?: MapFilter | null
  /** Called with a box's id (a box without details) or a selectable detail row's id. */
  onSelect?: (id: string) => void
  /** Box height: `compact` for a dot and two lines, `roomy` for a logo tile. */
  density?: 'compact' | 'roomy'
  /** Tallest the map gets before it scrolls inside itself, in px. Printing ignores it. */
  maxHeight?: number
  className?: string
}
