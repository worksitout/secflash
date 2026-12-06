// Where every box and line of a column map goes. Pure and deterministic: the same data gives the
// same picture. Across, positions are percentages of the map's width (so it follows any width with
// no measuring, and prints as it shows); down, they are pixels.
// Uses: components/maps/types. Used by: components/maps/ColumnMap (and its tests).
import type { MapColumn, MapDetail, MapEdge, MapNode } from './types'

/** Height of a box's two-line head, per density. */
export const ROW_HEIGHT = { compact: 52, roomy: 64 } as const
/** Height of a row inside an opened box: one line, or two when it has a note under its title. */
export const DETAIL_ROW = 32
export const DETAIL_ROW_NOTED = 44
export const detailHeight = (row: MapDetail): number => (row.note ? DETAIL_ROW_NOTED : DETAIL_ROW)
/** Space under the last detail row of an opened box. */
export const DETAIL_PAD = 8
/** Space between two boxes of a column. */
export const GAP_Y = 10
/** Space above the first and under the last box. */
export const PAD_Y = 12
/** Space between two columns, in percent of the map's width. */
export const GUTTER = 3
/** Most a line's end moves away from its neighbour on the same side of a box, in px. */
const PORT_STEP = 6
/** How much of a box's head the line ends may spread over, in px less than the head. */
const PORT_MARGIN = 20

export interface Box {
  /** Left edge and width, in percent. */
  x: number
  w: number
  /** Top edge and height, in px. */
  y: number
  h: number
  /** Height of the head, where lines attach. */
  head: number
}

export interface Line {
  id: string
  /** Start and end, x in percent and y in px. */
  x1: number
  y1: number
  x2: number
  y2: number
}

export interface Layout {
  columns: { id: string; x: number; w: number }[]
  boxes: Map<string, Box>
  lines: Line[]
  height: number
}

interface Options {
  density?: keyof typeof ROW_HEIGHT
  /** Ids of opened boxes. */
  open?: ReadonlySet<string>
}

function columnSpans(columns: MapColumn[]): { id: string; x: number; w: number }[] {
  const total = columns.reduce((sum, c) => sum + (c.weight ?? 1), 0)
  const room = 100 - GUTTER * Math.max(0, columns.length - 1)
  let x = 0
  return columns.map((c) => {
    const w = total > 0 ? (room * (c.weight ?? 1)) / total : 0
    const span = { id: c.id, x, w }
    x += w + GUTTER
    return span
  })
}

/** The order columns are placed in: the stacked ones first, the fullest of the rest next, then
 *  outwards from it, to the right and then to the left. */
function placingOrder(columns: MapColumn[], count: (id: string) => number): number[] {
  const followers = columns.map((_, i) => i).filter((i) => columns[i].align !== 'top')
  const tops = columns.map((_, i) => i).filter((i) => columns[i].align === 'top')
  if (followers.length === 0) return tops
  let anchor = followers[0]
  for (const i of followers) if (count(columns[i].id) > count(columns[anchor].id)) anchor = i
  const right = followers.filter((i) => i > anchor)
  const left = followers.filter((i) => i < anchor).reverse()
  return [...tops, anchor, ...right, ...left]
}

export function layoutColumnMap(
  columns: MapColumn[],
  nodes: MapNode[],
  edges: MapEdge[],
  { density = 'compact', open }: Options = {},
): Layout {
  const head = ROW_HEIGHT[density]
  const spans = columnSpans(columns)
  const spanOf = new Map(spans.map((s) => [s.id, s]))
  const byColumn = new Map<string, MapNode[]>(columns.map((c) => [c.id, []]))
  for (const n of nodes) byColumn.get(n.column)?.push(n)
  const known = new Set(nodes.filter((n) => byColumn.has(n.column)).map((n) => n.id))
  const joined = new Map<string, string[]>()
  const live = edges.filter((e) => known.has(e.from) && known.has(e.to))
  for (const e of live) {
    joined.set(e.from, [...(joined.get(e.from) ?? []), e.to])
    joined.set(e.to, [...(joined.get(e.to) ?? []), e.from])
  }
  const heightOf = (n: MapNode): number =>
    open?.has(n.id) && n.details?.length
      ? head + n.details.reduce((sum, row) => sum + detailHeight(row), 0) + DETAIL_PAD
      : head

  const boxes = new Map<string, Box>()
  const turns = placingOrder(columns, (id) => byColumn.get(id)?.length ?? 0)
  turns.forEach((index, turn) => {
    const column = columns[index]
    const span = spanOf.get(column.id) as { x: number; w: number }
    const list = byColumn.get(column.id) ?? []
    // The first follower column placed (the fullest) has nothing to follow yet: it stacks.
    const stacked =
      column.align === 'top' || !turns.slice(0, turn).some((i) => columns[i].align !== 'top')
    const wanted = (n: MapNode): number | null => {
      if (stacked) return null
      const ys = (joined.get(n.id) ?? [])
        .map((id) => boxes.get(id))
        .filter((b): b is Box => b !== undefined)
        .map((b) => b.y + b.head / 2)
      return ys.length > 0 ? ys.reduce((a, b) => a + b, 0) / ys.length : null
    }
    const order = list
      .map((n, i) => ({ n, i, at: wanted(n) }))
      // Boxes joined to nothing placed yet keep their place at the end, in the order given.
      .sort((a, b) => (a.at ?? Infinity) - (b.at ?? Infinity) || a.i - b.i)
    // Boxes that follow the same spot (the ports of one server) sit around it, not under it.
    const sharing = new Map<number, number>()
    for (const o of order) if (o.at !== null) sharing.set(o.at, (sharing.get(o.at) ?? 0) + 1)
    const taken = new Map<number, number>()
    let cursor = PAD_Y
    for (const { n, at } of order) {
      let top = cursor
      if (at !== null) {
        const nth = taken.get(at) ?? 0
        taken.set(at, nth + 1)
        const shift = (nth - ((sharing.get(at) as number) - 1) / 2) * (head + GAP_Y)
        top = at + shift - head / 2
      }
      const y = Math.max(cursor, top)
      const h = heightOf(n)
      boxes.set(n.id, { x: span.x, w: span.w, y, h, head })
      cursor = y + h + GAP_Y
    }
  })

  let bottom = PAD_Y
  for (const b of boxes.values()) bottom = Math.max(bottom, b.y + b.h)
  return { columns: spans, boxes, lines: placeLines(live, boxes), height: bottom + PAD_Y }
}

/** Line ends spread a little over a box's head, ordered by where the other end sits, so lines
 *  into one box don't cross and two lines between the same boxes stay apart. */
function placeLines(edges: MapEdge[], boxes: Map<string, Box>): Line[] {
  const middle = (id: string): number => {
    const b = boxes.get(id) as Box
    return b.y + b.head / 2
  }
  const ends = new Map<string, number>()
  const spread = (side: 'from' | 'to'): void => {
    const other = side === 'from' ? 'to' : 'from'
    const groups = new Map<string, MapEdge[]>()
    for (const e of edges) groups.set(e[side], [...(groups.get(e[side]) ?? []), e])
    for (const [id, group] of groups) {
      const box = boxes.get(id) as Box
      const step = Math.min(PORT_STEP, (box.head - PORT_MARGIN) / Math.max(1, group.length - 1))
      group
        .map((e, i) => ({ e, i }))
        .sort((a, b) => middle(a.e[other]) - middle(b.e[other]) || a.i - b.i)
        .forEach(({ e }, i) => {
          ends.set(`${side}:${e.id}`, middle(id) + (i - (group.length - 1) / 2) * step)
        })
    }
  }
  spread('from')
  spread('to')
  return edges.map((e) => {
    const a = boxes.get(e.from) as Box
    const b = boxes.get(e.to) as Box
    // A line leaves from the side that faces the other box.
    const forward = a.x <= b.x
    return {
      id: e.id,
      x1: forward ? a.x + a.w : a.x,
      y1: ends.get(`from:${e.id}`) as number,
      x2: forward ? b.x : b.x + b.w,
      y2: ends.get(`to:${e.id}`) as number,
    }
  })
}

/** A smooth S-curve between two points. */
export function curve(line: Line): string {
  const mid = (line.x1 + line.x2) / 2
  const r = (v: number): number => Math.round(v * 100) / 100
  return `M${r(line.x1)} ${r(line.y1)}C${r(mid)} ${r(line.y1)} ${r(mid)} ${r(line.y2)} ${r(line.x2)} ${r(line.y2)}`
}
