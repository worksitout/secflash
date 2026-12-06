// Where every box, line and numbered mark of a Data paths drawing goes: three stages (Enters,
// Passes through, Reaches) as columns, left to right, or as rows, top to bottom, in an SVG of a
// given width. Pure and deterministic. Boxes in a stage are ordered by the boxes they join in the
// next stage, so fewer lines cross; line ends spread a little over a box's side so lines into
// one box stay apart. A path's mark sits 80% along its last stretch, near the dangerous call.
// Uses: api/hooks-visuals (types). Used by: visuals (PathsDrawing, PathGroup) and their tests.
import type { DataPathsData } from '@/api/hooks-visuals'

export type Orient = 'lr' | 'tb'
export type Stage = 'entry' | 'middle' | 'sink'

export const BOX_H = 76
const LR_MAX_W = 340
const LR_TOP = 44
const LR_GAP = 32
const TB_TOP = 44
const TB_MAX_W = 270
const TB_MIN_W = 200
const TB_GAP = 18
const TB_ROW_GAP = 16
const TB_STAGE_GAP = 112
/** Narrower than this, a left-to-right drawing's boxes get too small to read: it goes on the
 * canvas at CANVAS_WIDTH instead, where it can be zoomed. */
export const LR_MIN_WIDTH = 760
export const CANVAS_WIDTH = 1260
const PORT_STEP = 7
const PORT_MARGIN = 20
const MARK_AT = 0.8

export interface Box {
  id: string
  stage: Stage
  x: number
  y: number
  w: number
  h: number
}

export interface Link {
  /** The edge's id and which half: entry to middle (a) or middle to sink (b). */
  edge: string
  part: 'a' | 'b'
  d: string
}

export interface PathsLayout {
  width: number
  height: number
  boxes: Map<string, Box>
  /** Stage titles, where they are written. */
  titles: { stage: Stage; x: number; y: number }[]
  links: Link[]
  /** Where each path's numbered mark goes. */
  marks: Map<string, { x: number; y: number }>
}

const STAGES: Stage[] = ['entry', 'middle', 'sink']

const mean = (xs: number[]): number =>
  xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : Infinity

/** Node ids per stage, sinks as given, the others by where their lines go next. */
export function orderStages(data: DataPathsData): Record<Stage, string[]> {
  const sinks = data.sinks.map((s) => s.id)
  const rank = (ids: string[]) => new Map(ids.map((id, i) => [id, i]))
  const by = (ids: string[], next: Map<string, number>, from: 'entry' | 'middle') => {
    const to = from === 'entry' ? 'middle' : 'sink'
    const at = (id: string) =>
      mean(data.edges.filter((e) => e[from] === id).map((e) => next.get(e[to]) ?? 0))
    return [...ids].sort((a, b) => at(a) - at(b) || a.localeCompare(b))
  }
  const middles = by(
    data.middles.map((m) => m.id),
    rank(sinks),
    'middle',
  )
  const entries = by(
    data.entries.map((e) => e.id),
    rank(middles),
    'entry',
  )
  return { entry: entries, middle: middles, sink: sinks }
}

/** The most boxes in one stage: past 8 a drawing goes on the zoomable canvas. */
export const crowdest = (data: DataPathsData): number =>
  Math.max(data.entries.length, data.middles.length, data.sinks.length)

/** How wide a top-to-bottom drawing needs to be so its fullest row fits at the smallest box. */
export const tbWidth = (data: DataPathsData, min: number): number =>
  Math.max(min, crowdest(data) * (TB_MIN_W + TB_GAP) + TB_GAP)

/** More boxes than this in one stage: the drawing goes on the canvas. */
export const CROWDED = 8

/** How a drawing is shown in a column `available` px wide (0: not measured yet): laid out at
 * that width, so its text keeps its real size, or on the zoomable canvas when a stage is crowded
 * or a left-to-right drawing would get too narrow to read. */
export function drawingSize(
  data: DataPathsData,
  orient: Orient,
  available: number,
): { canvas: boolean; width: number } {
  const crowded = crowdest(data) > CROWDED
  const narrow = orient === 'lr' && available > 0 && available < LR_MIN_WIDTH
  if (crowded || narrow) return { canvas: true, width: canvasWidth(data, orient) }
  return { canvas: false, width: available || 1240 }
}

/** The width a drawing is laid out at on the canvas: wider for a big app. */
export function canvasWidth(data: DataPathsData, orient: Orient): number {
  if (orient === 'tb') return tbWidth(data, CANVAS_WIDTH)
  return crowdest(data) > 16 ? 1500 : CANVAS_WIDTH
}

interface Placed {
  boxes: Map<string, Box>
  height: number
  titles: PathsLayout['titles']
}

function placeLeftToRight(order: Record<Stage, string[]>, width: number): Placed {
  const w = Math.min(LR_MAX_W, width * 0.28)
  const most = Math.max(1, ...STAGES.map((s) => order[s].length))
  const room = most * (BOX_H + LR_GAP) + LR_GAP
  const xs = [0, (width - w) / 2, width - w]
  const boxes = new Map<string, Box>()
  STAGES.forEach((stage, si) => {
    const ids = order[stage]
    const gap = (room - ids.length * BOX_H) / (ids.length + 1)
    ids.forEach((id, i) => {
      boxes.set(id, { id, stage, x: xs[si], y: LR_TOP + gap + i * (BOX_H + gap), w, h: BOX_H })
    })
  })
  return {
    boxes,
    height: LR_TOP + room,
    titles: STAGES.map((stage, i) => ({ stage, x: xs[i], y: 18 })),
  }
}

function placeTopToBottom(order: Record<Stage, string[]>, width: number): Placed {
  const boxes = new Map<string, Box>()
  const titles: PathsLayout['titles'] = []
  const perRow = Math.max(1, Math.floor((width - TB_GAP) / (TB_MIN_W + TB_GAP)))
  let top = TB_TOP
  for (const stage of STAGES) {
    const ids = order[stage]
    const cols = Math.max(1, Math.min(ids.length, perRow))
    const w = Math.min(TB_MAX_W, (width - (cols + 1) * TB_GAP) / cols)
    const g = (width - cols * w) / (cols + 1)
    titles.push({ stage, x: 0, y: top - 14 })
    ids.forEach((id, i) => {
      const r = Math.floor(i / cols)
      const c = i % cols
      // A short last row is centred under the full ones.
      const inRow = Math.min(cols, ids.length - r * cols)
      const shift = ((cols - inRow) * (w + g)) / 2
      const y = top + r * (BOX_H + TB_ROW_GAP)
      boxes.set(id, { id, stage, x: g + shift + c * (w + g), y, w, h: BOX_H })
    })
    const rows = Math.max(1, Math.ceil(ids.length / cols))
    top += rows * BOX_H + (rows - 1) * TB_ROW_GAP + TB_STAGE_GAP
  }
  return { boxes, height: top - TB_STAGE_GAP + 8, titles }
}

const r = (v: number): number => Math.round(v * 10) / 10

/** A point on a cubic Bezier curve. */
const bez = (t: number, a: number, b: number, c: number, d: number): number => {
  const u = 1 - t
  return u * u * u * a + 3 * u * u * t * b + 3 * u * t * t * c + t * t * t * d
}

export function layoutPaths(data: DataPathsData, orient: Orient, width = 1240): PathsLayout {
  const order = orderStages(data)
  const placed = orient === 'lr' ? placeLeftToRight(order, width) : placeTopToBottom(order, width)
  const { boxes } = placed
  const halves = data.edges.flatMap((e) => [
    { edge: e.id, part: 'a' as const, from: e.entry, to: e.middle },
    { edge: e.id, part: 'b' as const, from: e.middle, to: e.sink },
  ])
  const live = halves.filter((h) => boxes.has(h.from) && boxes.has(h.to))
  // Along a box's side: y for left to right, x for top to bottom.
  const along = (b: Box) => (orient === 'lr' ? b.y + b.h / 2 : b.x + b.w / 2)
  const span = (b: Box) => (orient === 'lr' ? b.h : b.w)
  const ends = new Map<string, number>()
  for (const side of ['from', 'to'] as const) {
    const other = side === 'from' ? 'to' : 'from'
    const groups = new Map<string, typeof live>()
    for (const h of live) groups.set(h[side], [...(groups.get(h[side]) ?? []), h])
    for (const [id, group] of groups) {
      const box = boxes.get(id) as Box
      const step = Math.min(PORT_STEP, (span(box) - PORT_MARGIN) / Math.max(1, group.length - 1))
      group
        .map((h, i) => ({ h, i }))
        .sort(
          (a, b) =>
            along(boxes.get(a.h[other]) as Box) - along(boxes.get(b.h[other]) as Box) || a.i - b.i,
        )
        .forEach(({ h }, i) => {
          ends.set(`${side}:${h.edge}:${h.part}`, along(box) + (i - (group.length - 1) / 2) * step)
        })
    }
  }
  const marks = new Map<string, { x: number; y: number }>()
  const links = live.map((h) => {
    const a = boxes.get(h.from) as Box
    const b = boxes.get(h.to) as Box
    const p = ends.get(`from:${h.edge}:${h.part}`) as number
    const q = ends.get(`to:${h.edge}:${h.part}`) as number
    let d: string
    let mark: { x: number; y: number }
    if (orient === 'lr') {
      const x1 = a.x + a.w
      const x2 = b.x
      const mx = (x1 + x2) / 2
      d = `M${r(x1)} ${r(p)}C${r(mx)} ${r(p)} ${r(mx)} ${r(q)} ${r(x2)} ${r(q)}`
      mark = { x: bez(MARK_AT, x1, mx, mx, x2), y: bez(MARK_AT, p, p, q, q) }
    } else {
      const y1 = a.y + a.h
      const y2 = b.y
      const my = (y1 + y2) / 2
      d = `M${r(p)} ${r(y1)}C${r(p)} ${r(my)} ${r(q)} ${r(my)} ${r(q)} ${r(y2)}`
      mark = { x: bez(MARK_AT, p, p, q, q), y: bez(MARK_AT, y1, my, my, y2) }
    }
    if (h.part === 'b') marks.set(h.edge, { x: r(mark.x), y: r(mark.y) })
    return { edge: h.edge, part: h.part, d }
  })
  return { width, height: placed.height, boxes, titles: placed.titles, links, marks }
}

/** Text cut to fit a box, with an ellipsis: about 7.8px per character of 13px mono. */
export function fit(text: string, width: number, px = 7.8): string {
  const room = Math.max(4, Math.floor(width / px))
  return text.length <= room ? text : `${text.slice(0, room - 1)}…`
}
