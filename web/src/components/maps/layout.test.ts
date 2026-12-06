// Tests for the column map's layout maths and path walking: columns fill the width, boxes never
// overlap, followers sit level with what they are joined to, an opened box pushes the rest down,
// line ends stay inside their boxes, and 200 boxes still lay out.
// Uses: vitest, components/maps (layout, trace). Used by: pnpm test.
import { describe, expect, it } from 'vitest'
import {
  curve,
  DETAIL_PAD,
  DETAIL_ROW,
  DETAIL_ROW_NOTED,
  GAP_Y,
  GUTTER,
  layoutColumnMap,
  PAD_Y,
  ROW_HEIGHT,
} from './layout'
import { pathsThrough } from './trace'
import type { MapColumn, MapEdge, MapNode } from './types'

const COLUMNS: MapColumn[] = [
  { id: 'a', title: 'A', align: 'top' },
  { id: 'b', title: 'B' },
  { id: 'c', title: 'C', weight: 2 },
]
const node = (id: string, column: string, extra: Partial<MapNode> = {}): MapNode => ({
  id,
  column,
  title: id,
  ...extra,
})
const edge = (from: string, to: string): MapEdge => ({ id: `${from}>${to}`, from, to })

function noOverlap(
  columns: MapColumn[],
  nodes: MapNode[],
  boxes: ReturnType<typeof layoutColumnMap>,
) {
  for (const c of columns) {
    const list = nodes
      .filter((n) => n.column === c.id)
      .map((n) => boxes.boxes.get(n.id)!)
      .sort((p, q) => p.y - q.y)
    list.forEach((b, i) => {
      if (i > 0) expect(b.y).toBeGreaterThanOrEqual(list[i - 1].y + list[i - 1].h + GAP_Y)
    })
  }
}

describe('layoutColumnMap', () => {
  it('fills the width with weighted columns and a gutter between them', () => {
    const { columns } = layoutColumnMap(COLUMNS, [], [])
    const room = 100 - 2 * GUTTER
    expect(columns.map((c) => c.w)).toEqual([room / 4, room / 4, room / 2])
    expect(columns[1].x).toBeCloseTo(room / 4 + GUTTER)
    expect(columns[2].x + columns[2].w).toBeCloseTo(100)
  })

  it('stacks the fullest column and puts followers level with what they join', () => {
    const nodes = [
      node('root', 'a'),
      node('b1', 'b'),
      node('b2', 'b'),
      node('b3', 'b'),
      node('c1', 'c'),
    ]
    const edges = [edge('root', 'b1'), edge('b1', 'c1'), edge('b2', 'c1'), edge('b3', 'c1')]
    const out = layoutColumnMap(COLUMNS, nodes, edges)
    const head = ROW_HEIGHT.compact
    expect(out.boxes.get('root')!.y).toBe(PAD_Y)
    expect(['b1', 'b2', 'b3'].map((id) => out.boxes.get(id)!.y)).toEqual([
      PAD_Y,
      PAD_Y + head + GAP_Y,
      PAD_Y + 2 * (head + GAP_Y),
    ])
    // c1 follows three boxes: it sits level with the middle one.
    expect(out.boxes.get('c1')!.y).toBe(out.boxes.get('b2')!.y)
    expect(out.height).toBe(PAD_Y + 3 * head + 2 * GAP_Y + PAD_Y)
  })

  it('centres boxes that follow the same box around it', () => {
    const nodes = [
      ...Array.from({ length: 5 }, (_, i) => node(`c${i}`, 'c')),
      node('b1', 'b'),
      node('a1', 'a'),
    ]
    // c is the fullest column, so b follows it; make b the parent of three more in a.
    const columns: MapColumn[] = [
      { id: 'c', title: 'C' },
      { id: 'b', title: 'B' },
      { id: 'x', title: 'X' },
    ]
    const more = [node('x1', 'x'), node('x2', 'x'), node('x3', 'x')]
    const edges = [edge('c2', 'b1'), edge('b1', 'x1'), edge('b1', 'x2'), edge('b1', 'x3')]
    const out = layoutColumnMap(columns, [...nodes, ...more], edges)
    const parent = out.boxes.get('b1')!
    expect(out.boxes.get('x2')!.y).toBe(parent.y)
    expect(out.boxes.get('x1')!.y).toBe(parent.y - ROW_HEIGHT.compact - GAP_Y)
    noOverlap(columns, [...nodes, ...more], out)
  })

  it('grows an opened box by its detail rows and pushes the next one down', () => {
    const details = [
      { id: 'd1', title: 'one' },
      { id: 'd2', title: 'two' },
    ]
    const nodes = [node('b1', 'b', { details }), node('b2', 'b')]
    const closed = layoutColumnMap(COLUMNS, nodes, [])
    const opened = layoutColumnMap(COLUMNS, nodes, [], { open: new Set(['b1']) })
    const grown = 2 * DETAIL_ROW + DETAIL_PAD
    expect(opened.boxes.get('b1')!.h).toBe(closed.boxes.get('b1')!.h + grown)
    expect(opened.boxes.get('b2')!.y).toBe(closed.boxes.get('b2')!.y + grown)
    expect(opened.height).toBe(closed.height + grown)
  })

  it('gives a detail row with a note under its title the taller row', () => {
    const details = [
      { id: 'd1', title: 'one', note: 'two lines' },
      { id: 'd2', title: 'two' },
    ]
    const nodes = [node('b1', 'b', { details })]
    const closed = layoutColumnMap(COLUMNS, nodes, [])
    const opened = layoutColumnMap(COLUMNS, nodes, [], { open: new Set(['b1']) })
    expect(opened.boxes.get('b1')!.h).toBe(
      closed.boxes.get('b1')!.h + DETAIL_ROW_NOTED + DETAIL_ROW + DETAIL_PAD,
    )
  })

  it('ends every line inside the head of its boxes and keeps parallel lines apart', () => {
    const nodes = [node('b1', 'b'), node('b2', 'b'), node('c1', 'c')]
    const edges: MapEdge[] = [
      { id: 'one', from: 'b1', to: 'c1' },
      { id: 'two', from: 'b1', to: 'c1' },
      { id: 'three', from: 'b2', to: 'c1' },
    ]
    const out = layoutColumnMap(COLUMNS, nodes, edges)
    for (const line of out.lines) {
      const e = edges.find((x) => x.id === line.id)!
      const from = out.boxes.get(e.from)!
      const to = out.boxes.get(e.to)!
      expect(line.x1).toBeCloseTo(from.x + from.w)
      expect(line.x2).toBeCloseTo(to.x)
      expect(line.y1).toBeGreaterThan(from.y)
      expect(line.y1).toBeLessThan(from.y + from.head)
      expect(line.y2).toBeGreaterThan(to.y)
      expect(line.y2).toBeLessThan(to.y + to.head)
    }
    const [one, two] = out.lines
    expect(one.y1).not.toBe(two.y1)
    expect(curve(one)).toMatch(/^M[\d.]+ [\d.]+C/)
  })

  it('lays out 200 boxes with no overlap and skips lines to boxes that are not there', () => {
    const nodes = [
      node('root', 'a'),
      ...Array.from({ length: 200 }, (_, i) => node(`n${i}`, 'b')),
      ...Array.from({ length: 12 }, (_, i) => node(`t${i}`, 'c')),
    ]
    const edges = [
      ...Array.from({ length: 200 }, (_, i) => edge('root', `n${i}`)),
      ...Array.from({ length: 200 }, (_, i) => edge(`n${i}`, `t${i % 12}`)),
      edge('n1', 'nowhere'),
    ]
    const out = layoutColumnMap(COLUMNS, nodes, edges)
    expect(out.boxes.size).toBe(213)
    expect(out.lines).toHaveLength(400)
    noOverlap(COLUMNS, nodes, out)
    expect(out.height).toBe(2 * PAD_Y + 200 * ROW_HEIGHT.compact + 199 * GAP_Y)
  })

  it('gives the same picture for the same data', () => {
    const nodes = [node('b1', 'b'), node('b2', 'b'), node('c1', 'c')]
    const edges = [edge('b1', 'c1'), edge('b2', 'c1')]
    const first = layoutColumnMap(COLUMNS, nodes, edges)
    const second = layoutColumnMap(COLUMNS, nodes, edges)
    expect([...first.boxes]).toEqual([...second.boxes])
    expect(first.lines).toEqual(second.lines)
  })
})

describe('pathsThrough', () => {
  const edges = [
    edge('root', 'n1'),
    edge('root', 'n2'),
    edge('n1', 's1'),
    edge('n2', 's1'),
    edge('s1', 'p1'),
  ]

  it('walks up and down from a box, without the siblings that only share a target', () => {
    expect([...pathsThrough(edges, ['n1'])].sort()).toEqual(['n1', 'p1', 'root', 's1'])
  })

  it('takes everything joined to a box in the middle, and the union for several boxes', () => {
    expect([...pathsThrough(edges, ['s1'])].sort()).toEqual(['n1', 'n2', 'p1', 'root', 's1'])
    expect([...pathsThrough(edges, ['n1', 'n2'])].sort()).toEqual(['n1', 'n2', 'p1', 'root', 's1'])
    expect(pathsThrough(edges, []).size).toBe(0)
  })
})
