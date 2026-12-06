// Tests for the Data paths layout: stages ordered so lines cross less, columns left to right and
// rows top to bottom at a given width, two line halves per path, ends on the facing sides, a mark
// per path near the call, crowded rows wrapping, and text cut to fit.
// Uses: vitest, visuals (pathsLayout, fixture). Used by: `pnpm test`.
import { PATHS } from './fixture'
import {
  BOX_H,
  CANVAS_WIDTH,
  crowdest,
  drawingSize,
  fit,
  layoutPaths,
  LR_MIN_WIDTH,
  orderStages,
  tbWidth,
} from './pathsLayout'

describe('orderStages', () => {
  it('keeps sinks as given and orders the rest by where their lines go', () => {
    const order = orderStages(PATHS)
    expect(order.sink).toEqual(['s:sql', 's:page'])
    expect(order.middle).toEqual(['m:db/query.py', 'm:web/page.py'])
    expect(order.entry).toEqual(['e:api/search.py:10', 'e:api/orders.py:4'])
  })
})

describe('layoutPaths', () => {
  it('puts the stages in three columns, left to right, at the width asked', () => {
    const l = layoutPaths(PATHS, 'lr', 800)
    expect(l.width).toBe(800)
    const x = (id: string) => l.boxes.get(id)?.x as number
    expect(x('e:api/search.py:10')).toBe(0)
    expect(x('m:db/query.py')).toBeGreaterThan(0)
    expect(x('s:sql')).toBeGreaterThan(x('m:db/query.py'))
    expect(l.boxes.get('s:sql')!.x + l.boxes.get('s:sql')!.w).toBeCloseTo(800)
    expect(l.links).toHaveLength(6)
    const first = l.links.find((k) => k.edge === '1:1' && k.part === 'a')
    // Leaves the entry's right side and enters the middle's left side.
    const entry = l.boxes.get('e:api/search.py:10')!
    expect(first?.d.startsWith(`M${Math.round((entry.x + entry.w) * 10) / 10} `)).toBe(true)
    for (const b of l.boxes.values()) expect(b.y + b.h).toBeLessThanOrEqual(l.height)
  })

  it('puts one mark per path on its last stretch, near the call', () => {
    const l = layoutPaths(PATHS, 'lr', 1240)
    expect([...l.marks.keys()].sort()).toEqual(['1:1', '2:1', '3:1'])
    const mark = l.marks.get('1:1')!
    const middle = l.boxes.get('m:db/query.py')!
    const sink = l.boxes.get('s:sql')!
    expect(mark.x).toBeGreaterThan(middle.x + middle.w)
    expect(mark.x).toBeLessThan(sink.x)
    // 80% along: closer to the call than to the file.
    expect(sink.x - mark.x).toBeLessThan(mark.x - (middle.x + middle.w))
  })

  it('puts the stages in rows, top to bottom', () => {
    const l = layoutPaths(PATHS, 'tb', 1240)
    const y = (id: string) => l.boxes.get(id)?.y as number
    expect(y('m:db/query.py')).toBeGreaterThan(y('e:api/search.py:10') + BOX_H)
    expect(y('s:sql')).toBeGreaterThan(y('m:db/query.py') + BOX_H)
    for (const b of l.boxes.values()) expect(b.x + b.w).toBeLessThanOrEqual(1240)
    // Leaves the entry's bottom and ends at the middle's top.
    const half = l.links.find((k) => k.edge === '1:1' && k.part === 'a')!
    expect(half.d).toMatch(new RegExp(` ${y('m:db/query.py')}$`))
    expect(l.titles.map((t) => t.stage)).toEqual(['entry', 'middle', 'sink'])
  })

  it('wraps a crowded stage into more rows, or widens to fit it', () => {
    const many = Array.from({ length: 20 }, (_, i) => ({
      id: `e:f${i}.py:1`,
      file: `f${i}.py`,
      line: 1,
      label: `f${i}.py:1`,
      kind: 'other',
      issues: 1,
    }))
    const crowded = { ...PATHS, entries: many, edges: [] }
    const l = layoutPaths(crowded, 'tb', 1240)
    expect(new Set(many.map((e) => l.boxes.get(e.id)?.y)).size).toBeGreaterThan(1)
    for (const b of l.boxes.values()) expect(b.x + b.w).toBeLessThanOrEqual(1240 + 1e-6)
    expect(crowdest(crowded)).toBe(20)
    const wide = tbWidth(crowded, 1240)
    expect(wide).toBeGreaterThan(1240)
    const one = layoutPaths(crowded, 'tb', wide)
    expect(new Set(many.map((e) => one.boxes.get(e.id)?.y)).size).toBe(1)
  })
})

describe('drawingSize', () => {
  it('lays a drawing out at the width it is shown, so its text keeps its size', () => {
    expect(drawingSize(PATHS, 'lr', 900)).toEqual({ canvas: false, width: 900 })
    // Not measured yet (or in tests): the mock-up's width.
    expect(drawingSize(PATHS, 'lr', 0)).toEqual({ canvas: false, width: 1240 })
    // Top to bottom wraps its rows, so a narrow column still fits.
    expect(drawingSize(PATHS, 'tb', 436)).toEqual({ canvas: false, width: 436 })
  })

  it('goes on the canvas when left to right would be too narrow, or a stage is crowded', () => {
    expect(drawingSize(PATHS, 'lr', LR_MIN_WIDTH - 1)).toEqual({
      canvas: true,
      width: CANVAS_WIDTH,
    })
    const many = Array.from({ length: 9 }, (_, i) => ({
      ...PATHS.entries[0],
      id: `e:f${i}.py:1`,
    }))
    expect(drawingSize({ ...PATHS, entries: many }, 'lr', 1400).canvas).toBe(true)
  })

  it('makes boxes about 340 by 76 when there is room', () => {
    const box = layoutPaths(PATHS, 'lr', 1400).boxes.get('s:sql')!
    expect([box.w, box.h]).toEqual([340, 76])
  })
})

describe('fit', () => {
  it('cuts long text with an ellipsis', () => {
    expect(fit('short.py', 200)).toBe('short.py')
    expect(fit('a/very/long/path/to/a/file.py', 78)).toBe('a/very/lo…')
  })
})
