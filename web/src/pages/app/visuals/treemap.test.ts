// Tests for the squarified treemap: areas follow the values, every tile stays inside the
// rectangle, tiles don't overlap, no-value items get no tile, and inset shrinks evenly.
// Uses: vitest, visuals/treemap. Used by: `pnpm test`.
import { inset, squarify, type Rect } from './treemap'

const area = (r: Rect) => r.w * r.h
const overlap = (a: Rect, b: Rect) =>
  Math.max(0, Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x)) *
  Math.max(0, Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y))

describe('squarify', () => {
  const room = { x: 0, y: 0, w: 1240, h: 470 }
  const items = [6, 6, 4, 3, 2, 2, 1].map((value, i) => ({ value, item: `f${i}` }))
  const tiles = squarify(items, room)

  it('gives each item an area in proportion to its value', () => {
    expect(tiles).toHaveLength(7)
    const total = 24
    for (const t of tiles) {
      const value = items.find((i) => i.item === t.item)?.value as number
      expect(area(t.rect)).toBeCloseTo((value / total) * area(room), 3)
    }
  })

  it('keeps every tile inside and apart', () => {
    for (const t of tiles) {
      expect(t.rect.x).toBeGreaterThanOrEqual(-1e-6)
      expect(t.rect.y).toBeGreaterThanOrEqual(-1e-6)
      expect(t.rect.x + t.rect.w).toBeLessThanOrEqual(room.w + 1e-6)
      expect(t.rect.y + t.rect.h).toBeLessThanOrEqual(room.h + 1e-6)
    }
    for (let i = 0; i < tiles.length; i++)
      for (let j = i + 1; j < tiles.length; j++)
        expect(overlap(tiles[i].rect, tiles[j].rect)).toBeLessThan(1e-6)
  })

  it('keeps tiles near square', () => {
    const worst = Math.max(...tiles.map((t) => Math.max(t.rect.w / t.rect.h, t.rect.h / t.rect.w)))
    expect(worst).toBeLessThan(4)
  })

  it('leaves out items with no value and handles nothing', () => {
    expect(
      squarify(
        [
          { value: 0, item: 'a' },
          { value: 2, item: 'b' },
        ],
        room,
      ),
    ).toEqual([{ item: 'b', rect: room }])
    expect(squarify([], room)).toEqual([])
  })

  it('insets on every side', () => {
    expect(inset({ x: 10, y: 10, w: 100, h: 50 }, 3)).toEqual({ x: 13, y: 13, w: 94, h: 44 })
    expect(inset({ x: 0, y: 0, w: 4, h: 4 }, 3)).toEqual({ x: 3, y: 3, w: 0, h: 0 })
  })
})
