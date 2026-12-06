// A squarified treemap: rectangles whose areas follow their values, laid out row by row along the
// shorter side so each stays as close to square as it can (Bruls, Huizing and van Wijk, 2000).
// Pure and deterministic; items with no value get no rectangle.
// Uses: nothing. Used by: pages/app/visuals/CodeByFolder (and its tests).

export interface Rect {
  x: number
  y: number
  w: number
  h: number
}

export interface Tile<T> {
  item: T
  rect: Rect
}

/** The worst aspect ratio in a row of areas laid along a side of length `side`. */
function worst(row: number[], side: number): number {
  const sum = row.reduce((a, b) => a + b, 0)
  const max = Math.max(...row)
  const min = Math.min(...row)
  return Math.max((side * side * max) / (sum * sum), (sum * sum) / (side * side * min))
}

export function squarify<T>(items: { value: number; item: T }[], rect: Rect): Tile<T>[] {
  const kept = items.filter((i) => i.value > 0).sort((a, b) => b.value - a.value)
  const total = kept.reduce((a, b) => a + b.value, 0)
  if (!kept.length || rect.w <= 0 || rect.h <= 0) return []
  const scale = (rect.w * rect.h) / total
  const areas = kept.map((i) => i.value * scale)
  const out: Tile<T>[] = []
  let free = { ...rect }
  let row: number[] = []
  let start = 0

  const lay = () => {
    const sum = row.reduce((a, b) => a + b, 0)
    const across = free.w >= free.h // the row stands along the left side, or lies along the top
    const thick = across ? sum / free.h : sum / free.w
    let at = across ? free.y : free.x
    row.forEach((area, k) => {
      const len = area / thick
      const r = across
        ? { x: free.x, y: at, w: thick, h: len }
        : { x: at, y: free.y, w: len, h: thick }
      out.push({ item: kept[start + k].item, rect: r })
      at += len
    })
    free = across
      ? { x: free.x + thick, y: free.y, w: free.w - thick, h: free.h }
      : { x: free.x, y: free.y + thick, w: free.w, h: free.h - thick }
    start += row.length
    row = []
  }

  areas.forEach((area) => {
    const side = Math.min(free.w, free.h)
    if (row.length && worst([...row, area], side) > worst(row, side)) lay()
    row.push(area)
  })
  if (row.length) lay()
  return out
}

/** A rectangle made smaller on every side. */
export function inset(r: Rect, by: number): Rect {
  return { x: r.x + by, y: r.y + by, w: Math.max(0, r.w - 2 * by), h: Math.max(0, r.h - 2 * by) }
}
