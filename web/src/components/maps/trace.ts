// Walks a column map's lines: everything a box leads to and everything that leads to it. Used for
// hover tracing and for filters such as "only problems".
// Uses: components/maps/types. Used by: components/maps/ColumnMap and pages that build a MapFilter.
import type { MapEdge } from './types'

function walk(start: string, next: Map<string, string[]>, seen: Set<string>): void {
  const todo = [start]
  while (todo.length > 0) {
    const id = todo.pop() as string
    for (const other of next.get(id) ?? []) {
      if (seen.has(other)) continue
      seen.add(other)
      todo.push(other)
    }
  }
}

function neighbours(edges: MapEdge[], key: 'from' | 'to'): Map<string, string[]> {
  const other = key === 'from' ? 'to' : 'from'
  const out = new Map<string, string[]>()
  for (const e of edges) {
    const list = out.get(e[key])
    if (list) list.push(e[other])
    else out.set(e[key], [e[other]])
  }
  return out
}

/** The given boxes, plus every box upstream of each (walking lines backwards only) and every box
 *  downstream of each (forwards only). A sibling that only shares a target is not included. */
export function pathsThrough(edges: MapEdge[], ids: Iterable<string>): Set<string> {
  const forward = neighbours(edges, 'from')
  const backward = neighbours(edges, 'to')
  const out = new Set<string>()
  for (const id of ids) {
    const up = new Set<string>([id])
    const down = new Set<string>([id])
    walk(id, backward, up)
    walk(id, forward, down)
    for (const x of up) out.add(x)
    for (const x of down) out.add(x)
  }
  return out
}
