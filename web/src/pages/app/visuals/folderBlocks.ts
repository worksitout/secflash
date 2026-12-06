// The Code by folder blocks before they are drawn: each block's size (files read, or open issues),
// the smallest merged into one "N smaller folders" block so the map stays readable, the counts
// line ("3 critical, 2 medium"), and where each block goes (a squarified treemap). Pure.
// Uses: api/hooks-visuals (types), visuals/treemap. Used by: visuals (CodeByFolder, FolderTile)
// and their tests.
import type { FolderBlock } from '@/api/hooks-visuals'
import { inset, type Rect, squarify } from './treemap'

/** A block as drawn: one from the API, or the smaller ones merged. */
export type Block = Omit<FolderBlock, 'kind'> & { kind: FolderBlock['kind'] | 'merged' }

const KEEP = 8 // blocks drawn at most before the rest merge
const SHARE = 0.025 // a block under this share of the whole merges
const MERGED_IDS = 200
const GAP = 8

export const sizeOf = (b: Block, by: 'files' | 'issues'): number =>
  by === 'files' && b.files !== null ? b.files : b.issues

/** "3 critical, 2 medium, 1 info", or "No open issues". */
export function countsText(b: Block): string {
  return (
    (['critical', 'medium', 'info'] as const)
      .filter((s) => b[s] > 0)
      .map((s) => `${b[s]} ${s}`)
      .join(', ') || 'No open issues'
  )
}

/** The blocks with the smallest merged into one, when two or more are small. */
export function mergeSmall(blocks: FolderBlock[], by: 'files' | 'issues'): Block[] {
  const sized = blocks.filter((b) => sizeOf(b, by) > 0)
  const sorted = [...sized].sort((a, b) => sizeOf(b, by) - sizeOf(a, by))
  const total = sorted.reduce((n, b) => n + sizeOf(b, by), 0)
  const keep = sorted.filter((b, i) => i < KEEP && sizeOf(b, by) / total >= SHARE)
  const rest = sorted.slice(keep.length)
  if (rest.length < 2) return sorted
  const folders = rest.every((b) => b.kind === 'folder')
  const files = rest.every((b) => b.kind !== 'folder')
  const sum = (k: 'issues' | 'critical' | 'medium' | 'info') => rest.reduce((n, b) => n + b[k], 0)
  const merged: Block = {
    path: `${rest[0].path}+${rest.length - 1}`,
    name: `${rest.length} smaller ${folders ? 'folders' : files ? 'files' : 'folders and files'}`,
    kind: 'merged',
    files: by === 'files' ? rest.reduce((n, b) => n + (b.files ?? 0), 0) : null,
    issues: sum('issues'),
    critical: sum('critical'),
    medium: sum('medium'),
    info: sum('info'),
    finding_ids: rest.flatMap((b) => b.finding_ids).slice(0, MERGED_IDS),
  }
  return [...keep, merged]
}

/** Where each block goes in `room`, with a gap between blocks. */
export function placeBlocks(
  blocks: Block[],
  by: 'files' | 'issues',
  room: Rect,
): { block: Block; rect: Rect }[] {
  return squarify(
    blocks.map((b) => ({ value: sizeOf(b, by), item: b })),
    room,
  ).map((t) => ({ block: t.item, rect: inset(t.rect, GAP / 2) }))
}
