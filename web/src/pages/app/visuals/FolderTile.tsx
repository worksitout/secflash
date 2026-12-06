// One block of Code by folder: tinted by its worst open issue (the severity surface tokens), set
// above the card with a soft shadow, its name in mono (a folder's ends in / and opens it), the
// counts in the severity's colour and how many files it has. Hovering or focusing firms the
// outline and shows a list button at its top right; the picked block keeps a firm outline. A
// click (or Enter) opens its issues in the card's panel; a click on a folder's name (or Enter on
// it) opens the folder.
// Uses: lucide-react, visuals (folderBlocks, pathsLayout fit, parts, treemap), lib/utils.
// Used by: visuals/CodeByFolder.
import { List } from 'lucide-react'
import type { KeyboardEvent } from 'react'
import { cn } from '@/lib/utils'
import { type Block, countsText } from './folderBlocks'
import { SEV, tipAt, type TipState } from './parts'
import { fit } from './pathsLayout'
import type { Rect } from './treemap'

const look = (b: Block) =>
  b.critical > 0
    ? { tint: 'fill-critical-surface stroke-critical-line', text: SEV.critical.text }
    : b.medium > 0
      ? { tint: 'fill-medium-surface stroke-medium-line', text: SEV.medium.text }
      : b.info > 0
        ? { tint: 'fill-info-surface stroke-info-line', text: SEV.info.text }
        : { tint: 'fill-sidebar stroke-line', text: 'text-muted' }

const onKey = (go: (from: Element) => void) => (e: KeyboardEvent) => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault()
    e.stopPropagation()
    go(e.currentTarget)
  }
}

export function FolderTile({
  block: b,
  rect: r,
  picked,
  onPick,
  onOpen,
  onTip,
}: {
  block: Block
  rect: Rect
  picked: boolean
  /** Open the panel with this block; `from` gets the focus back when it closes. */
  onPick: (from: Element) => void
  onOpen: () => void
  onTip: (t: TipState | null) => void
}) {
  const l = look(b)
  const counts = countsText(b)
  const opens = b.kind === 'folder'
  const lines = [b.kind === 'merged' ? b.name : b.path, counts]
  const showName = r.w > 60 && r.h > 34
  const showCounts = r.h > 70 && r.w > 110
  const showFiles = b.files !== null && b.kind !== 'file' && r.h > 116 && r.w > 130
  const showButton = b.issues > 0 && r.w > 120 && r.h > 66
  return (
    <g
      role="button"
      tabIndex={0}
      data-folder={b.path}
      aria-label={`${b.kind === 'merged' ? b.name : b.path}: ${counts}`}
      aria-pressed={picked}
      onClick={(e) => onPick(e.currentTarget)}
      onKeyDown={onKey(onPick)}
      onMouseMove={(e) => onTip({ x: e.clientX, y: e.clientY, lines })}
      onMouseLeave={() => onTip(null)}
      onFocus={(e) => e.target === e.currentTarget && onTip(tipAt(e.currentTarget, lines))}
      onBlur={() => onTip(null)}
      className="group cursor-pointer outline-none"
      style={{ filter: 'var(--viz-node-shadow)' }}
    >
      <rect x={r.x} y={r.y} width={r.w} height={r.h} className="fill-card [rx:var(--radius-lg)]" />
      <rect
        data-block-outline
        x={r.x}
        y={r.y}
        width={r.w}
        height={r.h}
        strokeWidth={picked ? 2 : 1}
        className={cn(
          '[rx:var(--radius-lg)] group-hover:stroke-fg group-focus-visible:stroke-focus',
          l.tint,
          picked && 'stroke-fg',
        )}
      />
      {showName &&
        (opens ? (
          <text
            x={r.x + 18}
            y={r.y + 32}
            role="link"
            tabIndex={0}
            aria-label={`Open ${b.path}`}
            onClick={(e) => {
              e.stopPropagation()
              onTip(null)
              onOpen()
            }}
            onKeyDown={onKey(onOpen)}
            className="fill-fg font-mono text-title font-semibold outline-none hover:underline focus-visible:underline"
          >
            {fit(b.name, r.w - (showButton ? 80 : 30), 9.2)}
          </text>
        ) : (
          <text
            x={r.x + 18}
            y={r.y + 32}
            className="pointer-events-none fill-fg font-mono text-title font-semibold"
          >
            {fit(b.name, r.w - (showButton ? 80 : 30), b.kind === 'merged' ? 8.4 : 9.2)}
          </text>
        ))}
      {showCounts && (
        <text
          x={r.x + 18}
          y={r.y + 56}
          className={cn('pointer-events-none fill-current text-body', l.text)}
        >
          {fit(counts, r.w - 30, 8)}
        </text>
      )}
      {showFiles && (
        <text x={r.x + 18} y={r.y + r.h - 18} className="pointer-events-none fill-muted text-meta">
          {b.files} file{b.files === 1 ? '' : 's'}
        </text>
      )}
      {showButton && (
        <g
          data-list-button
          className={cn(
            'opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100',
            picked && 'opacity-100',
          )}
        >
          <rect
            x={r.x + r.w - 52}
            y={r.y + 14}
            width={38}
            height={38}
            className="fill-card stroke-line [rx:var(--radius-lg)]"
          />
          <List
            x={r.x + r.w - 42}
            y={r.y + 24}
            width={18}
            height={18}
            className="text-fg"
            aria-hidden
          />
        </g>
      )}
    </g>
  )
}
