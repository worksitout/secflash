// One box of a column map: a dot or a logo tile, two lines of text and an optional right-hand
// note. The head is a button (hover and focus trace the path, a click selects or opens the box);
// an opened box lists its detail rows under the head, one level only.
// Uses: lucide-react, components/maps (layout, types), lib/utils. Used by: components/maps (ColumnMap, MapLegend).
import { ChevronDown } from 'lucide-react'
import { Fragment } from 'react'
import { cn } from '@/lib/utils'
import { type Box, detailHeight } from './layout'
import type { MapDetail, MapNode, MapTone } from './types'

export const TONE_DOT: Record<MapTone, string> = {
  critical: 'bg-critical',
  warning: 'bg-medium',
  info: 'bg-info',
  ok: 'bg-ok',
  muted: 'bg-muted',
}

const EDGE: Partial<Record<MapTone, string>> = {
  critical: 'border-critical-line',
  warning: 'border-medium-line',
}

function Dot({ tone, label, className }: { tone: MapTone; label?: string; className?: string }) {
  return (
    <span
      data-tone={tone}
      title={label}
      className={cn('inline-block size-2 shrink-0 rounded-full', TONE_DOT[tone], className)}
    >
      {label && <span className="sr-only">{label}. </span>}
    </span>
  )
}

/** A title that may wrap: a dotted name breaks after a dot before it breaks inside a word. */
function Breakable({ text }: { text: string }) {
  return text.split('.').map((part, i) => (
    // The parts never reorder, so the index is a stable key.
    <Fragment key={i}>
      {i > 0 && (
        <>
          .<wbr />
        </>
      )}
      {part}
    </Fragment>
  ))
}

function DetailRow({ row, onSelect }: { row: MapDetail; onSelect?: (id: string) => void }) {
  const body = (
    <>
      {row.tone ? <Dot tone={row.tone} label={row.toneLabel} /> : <span className="size-2" />}
      {/* The note sits under the title: side by side, neither fits a narrow column. */}
      <span className="flex min-w-0 flex-1 flex-col font-mono text-xs">
        <span className="truncate text-fg" title={row.title}>
          {row.title}
        </span>
        {row.note && (
          <span className="truncate text-muted" title={row.note}>
            {row.note}
          </span>
        )}
      </span>
    </>
  )
  const look = 'flex w-full items-center gap-2.5 px-3 text-left'
  return (
    <li style={{ height: detailHeight(row) }} className="border-t border-line">
      {row.selectable && onSelect ? (
        <button
          type="button"
          onClick={() => onSelect(row.id)}
          className={cn(look, 'h-full cursor-pointer hover:bg-active-hover')}
        >
          {body}
        </button>
      ) : (
        <div className={cn(look, 'h-full')}>{body}</div>
      )}
    </li>
  )
}

export function MapBox({
  node,
  box,
  open,
  dimmed,
  leadsTo,
  onTrace,
  onToggle,
  onSelect,
}: {
  node: MapNode
  box: Box
  open: boolean
  dimmed: boolean
  /** Titles of the boxes this one's lines go to, read out after the box's own words. */
  leadsTo: string[]
  /** The box to trace, or null when the pointer or the focus leaves. */
  onTrace: (id: string | null) => void
  onToggle: (id: string) => void
  onSelect?: (id: string) => void
}) {
  const expandable = Boolean(node.details?.length)
  const slot = node.variant === 'slot'
  const inert = !expandable && (!onSelect || node.selectable === false)
  const act = () => {
    if (expandable) onToggle(node.id)
    else if (!inert) onSelect?.(node.id)
  }
  // One spoken name: the dot's meaning, the box's words, then where its lines go.
  const name = [
    node.toneLabel,
    node.title,
    node.subtitle,
    node.note,
    leadsTo.length > 0 ? `Leads to ${leadsTo.join(', ')}` : undefined,
  ]
    .filter(Boolean)
    .join(', ')
  return (
    <div
      data-map-node={node.id}
      data-dimmed={dimmed || undefined}
      style={{ left: `${box.x}%`, width: `${box.w}%`, top: box.y, height: box.h }}
      className={cn(
        'absolute rounded-md border transition-opacity',
        slot
          ? 'border-dashed border-line'
          : cn('bg-card', (node.tone && EDGE[node.tone]) || 'border-line'),
        dimmed && 'opacity-20',
      )}
    >
      <button
        type="button"
        aria-label={name}
        aria-expanded={expandable ? open : undefined}
        // A box a click does nothing on still takes focus, so the keyboard can trace its path.
        aria-disabled={inert || undefined}
        onClick={act}
        onMouseEnter={() => onTrace(node.id)}
        onMouseLeave={() => onTrace(null)}
        onFocus={() => onTrace(node.id)}
        onBlur={() => onTrace(null)}
        style={{ height: box.head }}
        className={cn(
          'flex w-full items-center gap-2.5 rounded-md px-3 text-left',
          inert ? 'cursor-default' : 'cursor-pointer hover:bg-active-hover',
        )}
      >
        {node.logo ? (
          <span className="relative inline-flex size-9 shrink-0 items-center justify-center rounded-md border border-line bg-raised">
            {node.logo}
            {node.tone && (
              <Dot
                tone={node.tone}
                label={node.toneLabel}
                className="absolute -top-1 -right-1 ring-2 ring-card"
              />
            )}
          </span>
        ) : (
          node.tone && <Dot tone={node.tone} label={node.toneLabel} />
        )}
        <span className="flex min-w-0 flex-1 flex-col">
          <span
            title={node.title}
            className={cn(
              // With no second line under it, a long title may use both lines.
              node.subtitle ? 'truncate' : 'line-clamp-2 break-words',
              'font-medium',
              node.mono ? 'font-mono text-[0.8125rem]' : 'text-sm',
              slot ? 'text-muted' : 'text-fg',
            )}
          >
            {node.subtitle ? node.title : <Breakable text={node.title} />}
          </span>
          {node.subtitle && (
            <span title={node.subtitle} className="truncate text-xs text-muted">
              {node.subtitle}
            </span>
          )}
        </span>
        {node.note && <span className="shrink-0 font-mono text-xs text-muted">{node.note}</span>}
        {expandable && (
          <ChevronDown
            aria-hidden
            className={cn('size-4 shrink-0 text-muted transition-transform', open && 'rotate-180')}
          />
        )}
      </button>
      {expandable && open && (
        <ul aria-label={`Inside ${node.title}`}>
          {node.details?.map((row) => (
            <DetailRow key={row.id} row={row} onSelect={onSelect} />
          ))}
        </ul>
      )}
    </div>
  )
}
