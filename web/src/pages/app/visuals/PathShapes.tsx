// The three shapes of a Data paths drawing, one per stage, so each reads as what it is: where data
// enters is a rounded tab with an icon chip for its kind of data; a file it passes through is a
// sheet with a folded corner (the file, then its line, then "+2 files" when the path passes more
// files on the way, named in its tooltip); the dangerous call is a block tinted by its worst
// issue, with a solid icon square for its kind of call and how many paths reach it unchecked. And
// the numbered mark on a path's line. SVG only, colours and radius from tokens.
// Uses: lucide-react (through visuals/meta), api/hooks-visuals (types), visuals (meta, parts,
// pathsLayout). Used by: visuals/PathsDrawing.
import type { PathEntry, PathMiddle } from '@/api/hooks-visuals'
import { cn } from '@/lib/utils'
import { faint, kindOf, reachOf } from './meta'
import { SEV, type Sev } from './parts'
import { type Box, fit } from './pathsLayout'

const TINT: Record<Sev, string> = {
  critical: 'fill-critical-surface stroke-critical-line',
  medium: 'fill-medium-surface stroke-medium-line',
  info: 'fill-info-surface stroke-info-line',
}

// Width per character, in px, of the drawing's text sizes (for cutting text to fit a box).
const MONO = 8.4 // 14px mono
const MONO_SMALL = 8.1 // 13.5px mono
const SANS = 8.6 // 16px
const SANS_SMALL = 7.3 // 13.5px

const folderOf = (file: string): string => {
  const at = file.lastIndexOf('/')
  return at > 0 ? file.slice(0, at) : '/'
}

export function EntryTab({ box, entry }: { box: Box; entry: PathEntry }) {
  const kind = kindOf(entry.kind)
  const Icon = kind.icon
  const cx = box.x + box.h / 2
  const cy = box.y + box.h / 2
  const textW = box.w - 90
  return (
    <>
      <rect
        x={box.x}
        y={box.y}
        width={box.w}
        height={box.h}
        rx={box.h / 2}
        className="fill-card stroke-line"
      />
      <circle cx={cx} cy={cy} r={23} style={{ fill: faint(kind.color) }} />
      <Icon
        x={cx - 10}
        y={cy - 10}
        width={20}
        height={20}
        style={{ color: kind.color }}
        aria-hidden
      />
      <text x={box.x + 76} y={box.y + 33} className="fill-fg font-mono text-body font-semibold">
        {fit(entry.label, textW, MONO)}
      </text>
      <text x={box.x + 76} y={box.y + 55} className="fill-muted text-cell">
        {fit(`${kind.label} · ${folderOf(entry.file)}`, textW, SANS_SMALL)}
      </text>
    </>
  )
}

export function FileSheet({ box, middle }: { box: Box; middle: PathMiddle }) {
  const { x, y, w, h } = box
  const c = 16
  const sheet = `M${x + 6} ${y}H${x + w - c}L${x + w} ${y + c}V${y + h - 6}a6 6 0 0 1 -6 6H${x + 6}a6 6 0 0 1 -6 -6V${y + 6}a6 6 0 0 1 6 -6Z`
  const lines = middle.lines
  const where = lines.length === 1 ? `line ${lines[0]}` : `lines ${lines.slice(0, 3).join(', ')}`
  const more = middle.others.length
  return (
    <>
      <path d={sheet} className="fill-card stroke-line" />
      <path d={`M${x + w - c} ${y}V${y + c}H${x + w}`} className="fill-raised stroke-line" />
      <text x={x + 18} y={y + 33} className="fill-fg font-mono text-body font-semibold">
        {fit(middle.label, w - 44, MONO)}
      </text>
      <text x={x + 18} y={y + 55} className="fill-muted font-mono text-cell">
        {fit(where, w - (more ? 120 : 36), MONO_SMALL)}
      </text>
      {more > 0 && (
        <g data-more-files>
          <title>{`Also passes through: ${middle.others.join(', ')}`}</title>
          <text
            x={x + w - 16}
            y={y + 55}
            textAnchor="end"
            className="fill-fg text-cell font-medium underline decoration-dotted"
          >
            +{more} file{more === 1 ? '' : 's'}
          </text>
        </g>
      )}
    </>
  )
}

export function ReachBlock({
  box,
  group,
  worst,
  unchecked,
}: {
  box: Box
  group: string
  worst: Sev
  /** Paths that reach this call. */
  unchecked: number
}) {
  const reach = reachOf(group)
  const Icon = reach.icon
  return (
    <>
      <rect
        x={box.x}
        y={box.y}
        width={box.w}
        height={box.h}
        className="fill-card [rx:var(--radius-lg)]"
      />
      <rect
        x={box.x}
        y={box.y}
        width={box.w}
        height={box.h}
        className={cn('[rx:var(--radius-lg)] group-hover:stroke-fg', TINT[worst])}
      />
      <rect
        x={box.x + 14}
        y={box.y + 16}
        width={44}
        height={44}
        className="[rx:var(--radius-lg)]"
        style={{ fill: SEV[worst].color }}
      />
      <Icon
        x={box.x + 26}
        y={box.y + 28}
        width={20}
        height={20}
        className="text-paper"
        aria-hidden
      />
      <text x={box.x + 72} y={box.y + 33} className="fill-fg text-title font-semibold">
        {fit(reach.label, box.w - 84, SANS)}
      </text>
      <text x={box.x + 72} y={box.y + 55} className={cn('fill-current text-body', SEV[worst].text)}>
        {unchecked} unchecked
      </text>
    </>
  )
}

export function PathMark({ x, y, n, sev }: { x: number; y: number; n: number; sev: Sev }) {
  return (
    <>
      <rect
        x={x - 14}
        y={y - 14}
        width={28}
        height={28}
        strokeWidth={3}
        className="stroke-card [rx:var(--radius)]"
        style={{ fill: SEV[sev].color }}
      />
      <text
        x={x}
        y={y + 4.5}
        textAnchor="middle"
        className="pointer-events-none fill-paper text-meta font-bold"
      >
        {n}
      </text>
    </>
  )
}
