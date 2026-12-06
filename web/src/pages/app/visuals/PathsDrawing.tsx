// One Data paths drawing: three stages (Enters, Passes through, Reaches) as columns or rows
// (pathsLayout), a shape per stage (PathShapes), curved lines in the issue's severity colour over a
// card-coloured underlay so crossings read as over and under, the worst drawn last, and a numbered
// mark on each line near the dangerous call (the number of its issue in the "what to fix" list).
// Hovering or focusing a line lights it and its boxes and shows its issue and
// "file:line → file:line"; a box lights its lines. A click on a box or line focuses on it (every
// path that doesn't go through it dims) and a click on the background clears that. A click on a
// mark, a line or a Reaches block also asks its card to show that issue in what to fix (onShow).
// Every box, line and mark is a button: Tab goes Enters, the lines, Passes through, Reaches, then
// the marks; Enter does what a click does.
// Uses: api/hooks-visuals (types), visuals (pathsLayout, PathShapes, meta, parts).
// Used by: visuals/PathGroup.
import { type KeyboardEvent, type MouseEvent, useMemo, useState } from 'react'
import type { DataPathsData, PathEdge } from '@/api/hooks-visuals'
import { cn } from '@/lib/utils'
import { worstOf } from './meta'
import { RANK, SEV, Tip, tipAt, type TipState } from './parts'
import { EntryTab, FileSheet, PathMark, ReachBlock } from './PathShapes'
import { type Box, layoutPaths, type Orient, type Stage } from './pathsLayout'

export type PathPick = { kind: 'edge' | 'node'; id: string }

const TITLE: Record<Stage, string> = {
  entry: 'Enters',
  middle: 'Passes through',
  sink: 'Reaches',
}

/** The paths a pick goes through: the line itself, or every line through the box. */
export function pickedEdges(edges: PathEdge[], pick: PathPick | null): PathEdge[] {
  if (!pick) return edges
  return pick.kind === 'edge'
    ? edges.filter((e) => e.id === pick.id)
    : edges.filter((e) => e.entry === pick.id || e.middle === pick.id || e.sink === pick.id)
}

/** What a pick or hover lights: its lines and their boxes. Null: everything. */
export function lit(
  data: DataPathsData,
  pick: PathPick | null,
): { edges: Set<string>; nodes: Set<string> } | null {
  if (!pick) return null
  const edges = pickedEdges(data.edges, pick)
  return {
    edges: new Set(edges.map((e) => e.id)),
    nodes: new Set(edges.flatMap((e) => [e.entry, e.middle, e.sink])),
  }
}

const onKey = (go: (from: Element) => void) => (e: KeyboardEvent) => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault()
    e.stopPropagation()
    go(e.currentTarget)
  }
}

export function PathsDrawing({
  data,
  orient,
  width,
  numbers,
  picked,
  onPick,
  onClear,
  onShow,
  natural = false,
  label = 'Data paths',
}: {
  data: DataPathsData
  orient: Orient
  width: number
  /** The number of each issue in the "what to fix" list. */
  numbers: Map<number, number>
  picked: PathPick | null
  onPick: (pick: PathPick) => void
  onClear: () => void
  /** Show an issue in the card's what to fix; `from` gets the focus back when it closes. */
  onShow: (findingId: number, from: Element) => void
  /** Drawn at its own size in px (on the canvas), not stretched to the card. */
  natural?: boolean
  label?: string
}) {
  const layout = useMemo(() => layoutPaths(data, orient, width), [data, orient, width])
  const [hover, setHover] = useState<PathPick | null>(null)
  const [tip, setTip] = useState<TipState | null>(null)
  const on = lit(data, hover ?? picked)
  const edgeOf = useMemo(() => new Map(data.edges.map((e) => [e.id, e])), [data.edges])
  const entryOf = useMemo(() => new Map(data.entries.map((n) => [n.id, n])), [data.entries])
  const middleOf = useMemo(() => new Map(data.middles.map((n) => [n.id, n])), [data.middles])
  const sinkOf = useMemo(() => new Map(data.sinks.map((n) => [n.id, n])), [data.sinks])
  const linesOf = (node: string) =>
    data.edges.filter((e) => e.entry === node || e.middle === node || e.sink === node)
  // Lower severities first, so the worst lines are drawn over them.
  const sev = (id: string) => RANK[(edgeOf.get(id) as PathEdge).severity]
  const links = [...layout.links].sort((a, b) => sev(a.edge) - sev(b.edge))
  const edgeTip = (e: PathEdge) => [e.title, `${e.start} → ${e.end}`]
  const leave = () => {
    setHover(null)
    setTip(null)
  }
  const atPointer = (lines: string[]) => (ev: MouseEvent) =>
    setTip({ x: ev.clientX, y: ev.clientY, lines })

  const node = (box: Box) => {
    const lines = linesOf(box.id)
    const issues = new Set(lines.map((e) => e.finding_id)).size
    const dim = on !== null && !on.nodes.has(box.id)
    const entry = entryOf.get(box.id)
    const middle = middleOf.get(box.id)
    const sink = sinkOf.get(box.id)
    const pick = (from: Element) => {
      onPick({ kind: 'node', id: box.id })
      // A Reaches block opens what to fix at its worst issue (the paths come worst first).
      if (sink && lines.length) onShow(lines[0].finding_id, from)
    }
    const name = entry ? `${entry.file}:${entry.line}` : (middle?.file ?? sink?.label ?? box.id)
    return (
      <g
        key={box.id}
        role="button"
        tabIndex={0}
        data-path-node={box.id}
        aria-label={`${TITLE[box.stage]}: ${name}, ${issues} issue${issues === 1 ? '' : 's'}`}
        aria-pressed={picked?.kind === 'node' && picked.id === box.id}
        onClick={(e) => {
          e.stopPropagation()
          pick(e.currentTarget)
        }}
        onKeyDown={onKey(pick)}
        onMouseEnter={() => setHover({ kind: 'node', id: box.id })}
        onMouseLeave={leave}
        onFocus={() => setHover({ kind: 'node', id: box.id })}
        onBlur={leave}
        className={cn(
          'group cursor-pointer outline-none transition-opacity [&:focus-visible>:first-child]:stroke-focus [&:focus-visible>:first-child]:[stroke-width:2]',
          dim && 'opacity-30',
        )}
        style={{ filter: 'var(--viz-node-shadow)' }}
      >
        {entry && <EntryTab box={box} entry={entry} />}
        {middle && <FileSheet box={box} middle={middle} />}
        {sink && (
          <ReachBlock
            box={box}
            group={sink.group}
            worst={worstOf(lines)}
            unchecked={lines.length}
          />
        )}
      </g>
    )
  }

  const boxes = [...layout.boxes.values()]
  const stage = (s: Stage) => boxes.filter((b) => b.stage === s).map(node)
  return (
    <>
      <svg
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        role="group"
        aria-label={label}
        className={cn('block overflow-visible', !natural && 'h-auto w-full')}
        width={natural ? layout.width : undefined}
        height={natural ? layout.height : undefined}
      >
        <rect
          data-paths-background
          x={-20}
          y={-20}
          width={layout.width + 40}
          height={layout.height + 40}
          className="fill-transparent"
          onClick={onClear}
        />
        {layout.titles.map((t) => (
          <text
            key={t.stage}
            x={t.x}
            y={t.y}
            className="pointer-events-none fill-muted text-meta font-semibold tracking-wider uppercase"
          >
            {TITLE[t.stage]}
          </text>
        ))}
        <g aria-hidden className="pointer-events-none fill-none">
          {links.map((l) => (
            <path key={`u${l.edge}${l.part}`} d={l.d} strokeWidth={8} className="stroke-card" />
          ))}
          {links.map((l) => {
            const e = edgeOf.get(l.edge) as PathEdge
            const dim = on !== null && !on.edges.has(l.edge)
            return (
              <path
                key={`s${l.edge}${l.part}`}
                data-path-line={l.edge}
                data-dimmed={dim || undefined}
                d={l.d}
                strokeWidth={on?.edges.has(l.edge) && on.edges.size === 1 ? 4 : 3}
                strokeLinecap="round"
                className={cn('transition-opacity', dim && 'opacity-15')}
                style={{ stroke: SEV[e.severity].color }}
              />
            )
          })}
        </g>
        {stage('entry')}
        <g className="fill-none">
          {layout.links.map((l) => {
            const e = edgeOf.get(l.edge) as PathEdge
            const first = l.part === 'a'
            const pick = (from: Element) => {
              onPick({ kind: 'edge', id: e.id })
              onShow(e.finding_id, from)
            }
            return (
              <path
                key={`h${l.edge}${l.part}`}
                d={l.d}
                strokeWidth={18}
                className="cursor-pointer stroke-transparent outline-none [&:focus-visible]:stroke-[var(--active-hover)]"
                role={first ? 'button' : undefined}
                tabIndex={first ? 0 : undefined}
                aria-hidden={first ? undefined : true}
                aria-label={first ? `${e.title}: ${e.start} → ${e.end}` : undefined}
                aria-pressed={first ? picked?.kind === 'edge' && picked.id === e.id : undefined}
                onClick={(ev) => {
                  ev.stopPropagation()
                  pick(ev.currentTarget)
                }}
                onKeyDown={first ? onKey(pick) : undefined}
                onMouseEnter={() => setHover({ kind: 'edge', id: e.id })}
                onMouseMove={atPointer(edgeTip(e))}
                onMouseLeave={leave}
                onFocus={(ev) => {
                  setHover({ kind: 'edge', id: e.id })
                  setTip(tipAt(ev.currentTarget, edgeTip(e)))
                }}
                onBlur={leave}
              />
            )
          })}
        </g>
        {stage('middle')}
        {stage('sink')}
        {data.edges.map((e) => {
          const at = layout.marks.get(e.id)
          const n = numbers.get(e.finding_id)
          if (!at || n === undefined) return null
          const dim = on !== null && !on.edges.has(e.id)
          const open = (from: Element) => onShow(e.finding_id, from)
          const lines = [`${n}. ${e.title}`, e.end]
          return (
            <g
              key={`m${e.id}`}
              role="button"
              tabIndex={0}
              data-path-mark={n}
              aria-label={`Issue ${n}: ${e.title}`}
              onClick={(ev) => {
                ev.stopPropagation()
                open(ev.currentTarget)
              }}
              onKeyDown={onKey(open)}
              onMouseMove={atPointer(lines)}
              onMouseLeave={() => setTip(null)}
              onFocus={(ev) => setTip(tipAt(ev.currentTarget, lines))}
              onBlur={() => setTip(null)}
              className={cn(
                'cursor-pointer outline-none transition-opacity hover:[&>rect]:stroke-fg [&:focus-visible>rect]:stroke-focus',
                dim && 'opacity-20',
              )}
            >
              <PathMark x={at.x} y={at.y} n={n} sev={e.severity} />
            </g>
          )
        })}
      </svg>
      <Tip tip={tip} />
    </>
  )
}
