// TimelineChart: the chart inside "What happened, and when". The app's overall score after each
// report as a line with a dot per report (0, 50 and 100 marked, dates along the bottom, "Score N" at
// the last dot), and one kind of event as upright lines on their day, each labelled: deploys solid
// ("Deploy"; a push is dashed, "Push"), issues dashed ("4 opened · 9 fixed"), changes dashed (what
// changed, or "3 changes"). Labels sit in two rows above the plot and never touch; one that fits
// nowhere is left out and its line still says what it is on hover and to a screen reader.
// Drawn in plain SVG on a fixed grid that scales with the card; the lines and dots are HTML buttons
// and links laid over it, so they take the keyboard and the focus ring like any other control.
// Uses: react-router, lib/utils, TimelineDetail (paths, words, Picked), timelineData,
// timelineWords. Used by: AppTimeline.
import { type CSSProperties, useMemo } from 'react'
import { Link } from 'react-router'
import type { Timeline } from '@/api/hooks-timeline'
import { cn, dateTime } from '@/lib/utils'
import { changesPath, changeWords, type Picked, reportPath } from './TimelineDetail'
import {
  byDay,
  dayAfter,
  dayWords,
  labelWidth,
  placeLabels,
  rangeOf,
  ticks,
  xOf,
} from './timelineData'
import { changeLabel, deployLabel, type EventKind, issueLabel } from './timelineWords'

// The grid, in px at full width: label rows on top, the plot, the dates.
const W = 980
const L = 36
const R = 970
const ROWS = [14, 30]
const T = 46
const B = 214
const DATE_Y = 236
const H = 246

const px = (pct: number) => L + ((R - L) * pct) / 100
const yOf = (score: number) => B - ((B - T) * score) / 100
const pctX = (x: number) => `${(x / W) * 100}%`
const pctY = (y: number) => `${(y / H) * 100}%`
const HALO = {
  paintOrder: 'stroke',
  stroke: 'var(--card)',
  strokeWidth: 4,
  strokeLinejoin: 'round',
} as const

interface EventLine {
  key: string
  x: number
  label: string
  /** The full words, for the title and screen readers. */
  name: string
  dashed: boolean
  colour: string
  pick?: Picked
  to?: string
  picked: boolean
}

const sameItems = (p: Picked | null, type: Picked['type'], first: unknown) =>
  p !== null && p.type === type && 'items' in p && p.items[0] === first

function eventLines(
  t: Timeline,
  kind: EventKind,
  appId: number,
  picked: Picked | null,
): EventLine[] {
  const range = rangeOf(t)
  if (kind === 'deploys')
    return byDay(t.deploys, range).map((g) => {
      const one = g.items.length === 1 ? g.items[0] : null
      const label = deployLabel(g.items)
      return {
        key: g.day,
        x: px(g.x),
        label,
        name: one ? `${dateTime(one.at)} · ${label}` : `${dayWords(g.items[0].at)} · ${label}`,
        dashed: g.items.every((d) => d.kind === 'push'),
        colour: 'var(--text)',
        pick: one ? { type: 'deploy', deploy: one } : { type: 'deploys', items: g.items },
        picked: one
          ? picked?.type === 'deploy' && picked.deploy.scan_id === one.scan_id
          : sameItems(picked, 'deploys', g.items[0]),
      }
    })
  if (kind === 'issues')
    return byDay(t.issues, range).map((g) => {
      const label = issueLabel(g.items)
      return {
        key: g.day,
        x: px(g.x),
        label,
        name: `${dayWords(g.items[0].at)} · ${label.replace(' · ', ', ')}`,
        dashed: true,
        colour: g.items.some((i) => i.kind === 'opened') ? 'var(--critical)' : 'var(--ok)',
        pick: { type: 'issues', items: g.items },
        picked: sameItems(picked, 'issues', g.items[0]),
      }
    })
  return byDay(t.changes, range).map((g) => {
    const one = g.items.length === 1 ? g.items[0] : null
    return {
      key: g.day,
      x: px(g.x),
      label: changeLabel(g.items),
      name: one
        ? `${dateTime(one.at)} · ${changeWords(one)}`
        : `${dayWords(g.items[0].at)} · ${g.items.length} changes seen`,
      dashed: true,
      colour: 'var(--medium)',
      ...(one
        ? { to: changesPath(appId) }
        : { pick: { type: 'changes', items: g.items } as Picked }),
      picked: !one && sameItems(picked, 'changes', g.items[0]),
    }
  })
}

/** A line's hit area (and its label's): a button that shows more under the chart, or a link. */
function Hit({
  line,
  onPick,
  className,
  style,
  hidden,
}: {
  line: EventLine
  onPick: (p: Picked | null) => void
  className: string
  style: CSSProperties
  hidden?: boolean
}) {
  const a11y = hidden
    ? ({ 'aria-hidden': true, tabIndex: -1 } as const)
    : { 'aria-label': line.name, title: line.name }
  const look = cn(
    'absolute cursor-pointer rounded-sm hover:bg-chip-hover',
    line.picked && 'bg-chip-hover',
    className,
  )
  if (line.to) return <Link to={line.to} className={look} style={style} {...a11y} />
  return (
    <button
      type="button"
      aria-pressed={hidden ? undefined : line.picked}
      onClick={() => onPick(line.picked ? null : (line.pick ?? null))}
      className={look}
      style={style}
      {...a11y}
    />
  )
}

export function TimelineChart({
  t,
  kind,
  appId,
  picked,
  onPick,
}: {
  t: Timeline
  kind: EventKind
  appId: number
  picked: Picked | null
  onPick: (p: Picked | null) => void
}) {
  const range = useMemo(() => rangeOf(t), [t])
  const lines = useMemo(() => eventLines(t, kind, appId, picked), [t, kind, appId, picked])
  const labels = placeLabels(
    lines.map((l) => ({ x: l.x, text: l.label })),
    R,
  )
  const labelOf = new Map(labels.map((p) => [p.index, p]))

  const inside = t.scores.filter((p) => Date.parse(p.at) >= range.since)
  const earlier = t.scores.filter((p) => Date.parse(p.at) < range.since).pop()
  const points = inside.map((p) => ({ p, x: px(xOf(p.at, range)), y: yOf(p.overall) }))
  const path = [
    ...(earlier && points.length ? [`${L},${yOf(earlier.overall)}`] : []),
    ...points.map(({ x, y }) => `${x},${y}`),
  ].join(' ')
  const last = points[points.length - 1]
  const scoreText = last && `Score ${last.p.overall}`
  // "Score N" sits above the last dot, on its left; below it when above would reach the labels.
  const scoreAt = last && {
    x: last.x - 6 - labelWidth(scoreText) < L ? last.x + 6 : last.x - 6,
    anchor: (last.x - 6 - labelWidth(scoreText) < L ? 'start' : 'end') as 'start' | 'end',
    y: last.y - 10 - 13 < ROWS[1] + 4 ? last.y + 20 : last.y - 10,
  }
  const note =
    points.length === 0
      ? `No reports in the last ${t.days} days`
      : t.scores.length === 1
        ? 'One report so far. The line starts with the second.'
        : null
  const shade = picked?.type === 'deploy' ? dayAfter(picked.deploy, range) : null
  const hitWidth = Math.min(20, Math.max(10, (R - L) / t.days))

  return (
    <div className="relative">
      <svg
        aria-hidden
        viewBox={`0 0 ${W} ${H}`}
        className="block h-auto w-full overflow-visible font-sans"
      >
        {shade && (
          <rect
            data-day-after
            x={px(shade.x)}
            y={T - 6}
            width={Math.max(2, ((R - L) * shade.width) / 100)}
            height={B - T + 6}
            fill="var(--chip-hover)"
          />
        )}
        {[0, 50, 100].map((v) => (
          <g key={v}>
            <line x1={L} x2={R} y1={yOf(v)} y2={yOf(v)} stroke="var(--line)" />
            <text
              x={L - 8}
              y={yOf(v) + 4}
              textAnchor="end"
              fontSize={11}
              fill="var(--muted)"
              className="font-mono"
            >
              {v}
            </text>
          </g>
        ))}
        {ticks(range, t.days).map((tick, i, all) => (
          <text
            key={tick.x}
            x={px(tick.x)}
            y={DATE_Y}
            fontSize={12}
            fill="var(--muted)"
            className="font-mono"
            textAnchor={i === 0 ? 'start' : i === all.length - 1 ? 'end' : 'middle'}
          >
            {tick.label}
          </text>
        ))}
        {lines.map((line, i) => {
          const at = labelOf.get(i)
          return (
            <line
              key={line.key}
              data-event-line
              x1={line.x}
              x2={line.x}
              y1={at ? ROWS[at.row] - 11 : T - 6}
              y2={B}
              stroke={line.colour}
              strokeWidth={line.picked ? 2.5 : 1.5}
              strokeDasharray={line.dashed ? '4 4' : undefined}
            />
          )
        })}
        {path && (
          <polyline
            points={path}
            fill="none"
            stroke="var(--accent)"
            strokeWidth={2.5}
            strokeLinejoin="round"
          />
        )}
        {points.map(({ p, x, y }) => (
          <circle key={p.scan_id} cx={x} cy={y} r={4} fill="var(--accent)" />
        ))}
        {labels.map((at) => (
          <text
            key={lines[at.index].key}
            x={at.anchor === 'start' ? at.from : at.to}
            y={ROWS[at.row]}
            textAnchor={at.anchor}
            fontSize={12}
            fontWeight={600}
            fill="var(--text)"
            style={HALO}
          >
            {lines[at.index].label}
          </text>
        ))}
        {scoreAt && (
          <text
            x={scoreAt.x}
            y={scoreAt.y}
            textAnchor={scoreAt.anchor}
            fontSize={13}
            fontWeight={700}
            fill="var(--text)"
            style={HALO}
          >
            {scoreText}
          </text>
        )}
        {note && (
          <text x={L + 12} y={B - 12} fontSize={13} fill="var(--muted)" style={HALO}>
            {note}
          </text>
        )}
      </svg>
      {lines.map((line, i) => {
        const at = labelOf.get(i)
        return (
          <span key={line.key}>
            <Hit
              line={line}
              onPick={onPick}
              className="top-0 -translate-x-1/2"
              style={{ left: pctX(line.x), width: pctX(hitWidth), height: pctY(B) }}
            />
            {at && (
              <Hit
                line={line}
                onPick={onPick}
                hidden
                className="-translate-y-full"
                style={{
                  left: pctX(at.from - 2),
                  top: pctY(ROWS[at.row] + 4),
                  width: pctX(at.to - at.from + 4),
                  height: pctY(16),
                }}
              />
            )}
          </span>
        )
      })}
      {points.map(({ p, x, y }) => (
        <Link
          key={p.scan_id}
          to={reportPath(p.scan_id)}
          title={`${dateTime(p.at)} · Score ${p.overall}`}
          aria-label={`${dateTime(p.at)} · Score ${p.overall}`}
          style={{ left: pctX(x), top: pctY(y) }}
          className="absolute z-10 size-3.5 -translate-x-1/2 -translate-y-1/2 rounded-full"
        />
      ))}
    </div>
  )
}
