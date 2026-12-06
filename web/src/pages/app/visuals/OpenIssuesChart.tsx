// Open issues over time: one stacked bar per report in the time frame (Critical at the bottom,
// then Medium and Info, in the severity colours with a 2px surface gap, small rounded tops on a
// soft track), one axis with hairline grid lines, a tooltip per segment and the same numbers as a
// table. The frame is a drop-down (Last 30 days, Last 90 days, Last year, All time, Custom) with a
// from and a to date beside it that show the frame and can be changed, which turns the drop-down
// to Custom. Plain SVG, 1240 wide. The counts are the ones each report kept when it closed
// (GET /api/apps/:id/visuals/open-issues).
// Uses: api/hooks-visuals (useOpenIssuePoints), ui (select, input, button), visuals/parts,
// QueryError, skeletons, lib/utils. Used by: visuals/VisualsPage.
import { ChartColumn, Table2 } from 'lucide-react'
import { useState } from 'react'
import { type OpenIssuePoints, useOpenIssuePoints } from '@/api/hooks-visuals'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { cn, dateOnly } from '@/lib/utils'
import {
  Nothing,
  SEV,
  SEVERITIES,
  SeverityLegend,
  Tip,
  tipAt,
  type TipState,
  VisualCard,
} from './parts'

type Point = OpenIssuePoints['points'][number]
export type Frame = '30' | '90' | '365' | 'all' | 'custom'

export const FRAMES: [Frame, string][] = [
  ['30', 'Last 30 days'],
  ['90', 'Last 90 days'],
  ['365', 'Last year'],
  ['all', 'All time'],
  ['custom', 'Custom'],
]

const W = 1240
const H = 360
const LEFT = 44
const TOP = 16
const BOTTOM = 40
const GAP = 2

const day = (iso: string) =>
  new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
/** A yyyy-mm-dd day in the app's date style. */
const shown = (d: string) => dateOnly(`${d}T12:00:00`)

/** A round step for the axis: 1, 2 or 5 times a power of ten, about four lines in all. */
export function axisStep(max: number): number {
  if (max <= 4) return 1
  const raw = max / 4
  const p = 10 ** Math.floor(Math.log10(raw))
  return [1, 2, 5, 10].map((m) => m * p).find((s) => s >= raw) as number
}

/** A rectangle with only its top corners rounded. */
function topRounded(x: number, y: number, w: number, h: number, r: number): string {
  const k = Math.min(r, h, w / 2)
  return `M${x} ${y + h}V${y + k}Q${x} ${y} ${x + k} ${y}H${x + w - k}Q${x + w} ${y} ${x + w} ${y + k}V${y + h}Z`
}

/** Today as yyyy-mm-dd. */
const today = (): string => new Date().toISOString().slice(0, 10)

/** The days a preset frame covers, ending on `end` (today). */
export function frameDays(frame: Frame, end = today()): { from: string; to: string } {
  const back = { '30': 30, '90': 90, '365': 365 }[frame as '30' | '90' | '365'] ?? 90
  const from = new Date(new Date(`${end}T12:00:00Z`).getTime() - back * 86_400_000)
  return { from: from.toISOString().slice(0, 10), to: end }
}

export function OpenIssuesChart({ appId }: { appId: number }) {
  const [frame, setFrame] = useState<Frame>('90')
  const [range, setRange] = useState(() => frameDays('90'))
  const [table, setTable] = useState(false)
  const [tip, setTip] = useState<TipState | null>(null)
  const all = frame === 'all'
  const query = useOpenIssuePoints(appId, all ? null : range.from, all ? null : range.to)
  if (query.isLoading) return <CardSkeleton lines={6} />
  if (!query.data) return <QueryError query={query} what="the open issues" />
  const data = query.data
  const from = all && data.first_at ? data.first_at.slice(0, 10) : range.from
  const to = all ? today() : range.to
  const pickFrame = (f: string) => {
    const next = f as Frame
    setFrame(next)
    if (next !== 'all' && next !== 'custom') setRange(frameDays(next))
  }
  const pickDay = (side: 'from' | 'to', value: string) => {
    if (!value) return
    setRange({ from, to, [side]: value })
    setFrame('custom')
  }
  const controls = (
    <>
      <Select
        aria-label="Time frame"
        value={frame}
        onValueChange={pickFrame}
        options={FRAMES.map(([value, label]) => ({ value, label }))}
        className="w-40"
      />
      <Input
        type="date"
        aria-label="From"
        value={from}
        max={to}
        onChange={(e) => pickDay('from', e.target.value)}
        className="w-40"
      />
      <span className="text-body text-muted">to</span>
      <Input
        type="date"
        aria-label="To"
        value={to}
        min={from}
        max={today()}
        onChange={(e) => pickDay('to', e.target.value)}
        className="w-40"
      />
      {data.points.length > 0 && (
        <Button size="sm" variant="secondary" aria-pressed={table} onClick={() => setTable(!table)}>
          {table ? <ChartColumn /> : <Table2 />}
          {table ? 'Show as chart' : 'Show as table'}
        </Button>
      )}
    </>
  )
  const footer = data.first_at && (
    <>
      <SeverityLegend />
      <span>
        {data.total} report{data.total === 1 ? '' : 's'} between {shown(from)} and {shown(to)}
        {data.points.length < data.total ? `, the newest ${data.points.length} shown` : ''}
      </span>
    </>
  )
  return (
    <VisualCard title="Open issues over time" controls={controls} footer={footer}>
      {!data.first_at ? (
        <Nothing>No report has counted its open issues yet</Nothing>
      ) : data.points.length === 0 ? (
        <Nothing>No report in this time frame</Nothing>
      ) : table ? (
        <CountsTable points={data.points} />
      ) : (
        <Bars points={data.points} from={from} to={to} onTip={setTip} />
      )}
      <Tip tip={tip} />
    </VisualCard>
  )
}

function Bars({
  points,
  from,
  to,
  onTip,
}: {
  points: Point[]
  from: string
  to: string
  onTip: (t: TipState | null) => void
}) {
  const total = (p: Point) => p.critical + p.medium + p.info
  const most = Math.max(1, ...points.map(total))
  const step = axisStep(most)
  const top = Math.max(step, Math.ceil(most / step) * step)
  const plot = H - TOP - BOTTOM
  const k = plot / top
  const base = TOP + plot
  const slot = (W - LEFT - 16) / points.length
  const bar = Math.max(3, Math.min(34, slot * 0.5))
  const ticks = Array.from({ length: top / step + 1 }, (_, i) => i * step)
  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      role="img"
      aria-label="Open issues per report, by severity"
      className="block h-auto w-full"
    >
      {ticks.map((v) => (
        <g key={v}>
          <line x1={LEFT} x2={W} y1={base - v * k} y2={base - v * k} className="stroke-line" />
          <text x={0} y={base - v * k + 4} className="fill-muted text-meta tabular-nums">
            {v}
          </text>
        </g>
      ))}
      {points.map((p, i) => {
        const x = LEFT + 16 + i * slot + (slot - bar) / 2
        let y = base
        const parts = SEVERITIES.filter((s) => p[s] > 0)
        return (
          <g key={p.scan_id}>
            <path d={topRounded(x, TOP, bar, plot, 5)} className="fill-raised opacity-60" />
            {parts.map((s, j) => {
              const h = p[s] * k
              y -= h
              const lines = [`${day(p.at)}: ${p[s]} ${SEV[s].label}`, `${total(p)} open in all`]
              // The 2px surface gap sits under every segment but the lowest.
              const tall = Math.max(0, h - (j > 0 ? GAP : 0))
              return (
                <path
                  key={s}
                  data-bar={`${p.scan_id}-${s}`}
                  d={
                    j === parts.length - 1
                      ? topRounded(x, y, bar, tall, 5)
                      : `M${x} ${y}H${x + bar}V${y + tall}H${x}Z`
                  }
                  tabIndex={0}
                  role="img"
                  aria-label={lines[0]}
                  style={{ fill: SEV[s].color }}
                  className="outline-none focus-visible:opacity-80"
                  onMouseMove={(e) => onTip({ x: e.clientX, y: e.clientY, lines })}
                  onMouseLeave={() => onTip(null)}
                  onFocus={(e) => onTip(tipAt(e.currentTarget, lines))}
                  onBlur={() => onTip(null)}
                />
              )
            })}
          </g>
        )
      })}
      <text x={LEFT + 16} y={base + 28} className="fill-muted text-meta">
        {shown(from)}
      </text>
      <text x={W - 4} y={base + 28} textAnchor="end" className="fill-muted text-meta">
        {shown(to)}
      </text>
    </svg>
  )
}

function CountsTable({ points }: { points: Point[] }) {
  return (
    <table className="w-full text-left text-sm">
      <thead className="text-xs text-muted">
        <tr>
          <th className="pb-2 font-medium">Report</th>
          {SEVERITIES.map((s) => (
            <th key={s} className="pb-2 font-medium">
              {SEV[s].label}
            </th>
          ))}
          <th className="pb-2 font-medium">Open in all</th>
        </tr>
      </thead>
      <tbody>
        {[...points].reverse().map((p) => (
          <tr key={p.scan_id} className="border-t border-line">
            <td className="py-2.5">{new Date(p.at).toLocaleString()}</td>
            {SEVERITIES.map((s) => (
              <td key={s} className={cn('py-2.5 tabular-nums', p[s] > 0 && SEV[s].text)}>
                {p[s]}
              </td>
            ))}
            <td className="py-2.5 tabular-nums">{p.critical + p.medium + p.info}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
