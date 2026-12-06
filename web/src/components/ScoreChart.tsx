// ScoreChart: a line chart of a 0-100 score over time (Recharts), with the 90 and 50 score lines.
// Colours come from the design tokens (CSS variables), nothing hardcoded.
// Uses: recharts (MIT), src/api/types. Used by: Speed page.
import {
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { SpeedRunPoint } from '@/api/types'

interface Point {
  t: number
  score: number
}

export function chartPoints(history: SpeedRunPoint[]): Point[] {
  return history
    .filter((r) => r.score !== null)
    .map((r) => ({ t: new Date(r.at).getTime(), score: r.score as number }))
}

const tick = { fill: 'var(--muted)', fontSize: 12, fontFamily: 'var(--font-body)' }
const day = (t: number) =>
  new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })

function Tip({ active, payload }: { active?: boolean; payload?: { payload: Point }[] }) {
  const p = active ? payload?.[0]?.payload : undefined
  if (!p) return null
  return (
    <div className="rounded-md border border-line bg-raised px-3 py-2 text-xs">
      <div className="text-muted">{new Date(p.t).toLocaleString()}</div>
      <div className="font-medium text-fg">Score {p.score}</div>
    </div>
  )
}

export function ScoreChart({ history }: { history: SpeedRunPoint[] }) {
  const data = chartPoints(history)
  return (
    <div className="h-56 w-full" role="img" aria-label="Speed score over time">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 16, bottom: 0, left: -16 }}>
          <CartesianGrid stroke="var(--line)" vertical={false} />
          <XAxis
            dataKey="t"
            type="number"
            scale="time"
            domain={['dataMin', 'dataMax']}
            tickFormatter={day}
            tick={tick}
            stroke="var(--line)"
            tickMargin={8}
          />
          <YAxis domain={[0, 100]} ticks={[0, 50, 90, 100]} tick={tick} stroke="var(--line)" />
          <ReferenceLine y={90} stroke="var(--ok)" strokeDasharray="4 4" />
          <ReferenceLine y={50} stroke="var(--medium)" strokeDasharray="4 4" />
          <Tooltip content={<Tip />} cursor={{ stroke: 'var(--muted)' }} />
          <Line
            type="monotone"
            dataKey="score"
            stroke="var(--text)"
            strokeWidth={2}
            dot={{ r: 3, fill: 'var(--text)', stroke: 'var(--text)' }}
            activeDot={{ r: 5 }}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  )
}
