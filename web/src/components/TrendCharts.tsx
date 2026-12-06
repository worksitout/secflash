// TrendCharts: the three small charts of the Trends section (Recharts): a 0-100 score line per
// report group, open issues after each report (one line: all of them, or one severity), and uptime
// percent per day. Colours are design tokens only (CSS variables): the text colour for scores and
// all open issues, a severity's own colour for it alone and for a day that was not fully up.
// Uses: recharts (MIT), src/api/types, lib/openTrend. Used by: pages/app/TrendsSection.
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { ChartEmpty } from '@/components/ChartEmpty'
import type { OpenPoint, TrendGroup, ScorePoint } from '@/api/types'
import { openCount, type OpenPick } from '@/lib/openTrend'

const tick = { fill: 'var(--muted)', fontSize: 12, fontFamily: 'var(--font-body)' }
const day = (t: number | string) =>
  new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })

function Tip({
  active,
  payload,
  render,
}: {
  active?: boolean
  payload?: { payload: Record<string, number | string | null> }[]
  render: (p: Record<string, number | string | null>) => React.ReactNode
}) {
  const p = active ? payload?.[0]?.payload : undefined
  if (!p) return null
  return (
    <div className="rounded-md border border-line bg-raised px-3 py-2 text-xs">{render(p)}</div>
  )
}

const PICK_COLOUR: Record<OpenPick, string> = {
  all: 'var(--text)',
  critical: 'var(--critical)',
  medium: 'var(--medium)',
  info: 'var(--info)',
}

export function GroupScoreChart({
  points,
  group,
  label,
}: {
  points: ScorePoint[]
  group: TrendGroup
  label: string
}) {
  const data = points
    .filter((p) => p[group] !== null)
    .map((p) => ({ t: new Date(p.at).getTime(), score: p[group] as number }))
  return (
    <div className="h-40 w-full" role="img" aria-label={`${label} score over time`}>
      {data.length < 2 ? (
        <ChartEmpty>
          {data.length === 0 ? 'No score yet' : 'One report so far. A line needs two.'}
        </ChartEmpty>
      ) : (
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -20 }}>
            <CartesianGrid stroke="var(--line)" vertical={false} />
            <XAxis
              dataKey="t"
              type="number"
              scale="time"
              domain={['dataMin', 'dataMax']}
              tickFormatter={day}
              tick={tick}
              stroke="var(--line)"
              tickMargin={6}
            />
            <YAxis domain={[0, 100]} ticks={[0, 50, 90, 100]} tick={tick} stroke="var(--line)" />
            <ReferenceLine y={90} stroke="var(--ok)" strokeDasharray="4 4" />
            <ReferenceLine y={50} stroke="var(--medium)" strokeDasharray="4 4" />
            <Tooltip
              cursor={{ stroke: 'var(--muted)' }}
              content={
                <Tip
                  render={(p) => (
                    <>
                      <div className="text-muted">{new Date(Number(p.t)).toLocaleString()}</div>
                      <div className="font-medium text-fg">
                        {label} {p.score}
                      </div>
                    </>
                  )}
                />
              }
            />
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
      )}
    </div>
  )
}

/** One line of open issues after each report: all of them, or the one severity picked, in its
 *  colour. The scale runs from 0 to a little over the highest count, marked at 0, half and top. */
export function OpenIssuesChart({ points, pick }: { points: OpenPoint[]; pick: OpenPick }) {
  const data = points.map((p) => ({ t: new Date(p.at).getTime(), open: openCount(p, pick) }))
  // A round top a little over the highest count, so its half is a whole number too.
  const high = Math.max(1, ...data.map((d) => d.open)) * 1.2
  const step = high <= 10 ? 2 : high <= 50 ? 10 : 50
  const top = Math.ceil(high / step) * step
  const colour = PICK_COLOUR[pick]
  const what = pick === 'all' ? 'Open issues' : `Open ${pick} issues`
  return (
    <div className="h-52 w-full" role="img" aria-label={`${what} over time`}>
      {data.length < 2 ? (
        <ChartEmpty>Open issues are counted at each report. A line needs two.</ChartEmpty>
      ) : (
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -20 }}>
            <CartesianGrid stroke="var(--line)" vertical={false} />
            <XAxis
              dataKey="t"
              type="number"
              scale="time"
              domain={['dataMin', 'dataMax']}
              tickFormatter={day}
              tick={tick}
              stroke="var(--line)"
              tickMargin={6}
            />
            <YAxis
              domain={[0, top]}
              ticks={[0, top / 2, top]}
              allowDecimals={false}
              tick={tick}
              stroke="var(--line)"
            />
            <Tooltip
              cursor={{ stroke: 'var(--muted)' }}
              content={
                <Tip
                  render={(p) => (
                    <>
                      <div className="text-muted">{new Date(Number(p.t)).toLocaleString()}</div>
                      <div className="font-medium text-fg">
                        {p.open} {pick === 'all' ? 'open' : `${pick} open`}
                      </div>
                    </>
                  )}
                />
              }
            />
            <Line
              type="monotone"
              dataKey="open"
              stroke={colour}
              strokeWidth={2.5}
              dot={{ r: 4, fill: colour, stroke: colour }}
              activeDot={{ r: 5 }}
              isAnimationActive={false}
            />
          </LineChart>
        </ResponsiveContainer>
      )}
    </div>
  )
}

/** Fully up (99.9%+) is ok, 99%+ orange, under that red: the same bands as the Uptime tile. */
function dayColour(percent: number): string {
  if (percent >= 99.9) return 'var(--ok)'
  return percent >= 99 ? 'var(--medium)' : 'var(--critical)'
}

export function UptimeChart({ days }: { days: { date: string; percent: number | null }[] }) {
  const data = days
    .filter((d) => d.percent !== null)
    .map((d) => ({ date: d.date, percent: d.percent as number }))
  const low = Math.min(100, ...data.map((d) => d.percent))
  const floor = low >= 99 ? 99 : low >= 90 ? 90 : 0
  return (
    <div className="h-40 w-full" role="img" aria-label="Uptime per day">
      {data.length === 0 ? (
        <ChartEmpty>No uptime data yet</ChartEmpty>
      ) : (
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
            <CartesianGrid stroke="var(--line)" vertical={false} />
            <XAxis
              dataKey="date"
              tickFormatter={day}
              tick={tick}
              stroke="var(--line)"
              tickMargin={6}
              minTickGap={24}
            />
            <YAxis
              domain={[floor, 100]}
              tick={tick}
              stroke="var(--line)"
              tickFormatter={(v) => `${v}%`}
            />
            <Tooltip
              cursor={{ fill: 'var(--hover)' }}
              content={
                <Tip
                  render={(p) => (
                    <>
                      <div className="text-muted">{day(String(p.date))}</div>
                      <div className="font-medium text-fg">{p.percent}% up</div>
                    </>
                  )}
                />
              }
            />
            <Bar dataKey="percent" isAnimationActive={false}>
              {data.map((d) => (
                <Cell key={d.date} fill={dayColour(d.percent)} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </div>
  )
}
