// Monitoring's charts (Recharts), one chart in one card with a plain title. Follows the dataviz
// rules: severity charts use the severity tokens, every other series the validated --chart-* order,
// so a series keeps its colour when a filter removes the others. Bars are at most 24px with a 4px
// top on the stack and a 2px surface gap; lines are 2px; grids are solid hairlines; one axis only.
// Two or more series get a legend, and a table of the numbers sits under every chart.
// With nothing to plot a card says so and draws no axes, and a single point becomes a sentence
// instead of a chart. Colours are tokens only, nothing hardcoded.
// Uses: recharts (MIT), ui/card, lib/monitorCharts, lib/utils. Used by: the Monitoring pages.
import type { ReactNode } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  LabelList,
  Line,
  LineChart,
  Rectangle,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { type ChartPoint, activePoints } from '@/lib/monitorCharts'
import { cn } from '@/lib/utils'

export interface Series {
  key: string
  label: string
  color: string
}

export const SEVERITY_SERIES: Series[] = [
  { key: 'critical', label: 'Critical', color: 'var(--critical)' },
  { key: 'medium', label: 'Medium', color: 'var(--medium)' },
  { key: 'info', label: 'Info', color: 'var(--info)' },
]

const tick = { fill: 'var(--muted)', fontSize: 12, fontFamily: 'var(--font-body)' }
const grid = { stroke: 'var(--line)', vertical: false }
const margin = { top: 8, right: 8, bottom: 0, left: -16 }

/** One card, its plain title, and whatever goes inside. */
export function ChartCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardBody>{children}</CardBody>
    </Card>
  )
}

export function ChartNote({ children }: { children: ReactNode }) {
  return <p className="text-sm text-muted">{children}</p>
}

function Legend({ series }: { series: Series[] }) {
  if (series.length < 2) return null
  return (
    <ul className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
      {series.map((s) => (
        <li key={s.key} className="inline-flex items-center gap-1.5">
          <span aria-hidden className="size-2.5 rounded-sm" style={{ background: s.color }} />
          {s.label}
        </li>
      ))}
    </ul>
  )
}

/** The numbers behind a chart, for anyone who can't or won't read the marks. */
function ChartTable({
  caption,
  data,
  series,
}: {
  caption: string
  data: ChartPoint[]
  series: Series[]
}) {
  return (
    <details className="mt-3 text-xs text-muted">
      <summary className="cursor-pointer">Show as table</summary>
      <table className="mt-2 w-full text-left">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr>
            <th scope="col" className="py-1 font-medium">
              When
            </th>
            {series.map((s) => (
              <th key={s.key} scope="col" className="py-1 font-medium">
                {s.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line text-fg">
          {data.map((p) => (
            <tr key={p.label}>
              <th scope="row" className="py-1 font-normal text-muted">
                {p.label}
              </th>
              {series.map((s) => (
                <td key={s.key} className="py-1 tabular-nums">
                  {p[s.key]}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  )
}

function Tip({
  active,
  payload,
  series,
}: {
  active?: boolean
  payload?: { payload: ChartPoint }[]
  series: Series[]
}) {
  const point = active ? payload?.[0]?.payload : undefined
  if (!point) return null
  return (
    <div className="rounded-md border border-line bg-raised px-3 py-2 text-xs">
      <div className="mb-1 text-muted">{point.label}</div>
      {series.map((s) => (
        <div key={s.key} className="flex items-center gap-2">
          <span aria-hidden className="h-0.5 w-3 rounded-full" style={{ background: s.color }} />
          <span className="font-medium text-fg tabular-nums">{point[s.key]}</span>
          <span className="text-muted">{s.label}</span>
        </div>
      ))}
    </div>
  )
}

/** A stack segment: the 2px surface gap always, the 4px top only on whatever is on top. */
function segment(series: Series[], key: string) {
  return function Segment(props: object) {
    const point = (props as { payload?: ChartPoint }).payload
    const top = series.filter((s) => Number(point?.[s.key]) > 0).at(-1)?.key === key
    return (
      <Rectangle
        {...props}
        radius={top ? [4, 4, 0, 0] : 0}
        stroke="var(--card)"
        strokeWidth={2}
      />
    )
  }
}

function Bars({ data, series }: { data: ChartPoint[]; series: Series[] }) {
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} margin={margin}>
        <CartesianGrid {...grid} />
        <XAxis dataKey="label" tick={tick} stroke="var(--line)" tickMargin={8} minTickGap={24} />
        <YAxis allowDecimals={false} tick={tick} stroke="var(--line)" />
        <Tooltip content={<Tip series={series} />} cursor={{ fill: 'var(--active-hover)' }} />
        {series.map((s) => (
          <Bar
            key={s.key}
            dataKey={s.key}
            name={s.label}
            stackId="all"
            fill={s.color}
            maxBarSize={24}
            shape={segment(series, s.key)}
            isAnimationActive={false}
          />
        ))}
      </BarChart>
    </ResponsiveContainer>
  )
}

function Lines({ data, series }: { data: ChartPoint[]; series: Series[] }) {
  const dot = (color: string) =>
    data.length > 14 ? false : { r: 4, fill: color, stroke: 'var(--card)', strokeWidth: 2 }
  return (
    <ResponsiveContainer width="100%" height="100%">
      <LineChart data={data} margin={margin}>
        <CartesianGrid {...grid} />
        <XAxis dataKey="label" tick={tick} stroke="var(--line)" tickMargin={8} minTickGap={24} />
        <YAxis allowDecimals={false} tick={tick} stroke="var(--line)" />
        <Tooltip content={<Tip series={series} />} cursor={{ stroke: 'var(--muted)' }} />
        {series.map((s) => (
          <Line
            key={s.key}
            dataKey={s.key}
            name={s.label}
            type="linear"
            stroke={s.color}
            strokeWidth={2}
            strokeLinecap="round"
            strokeLinejoin="round"
            dot={dot(s.color)}
            activeDot={{ r: 5 }}
            isAnimationActive={false}
          />
        ))}
      </LineChart>
    </ResponsiveContainer>
  )
}

/** One card with stacked bars or lines over time, or the sentence that replaces them. */
export function TimeChart({
  title,
  data,
  series,
  kind = 'bars',
  noun,
}: {
  title: string
  data: ChartPoint[]
  series: Series[]
  kind?: 'bars' | 'lines'
  /** What's counted, plural: "detections". */
  noun: string
}) {
  const keys = series.map((s) => s.key)
  const active = activePoints(data, keys)
  const total = data.reduce((sum, p) => sum + keys.reduce((n, k) => n + Number(p[k]), 0), 0)
  const only = data.find((p) => keys.some((k) => Number(p[k]) > 0))
  return (
    <ChartCard title={title}>
      {active === 0 ? (
        <ChartNote>No {noun} in this range yet.</ChartNote>
      ) : active === 1 ? (
        <ChartNote>
          {total} {total === 1 ? noun.replace(/s$/, '') : noun} in this range
          {only?.label && `, ${total === 1 ? 'on' : 'all on'} ${only.label}`}.
        </ChartNote>
      ) : (
        <>
          <Legend series={series} />
          <div className="h-56 w-full" role="img" aria-label={`${title}. Numbers in the table below.`}>
            {kind === 'bars' ? (
              <Bars data={data} series={series} />
            ) : (
              <Lines data={data} series={series} />
            )}
          </div>
          <ChartTable caption={title} data={data} series={series} />
        </>
      )}
    </ChartCard>
  )
}

/** One card with ranked horizontal bars, biggest first. The value sits at the tip of each bar. */
export function RankedChart({
  title,
  data,
  label,
  fallback,
}: {
  title: string
  data: { label: string; value: number }[]
  /** What a value counts, for the table's column. */
  label: string
  /** What to say with fewer than two bars: one bar is just a number. */
  fallback: string
}) {
  const series = [{ key: 'value', label, color: 'var(--chart-1)' }]
  return (
    <ChartCard title={title}>
      {data.length < 2 ? (
        <ChartNote>{fallback}</ChartNote>
      ) : (
        <>
          <div
            className="w-full"
            style={{ height: `${data.length * 2.5 + 1}rem` }}
            role="img"
            aria-label={`${title}. Numbers in the table below.`}
          >
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data} layout="vertical" margin={{ top: 0, right: 32, left: 0 }}>
                <XAxis type="number" hide allowDecimals={false} />
                <YAxis
                  type="category"
                  dataKey="label"
                  width={112}
                  tick={tick}
                  stroke="var(--line)"
                />
                <Tooltip content={<Tip series={series} />} cursor={{ fill: 'var(--active-hover)' }} />
                <Bar
                  dataKey="value"
                  name={label}
                  fill="var(--chart-1)"
                  maxBarSize={24}
                  radius={[0, 4, 4, 0]}
                  isAnimationActive={false}
                >
                  <LabelList dataKey="value" position="right" fill="var(--muted)" fontSize={12} />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <ChartTable caption={title} data={data} series={series} />
        </>
      )}
    </ChartCard>
  )
}

/** A thin meter: the filled part in the accent colour on a raised track. */
export function Meter({
  value,
  max,
  className,
}: {
  value: number
  max: number
  className?: string
}) {
  const width = max > 0 ? (value / max) * 100 : 0
  return (
    <div aria-hidden className={cn('h-1 overflow-hidden rounded-full bg-track', className)}>
      <div className="h-full rounded-full bg-accent" style={{ width: `${width}%` }} />
    </div>
  )
}
