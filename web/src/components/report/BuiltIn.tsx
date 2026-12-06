// The report's summary, written from the report's data (api/app/services/report_summary.py): the
// summary as labelled rows, each in its own border (or its sentences on a re-check or an older
// report), the line on what wasn't checked or didn't finish cleanly, and the next steps as lines
// that jump to their row.
// Uses: lucide-react, report (Codes, util), src/api/report.
// Used by: report (Overview, ReportBottom).
import { CircleCheck, CircleDashed } from 'lucide-react'
import type { BuiltInSummary, NextStep } from '@/api/report'
import { cn } from '@/lib/utils'
import { CodeChip } from './Codes'
import { DOT, SEV } from './util'

/** The summary sentences, and below them what wasn't checked (muted). `fallback` stands in for
 * a report saved before the built-in summary existed. */
export function BuiltInText({ s, fallback }: { s: BuiltInSummary | undefined; fallback: string }) {
  const points = s?.points ?? []
  return (
    <div className="grid max-w-[80ch] gap-2">
      {points.length > 1 ? (
        <ul aria-label="Summary" className="grid gap-2">
          {points.map((x) => (
            <li
              key={x.label}
              className="grid grid-cols-[160px_minmax(0,1fr)] items-baseline gap-3 rounded-lg border border-line px-4 py-2.5"
            >
              <span className="text-[0.8125rem] font-semibold">{x.label}</span>
              <span>{x.text}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p>{s?.summary ?? fallback}</p>
      )}
      <NotCheckedLine s={s} />
    </div>
  )
}

/** What this report didn't check or what didn't finish cleanly, in one muted line. */
function NotCheckedLine({ s }: { s: BuiltInSummary | undefined }) {
  if (!s?.not_checked) return null
  return (
    <p className="flex max-w-[80ch] items-start gap-2 text-[0.8125rem] text-muted">
      <CircleDashed className="mt-0.5 size-3.5 shrink-0" aria-hidden />
      <span>{s.not_checked}</span>
    </p>
  )
}

const tag = (x: NextStep) =>
  [x.kev ? 'Known exploited' : '', x.came_back ? 'Came back' : ''].filter(Boolean).join(' · ')

/** The issues to fix first, in order; each title jumps to its row. */
export function BuiltInSteps({
  steps,
  onJump,
}: {
  steps: NextStep[]
  onJump?: (key: string) => void
}) {
  if (steps.length === 0)
    return (
      <div className="flex items-center gap-2.5 text-[0.8438rem]">
        <CircleCheck className="size-4 text-ok" aria-hidden />
        <span>Nothing to fix now or soon.</span>
      </div>
    )
  return (
    <ol aria-label="Issues to fix first" className="grid">
      {steps.map((x, i) => (
        <li
          key={x.key}
          className="grid grid-cols-[24px_112px_minmax(0,1fr)_auto_auto] items-center gap-3 border-line py-[9px] first:pt-0 last:pb-0 [&:not(:first-child)]:border-t"
        >
          <span className="font-mono text-[0.8125rem] font-bold text-muted">{i + 1}</span>
          <span>
            <CodeChip code={x.code} />
          </span>
          <span className="flex min-w-0 items-baseline gap-2">
            <button
              type="button"
              onClick={() => onJump?.(x.key)}
              className="cursor-pointer truncate text-left hover:underline"
            >
              {x.title}
            </button>
            {tag(x) && <span className="shrink-0 text-[0.7812rem] text-muted">{tag(x)}</span>}
          </span>
          <span className="text-[0.7812rem] text-muted">{x.group_name}</span>
          <span className="inline-flex items-center gap-1.5 text-[0.7812rem] font-medium whitespace-nowrap">
            <span className={cn('size-2 rounded-full', DOT[x.severity])} />
            {SEV[x.severity]}
          </span>
        </li>
      ))}
    </ol>
  )
}

