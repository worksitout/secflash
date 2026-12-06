// The sections of the compare page (pages/reports/ComparePage), in the report's look: scores per
// group before and after with the change, the issues as New, Came back and Fixed (then Still open
// and Ignored, expected or snoozed since) in the What changed columns, speed per page and device both
// reports measured, and what was not compared (checks that ran in only one report, their issues,
// one-sided pages).
// A score change whose group ran different checks in the two reports says so.
// Uses: lucide-react, report/Changes (ChangeColumn), report/util, src/api/hooks-compare.
// Used by: pages/reports/ComparePage.
import {
  ArrowDown,
  ArrowUp,
  CircleCheck,
  CircleDot,
  CircleMinus,
  CirclePlus,
  Minus,
  RotateCcw,
} from 'lucide-react'
import type { ReactNode } from 'react'
import type {
  Bucket,
  CompareIssue,
  ReportCompare,
  ScoreChange,
  SpeedMetrics,
} from '@/api/hooks-compare'
import type { ChangeItem } from '@/api/report'
import { cn } from '@/lib/utils'
import { ChangeColumn } from './Changes'
import { countText, scoreText } from './util'

const TH =
  'border-b border-line px-4 py-2.5 text-left text-xs font-semibold tracking-[0.05em] text-muted uppercase'
const TD = 'px-4 py-2.5 align-top'
const ROW = '[&:not(:first-child)>td]:border-t [&>td]:border-line'

function Heading({ id, title, note }: { id: string; title: string; note?: ReactNode }) {
  return (
    <div className="mb-3.5 flex items-baseline gap-2.5">
      <h2 id={id} className="text-xs font-semibold tracking-[0.06em] text-muted uppercase">
        {title}
      </h2>
      {note && <span className="text-[0.8125rem] text-muted">{note}</span>}
    </div>
  )
}

/** A change: up is better unless `lowerIsBetter` (times, layout shift, bytes). */
export function Change({
  before,
  after,
  lowerIsBetter = false,
  digits = 0,
}: {
  before: number | null
  after: number | null
  lowerIsBetter?: boolean
  digits?: number
}) {
  if (before == null || after == null) return <span className="text-muted">n/a</span>
  const d = Number((after - before).toFixed(digits))
  if (d === 0)
    return (
      <span className="inline-flex items-center gap-1 text-muted">
        <Minus className="size-[13px]" aria-hidden />
        no change
      </span>
    )
  const better = lowerIsBetter ? d < 0 : d > 0
  const Icon = d > 0 ? ArrowUp : ArrowDown
  return (
    <span
      className={cn('inline-flex items-center gap-1', better ? 'text-ok' : 'text-critical')}
      data-better={better}
    >
      <Icon className="size-[13px]" aria-hidden />
      {d > 0 ? '+' : ''}
      {d.toFixed(digits)}
    </span>
  )
}

function Score({ n }: { n: number | null }) {
  return (
    <span className={cn('font-mono text-[0.8125rem] font-semibold', scoreText(n))}>
      {n ?? <span className="font-sans font-normal text-muted">not in this report</span>}
    </span>
  )
}

export function Scores({ c }: { c: ReportCompare }) {
  const rows: (ScoreChange & { name: string; note?: string })[] = [
    { name: 'Overall', ...c.scores.overall },
    ...c.scores.groups
      .filter((g) => g.before != null || g.after != null)
      .map((g) => ({
        ...g,
        note:
          g.before != null && g.after != null && !g.same_checks
            ? 'Different checks ran, so the scores measure different things.'
            : undefined,
      })),
  ]
  const kept = c.before.scores_kept && c.after.scores_kept
  return (
    <section aria-labelledby="cmp-scores">
      <Heading
        id="cmp-scores"
        title="Scores"
        note={
          kept ? 'As each report scored them when it finished.' : 'An older report kept no scores.'
        }
      />
      <div className="surface overflow-hidden rounded-lg border border-line">
        <table className="w-full border-collapse text-[0.8125rem]">
          <thead>
            <tr>
              {['Group', 'Before', 'After', 'Change'].map((h) => (
                <th key={h} className={TH}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((g) => (
              <tr key={g.name} className={ROW} data-score-row={g.name}>
                <td className={TD}>
                  <span className="font-medium">{g.name}</span>
                  {g.note && <p className="mt-0.5 text-[0.7812rem] text-muted">{g.note}</p>}
                </td>
                <td className={TD}>
                  <Score n={g.before} />
                </td>
                <td className={TD}>
                  <Score n={g.after} />
                </td>
                <td className={TD}>
                  <Change before={g.before} after={g.after} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

const asChange = (i: CompareIssue): ChangeItem => ({
  code: i.code ?? '',
  title: i.title,
  finding_id: i.finding_id,
})

const COLUMNS: {
  bucket: Bucket
  title: string
  Icon: typeof CirclePlus
  tone: string
  empty: string
}[] = [
  { bucket: 'new', title: 'New', Icon: CirclePlus, tone: 'text-medium', empty: 'Nothing new.' },
  {
    bucket: 'came_back',
    title: 'Came back',
    Icon: RotateCcw,
    tone: 'text-critical-text',
    empty: 'Nothing came back.',
  },
  { bucket: 'fixed', title: 'Fixed', Icon: CircleCheck, tone: 'text-ok', empty: 'Nothing fixed.' },
  {
    bucket: 'still_open',
    title: 'Still open',
    Icon: CircleDot,
    tone: 'text-muted',
    empty: 'Nothing open in both.',
  },
  {
    bucket: 'ignored',
    title: 'Ignored, expected or snoozed since',
    Icon: CircleMinus,
    tone: 'text-muted',
    empty: 'Nothing ignored or marked expected in between.',
  },
]

export function Issues({ c }: { c: ReportCompare }) {
  const none = new Set<string>()
  const col = (b: (typeof COLUMNS)[number]) => {
    const total = c.issues.counts[b.bucket].total
    const listed = c.issues[b.bucket].length
    return (
      <div key={b.bucket} className="min-w-0 px-5 first:pl-0 last:pr-0" data-bucket={b.bucket}>
        <ChangeColumn
          title={b.title}
          items={c.issues[b.bucket].map(asChange)}
          Icon={b.Icon}
          tone={b.tone}
          empty={b.empty}
          rows={none}
        />
        {total > 0 && (
          <p className="mt-1.5 text-xs text-muted">
            {countText(c.issues.counts[b.bucket])}
            {total > listed ? ` · first ${listed} of ${total} listed` : ''}
          </p>
        )}
      </div>
    )
  }
  const [top, bottom] = [COLUMNS.slice(0, 3), COLUMNS.slice(3)]
  return (
    <section aria-labelledby="cmp-issues" className="border-t border-line pt-5">
      <Heading
        id="cmp-issues"
        title="Issues"
        note={`Each issue as it was when report #${c.before.scan_id} and report #${c.after.scan_id} finished.`}
      />
      <div className="grid grid-cols-3 divide-x divide-line">{top.map(col)}</div>
      <div className="mt-6 grid grid-cols-2 divide-x divide-line">{bottom.map(col)}</div>
    </section>
  )
}

const METRICS: {
  key: keyof SpeedMetrics
  label: string
  lower: boolean
  digits: number
  fmt: (n: number) => string
}[] = [
  { key: 'score', label: 'Score', lower: false, digits: 0, fmt: (n) => String(n) },
  { key: 'lcp_ms', label: 'LCP', lower: true, digits: 0, fmt: (n) => `${Math.round(n)} ms` },
  { key: 'tbt_ms', label: 'TBT', lower: true, digits: 0, fmt: (n) => `${Math.round(n)} ms` },
  { key: 'cls', label: 'CLS', lower: true, digits: 3, fmt: (n) => n.toFixed(3) },
  { key: 'fcp_ms', label: 'FCP', lower: true, digits: 0, fmt: (n) => `${Math.round(n)} ms` },
]

const pathOf = (url: string) => {
  try {
    const u = new URL(url)
    return u.pathname + u.search
  } catch {
    return url
  }
}

export function Speed({ c }: { c: ReportCompare }) {
  const sp = c.speed
  const oneSided = sp.only_before.length + sp.only_after.length
  if (sp.pages.length === 0 && oneSided === 0) return null
  return (
    <section aria-labelledby="cmp-speed" className="border-t border-line pt-5">
      <Heading id="cmp-speed" title="Speed" note="Pages and devices both reports measured." />
      {sp.pages.length === 0 ? (
        <p className="text-[0.8438rem] text-muted">
          No page was measured on the same device in both.
        </p>
      ) : (
        <div className="surface overflow-hidden rounded-lg border border-line">
          <table className="w-full border-collapse text-[0.8125rem]">
            <thead>
              <tr>
                <th className={TH}>Page</th>
                <th className={TH}>Device</th>
                {METRICS.map((m) => (
                  <th key={m.key} className={TH}>
                    {m.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {sp.pages.map((p) => (
                <tr key={`${p.device}:${p.page_url}`} className={ROW} data-speed-row={p.page_url}>
                  <td
                    className={cn(TD, 'max-w-[220px] truncate font-mono text-[0.7812rem]')}
                    title={p.page_url}
                  >
                    {pathOf(p.page_url)}
                  </td>
                  <td className={cn(TD, 'capitalize')}>{p.device}</td>
                  {METRICS.map((m) => {
                    const a = p.before[m.key]
                    const b = p.after[m.key]
                    return (
                      <td key={m.key} className={TD}>
                        <div className="font-mono text-[0.7812rem] whitespace-nowrap">
                          {a == null ? 'n/a' : m.fmt(a)} → {b == null ? 'n/a' : m.fmt(b)}
                        </div>
                        <div className="text-[0.75rem]">
                          <Change before={a} after={b} lowerIsBetter={m.lower} digits={m.digits} />
                        </div>
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {oneSided > 0 && (
        <p className="mt-2 text-[0.8125rem] text-muted">
          {oneSided} page measurement{oneSided === 1 ? ' was' : 's were'} in only one report and{' '}
          {oneSided === 1 ? 'is' : 'are'} not compared.
        </p>
      )}
    </section>
  )
}

export function NotCompared({ c }: { c: ReportCompare }) {
  const ch = c.checks
  const same = ch.only_before.length === 0 && ch.only_after.length === 0
  return (
    <section aria-labelledby="cmp-not" className="border-t border-line pt-5">
      <Heading id="cmp-not" title="Not compared" />
      {same ? (
        <p className="text-[0.8438rem] text-muted">
          Both reports ran the same checks{ch.both.length ? `: ${ch.both.join(', ')}` : ''}.
        </p>
      ) : (
        <ul className="grid gap-1 text-[0.8438rem]">
          {ch.only_before.length > 0 && (
            <li>
              Only in report #{c.before.scan_id}:{' '}
              <span className="text-muted">{ch.only_before.join(', ')}</span>
            </li>
          )}
          {ch.only_after.length > 0 && (
            <li>
              Only in report #{c.after.scan_id}:{' '}
              <span className="text-muted">{ch.only_after.join(', ')}</span>
            </li>
          )}
          <li className="text-muted">
            {ch.issues_not_compared === 0
              ? 'No open issue came from those checks.'
              : `${ch.issues_not_compared} open issue${ch.issues_not_compared === 1 ? '' : 's'} from those checks ${ch.issues_not_compared === 1 ? 'is' : 'are'} left out: one report didn’t look, so new or fixed can’t be told.`}
          </li>
        </ul>
      )}
    </section>
  )
}
