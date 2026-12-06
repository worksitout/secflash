// The open group of the report: its head (name, what it covers, score, change since the previous
// scan, "How this score works"), Speed's Mobile/Desktop switch (only when both devices ran;
// otherwise the device as a label), one muted line naming the subgroups this scan didn't check and
// why, for Speed one listing the pages tested with their scores, for Security the OWASP Top 10
// line (report/OwaspLine), then its subgroups. Every device is rendered so printing shows both;
// only the chosen one is on screen.
// Uses: lucide-react, react-router, report (Subgroup, Delta, OwaspLine, util), src/api/report.
// Used by: pages/reports/ReportPage.
import { Info, Monitor, Smartphone } from 'lucide-react'
import { memo } from 'react'
import { Link } from 'react-router'
import type { NotChecked, ReportData, ReportGroup, TestedPage } from '@/api/report'
import { cn } from '@/lib/utils'
import { Delta } from './Delta'
import { OwaspLine } from './OwaspLine'
import { Subgroup } from './Subgroup'
import { ScoreBasis } from '@/components/ScoreBasis'
import { scoreText } from './util'

interface Props {
  group: ReportGroup
  device: string
  onDevice: (d: string) => void
  appId: number
  appUrl: string
  since: string | null
  active: boolean
  tabbed: boolean
  /** Open issues per OWASP Top 10 category: given to the one group whose head shows them. */
  owasp?: ReportData['owasp']
}

const DEVICE_ICON = { mobile: Smartphone, desktop: Monitor } as const

/** Not-checked subgroups that share a reason, together: one short line. */
function byReason(items: NotChecked[]): [string, NotChecked[]][] {
  const out = new Map<string, NotChecked[]>()
  for (const n of items) out.set(n.reason, [...(out.get(n.reason) ?? []), n])
  return [...out.entries()]
}

/** Speed: the pages its test measured, as paths, each with the shown device's score. */
function TestedPages({
  pages,
  appUrl,
  device,
}: {
  pages: TestedPage[]
  appUrl: string
  device: string | undefined
}) {
  const base = appUrl.replace(/\/+$/, '')
  return (
    <p className="mt-2 text-[0.7812rem] text-muted">
      {pages.length === 1 ? 'Page tested' : `${pages.length} pages tested`}:{' '}
      {pages.map((pg, i) => {
        const score = device ? pg.scores[device] : undefined
        const path = pg.url.startsWith(base) ? pg.url.slice(base.length) || '/' : pg.url
        return (
          <span key={pg.url}>
            {i > 0 && ', '}
            <span className="font-mono text-fg">{path}</span>
            {typeof score === 'number' && (
              <b className={cn('ml-1 font-heading font-extrabold', scoreText(score))}>{score}</b>
            )}
          </span>
        )
      })}
    </p>
  )
}

export const GroupPanel = memo(function GroupPanel(p: Props) {
  const g = p.group
  const devices = g.devices ?? []
  const shown = devices.find((d) => d.key === p.device) ?? devices[0]
  const sub = (s: NonNullable<ReportGroup['subgroups']>[number], anchors: boolean) => (
    <Subgroup key={s.number} sub={s} appId={p.appId} anchors={anchors} clean={g.clean} />
  )
  return (
    <section
      id={`panel-${g.key}`}
      role={p.tabbed ? 'tabpanel' : undefined}
      aria-labelledby={p.tabbed ? `tab-${g.key}` : undefined}
      data-print-show
      className={cn('pt-2.5 print:break-before-page', !p.active && 'hidden')}
    >
      <div className="mb-2 flex items-start gap-5 border-b border-line pt-1.5 pb-[18px]">
        <div>
          <h2 className="text-[1.375rem]">{g.name}</h2>
          {g.not_checked.length > 0 && (
            <p className="mt-2 text-[0.7812rem] text-muted">
              Not checked in this report:{' '}
              {byReason(g.not_checked).map(([reason, items], i) => (
                <span key={reason}>
                  {i > 0 && '; '}
                  {items.map((n) => n.name).join(', ')}: {reason}
                  {items.map(
                    (n) =>
                      n.action && (
                        <span key={n.name}>
                          {' '}
                          (
                          <Link to={n.action.to} className="text-fg" data-no-print>
                            {n.action.label.toLowerCase()}
                          </Link>
                          )
                        </span>
                      ),
                  )}
                </span>
              ))}
            </p>
          )}
          {(g.pages ?? []).length > 0 && (
            <TestedPages pages={g.pages ?? []} appUrl={p.appUrl} device={shown?.key} />
          )}
          {p.owasp && (
            <OwaspLine title={p.owasp.title} categories={p.owasp.categories} appId={p.appId} />
          )}
        </div>
        <div className="ml-auto flex shrink-0 flex-col items-end gap-1 text-right">
          <div
            className={cn(
              'font-heading text-[1.875rem] leading-none font-extrabold',
              scoreText(g.score),
            )}
          >
            {g.score ?? '–'}
            <span className="text-[0.9375rem] text-muted"> / 100</span>
          </div>
          <ScoreBasis basis={g.basis} noScore={g.no_score} className="max-w-[340px]" />
          {p.since && <Delta value={g.delta} since={p.since} />}
          {devices.length > 1 ? (
            <div
              role="group"
              aria-label="Device"
              className="mt-3 inline-flex overflow-hidden rounded-md border border-line"
              data-no-print
            >
              {devices.map((d, i) => {
                const Icon = DEVICE_ICON[d.key as keyof typeof DEVICE_ICON] ?? Monitor
                return (
                  <button
                    key={d.key}
                    type="button"
                    aria-pressed={shown?.key === d.key}
                    onClick={() => p.onDevice(d.key)}
                    className={cn(
                      'inline-flex cursor-pointer items-center gap-2 px-3.5 py-[7px] text-[0.8125rem]',
                      i > 0 && 'border-l border-line',
                      shown?.key === d.key ? 'bg-raised font-semibold' : 'bg-card',
                    )}
                  >
                    <Icon className="size-4" aria-hidden />
                    {d.label}{' '}
                    <b className={cn('font-heading font-extrabold', scoreText(d.score))}>
                      {d.score ?? '–'}
                    </b>
                  </button>
                )
              })}
            </div>
          ) : (
            shown && (
              <span className="mt-2 inline-flex items-center gap-1.5 text-[0.7812rem] text-muted">
                {(() => {
                  const Icon = DEVICE_ICON[shown.key as keyof typeof DEVICE_ICON] ?? Monitor
                  return <Icon className="size-[13px]" aria-hidden />
                })()}
                {shown.label} only
              </span>
            )
          )}
          <details className="mt-1.5 text-[0.7812rem] text-muted">
            <summary className="inline-flex cursor-pointer list-none items-center gap-1">
              <Info className="size-[13px]" aria-hidden />
              How this score works
            </summary>
            <div className="mt-1.5 max-w-[340px] text-left">{g.how}</div>
          </details>
        </div>
      </div>
      {devices.map((d) => (
        <div
          key={d.key}
          data-print-show
          className={cn(d.key !== shown?.key && 'hidden')}
          data-device={d.key}
        >
          {devices.length > 1 && <h3 className="hidden pt-4 text-sm print:block">{d.label}</h3>}
          {d.subgroups.map((s) => sub(s, p.active && d.key === shown?.key))}
        </div>
      ))}
      {(g.shared ?? []).map((s) => sub(s, p.active))}
      {(g.subgroups ?? []).map((s) => sub(s, p.active))}
    </section>
  )
})
