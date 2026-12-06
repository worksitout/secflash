// The report's overview card: the overall score (the average of the groups that ran, "from 2 of 4
// groups" when not all did), its change, and the severity counts as buttons that open a list of
// those findings (under each count, how many are at each confidence level: "3 proven, 6 strong");
// picking one jumps to it. Next to it the summary every report has (written from the data, with
// what wasn't checked under it). The popover closes on Escape or a click outside.
// Uses: report (BuiltIn, Codes, Delta, util), lib/confidence, src/api/report.
// Used by: pages/reports/ReportPage.
import { useEffect, useMemo, useRef, useState } from 'react'
import type { ReportData, Sev } from '@/api/report'
import { confidenceCounts, countConfidence } from '@/lib/confidence'
import { cn } from '@/lib/utils'
import { BuiltInText } from './BuiltIn'
import { CodeTip } from './Codes'
import { Delta } from './Delta'

import { DOT, SEV, SEVS, allRows, scoreText } from './util'

function SeverityLine({ r, onJump }: { r: ReportData; onJump: (key: string) => void }) {
  const [open, setOpen] = useState<Sev | null>(null)
  const box = useRef<HTMLDivElement>(null)
  const rows = useMemo(() => allRows(r), [r])

  useEffect(() => {
    if (!open) return
    const down = (e: MouseEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) setOpen(null)
    }
    const key = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      const btn = box.current?.querySelector<HTMLButtonElement>(`[data-sev="${open}"]`)
      setOpen(null)
      btn?.focus()
    }
    document.addEventListener('mousedown', down)
    document.addEventListener('keydown', key)
    return () => {
      document.removeEventListener('mousedown', down)
      document.removeEventListener('keydown', key)
    }
  }, [open])

  return (
    <div ref={box} className="mt-2.5 flex flex-col gap-1 text-[0.8125rem]">
      {SEVS.map((k) => {
        const list = rows.filter((x) => x.row.severity === k)
        const isOpen = open === k
        const levels = confidenceCounts(countConfidence(list.map((x) => x.row)))
        return (
          <div key={k} className="relative">
            <button
              type="button"
              data-sev={k}
              aria-expanded={isOpen}
              aria-haspopup="menu"
              disabled={list.length === 0}
              onClick={() => setOpen(isOpen ? null : k)}
              className={cn(
                '-mx-1.5 flex w-[calc(100%+12px)] cursor-pointer items-center gap-2 rounded-sm px-1.5 py-[3px] text-left enabled:hover:bg-hover disabled:cursor-default disabled:text-muted',
                isOpen && 'bg-hover',
              )}
            >
              <span className={cn('size-2 rounded-full', DOT[k])} />
              {SEV[k]}
              <span className="ml-auto font-mono text-[0.7812rem]">{list.length}</span>
            </button>
            {levels && (
              <p data-confidence-counts={k} className="pb-1 pl-4 text-[0.7188rem] text-muted">
                {levels}
              </p>
            )}
            {isOpen && (
              <div
                role="menu"
                aria-label={SEV[k]}
                className="absolute top-[-8px] left-[calc(100%+10px)] z-30 w-[380px] rounded-md border border-pop-line bg-pop p-1.5 shadow-[var(--pop-shadow)]"
              >
                {list.map(({ row }) => (
                  <button
                    key={row.key}
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setOpen(null)
                      onJump(row.key)
                    }}
                    className="grid w-full cursor-pointer grid-cols-[96px_minmax(0,1fr)] items-center gap-2.5 rounded-sm px-2 py-[7px] text-left text-[0.8125rem] hover:bg-hover"
                  >
                    <CodeTip
                      code={row.code}
                      className="font-mono text-xs font-medium text-muted"
                    />
                    <span className="truncate">{row.title}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}

export function Overview({
  r,
  since,
  onJump,
}: {
  r: ReportData
  since: string | null
  onJump: (key: string) => void
}) {
  const o = r.overall
  const c = r.severity
  const counts =
    [
      c.critical ? `${c.critical} to fix now` : '',
      c.medium ? `${c.medium} to fix soon` : '',
      c.info ? `${c.info} good to know` : '',
    ]
      .filter(Boolean)
      .join(', ') || 'nothing open'
  return (
    <section
      aria-label="Overview"
      className="surface mb-4 grid grid-cols-[220px_minmax(0,1fr)] rounded-lg border border-line"
    >
      <div className="flex flex-col gap-1.5 border-r border-line px-6 py-[22px]">
        <div className="text-xs font-semibold tracking-[0.06em] text-muted uppercase">Overall</div>
        <div
          className={cn(
            'font-heading text-[3.25rem] leading-none font-extrabold tracking-[-0.03em]',
            scoreText(o.score),
          )}
        >
          {o.score ?? '–'}
          <small className="text-lg font-bold tracking-normal text-muted"> / 100</small>
        </div>
        {o.groups_counted < o.groups_total && o.score != null && (
          <span className="text-[0.7812rem] text-muted">
            from {o.groups_counted} of {o.groups_total} groups
          </span>
        )}
        {since && <Delta value={o.delta} since={since} />}
        <SeverityLine r={r} onJump={onJump} />
      </div>
      <div className="flex min-w-0 flex-col gap-2.5 px-[26px] py-[22px]">
        <h2 className="text-base">Summary</h2>
        <BuiltInText s={r.summary} fallback={`Open: ${counts}.`} />
      </div>
    </section>
  )
}


