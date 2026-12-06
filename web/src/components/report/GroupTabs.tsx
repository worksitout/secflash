// The group tabs (one per group that ran; the row fills with 2, 3 or 4): icon and name, score,
// open counts or "All N checks passed", a pill when a check didn't finish cleanly, what the score
// rests on ("Based on 6 of 9 checks", or why there is none) and a score bar.
// Once the page scrolls past them they stick to the top as a compact bar (IntersectionObserver on
// a sentinel above them). Arrow keys move between tabs.
// Uses: lucide-react, report (Outcome, util), ScoreBasis, src/api/report.
// Used by: pages/reports/ReportPage.
import { Gauge, Mail, ScanEye, Shield, type LucideIcon } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { ReportGroup } from '@/api/report'
import { ScoreBasis } from '@/components/ScoreBasis'
import { cn } from '@/lib/utils'
import { OutcomePill } from './Outcome'
import { countText, scoreBg, scoreText } from './util'

const ICON: Record<string, LucideIcon> = {
  security: Shield,
  exposure: ScanEye,
  speed: Gauge,
  email: Mail,
}
const COLS = ['', 'grid-cols-1', 'grid-cols-2', 'grid-cols-3', 'grid-cols-4']

export function GroupTabs({
  groups,
  active,
  onPick,
}: {
  groups: ReportGroup[]
  active: string
  onPick: (key: string, stuck: boolean) => void
}) {
  const sentinel = useRef<HTMLDivElement>(null)
  const [stuck, setStuck] = useState(false)

  useEffect(() => {
    const el = sentinel.current
    if (!el || typeof IntersectionObserver === 'undefined') return
    const io = new IntersectionObserver(([e]) => setStuck(!e.isIntersecting), { threshold: 0 })
    io.observe(el)
    return () => io.disconnect()
  }, [])

  const move = (e: React.KeyboardEvent, i: number) => {
    const step = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0
    if (!step) return
    e.preventDefault()
    const next = groups[(i + step + groups.length) % groups.length]
    onPick(next.key, stuck)
    document.getElementById(`tab-${next.key}`)?.focus()
  }

  return (
    <>
      <div ref={sentinel} className="h-px -translate-y-(--sticky-top)" />
      <div
        role="tablist"
        aria-label="Report groups"
        data-no-print
        data-report-tabs
        data-stuck={stuck}
        className={cn(
          'sticky top-(--sticky-top) z-20 grid gap-3 bg-page transition-[padding]',
          COLS[groups.length],
          stuck ? '-mx-10 border-b border-line px-10 py-2.5' : 'pb-3.5',
        )}
      >
        {groups.map((g, i) => {
          const Icon = ICON[g.key] ?? Shield
          const selected = g.key === active
          return (
            <button
              key={g.key}
              id={`tab-${g.key}`}
              role="tab"
              type="button"
              aria-selected={selected}
              aria-controls={`panel-${g.key}`}
              tabIndex={selected ? 0 : -1}
              onClick={() => onPick(g.key, stuck)}
              onKeyDown={(e) => move(e, i)}
              className={cn(
                'surface grid min-w-0 cursor-pointer grid-cols-[1fr_auto] gap-x-3 gap-y-1 border border-line text-left transition-[padding] hover:bg-hover',
                stuck ? 'rounded-md px-3 py-2' : 'rounded-lg px-[18px] py-4',
                selected && 'border-fg shadow-[inset_0_0_0_1px_var(--text)]',
              )}
            >
              <span
                className={cn(
                  'flex min-w-0 items-center gap-2 font-semibold',
                  stuck ? 'text-[0.8125rem]' : 'text-sm',
                )}
              >
                <Icon className="size-4 shrink-0" aria-hidden />
                <span className="truncate">{g.name}</span>
              </span>
              <span
                className={cn(
                  'self-center font-heading leading-none font-extrabold tracking-[-0.02em]',
                  stuck ? 'text-lg' : 'text-[2.125rem]',
                  scoreText(g.score),
                )}
              >
                {g.score ?? '–'}
              </span>
              {!stuck && (
                <>
                  <span className="col-span-2 flex min-w-0 items-center gap-2 text-[0.7812rem] text-muted">
                    {g.outcome && <OutcomePill outcome={g.outcome} className="shrink-0" />}
                    <span className="truncate">
                      {g.clean
                        ? `All ${g.passed_count} checks passed`
                        : g.score == null && g.outcome && !Object.values(g.counts).some(Boolean)
                          ? 'Not measured'
                          : countText(g.counts)}
                    </span>
                  </span>
                  <ScoreBasis
                    basis={g.basis}
                    noScore={g.no_score}
                    className="col-span-2 truncate text-[0.7812rem]"
                  />
                  <span className="col-span-2 mt-2.5 h-1 overflow-hidden rounded-xs bg-track">
                    <i
                      className={cn('block h-full rounded-xs', scoreBg(g.score))}
                      style={{ width: `${g.score ?? 0}%` }}
                    />
                  </span>
                </>
              )}
            </button>
          )
        })}
      </div>
    </>
  )
}
