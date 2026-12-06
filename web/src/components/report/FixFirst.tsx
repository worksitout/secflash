// Fix first: the (up to) three open issues worth the most points, in order, each a jump to its
// finding. With nothing to fix, a calm "Nothing to fix" line in the all-good colours (faint ok
// tint, see the state map in styles/tokens.css) instead of an empty list.
// Uses: lucide-react, report (Codes, util), src/api/report. Used by: pages/reports/ReportPage.
import { CircleCheck } from 'lucide-react'
import type { ReportData } from '@/api/report'
import { cn } from '@/lib/utils'
import { CodeChip } from './Codes'
import { DOT, SEV } from './util'

export function FixFirst({ r, onJump }: { r: ReportData; onJump: (key: string) => void }) {
  const names = Object.fromEntries(r.groups.map((g) => [g.key, g.name]))
  const total = r.severity.critical + r.severity.medium + r.severity.info
  return (
    <section aria-labelledby="ff" className="mb-7">
      <h2 id="ff" className="mb-2.5 text-base">
        Fix first
      </h2>
      {r.fix_first.length === 0 ? (
        <div className="flex items-center gap-2.5 rounded-lg border border-ok-line bg-ok-surface px-4 py-3.5 text-[0.8438rem]">
          <CircleCheck className="size-4 text-ok" aria-hidden />
          <span>
            <b className="font-semibold">Nothing to fix.</b>{' '}
            <span className="text-muted">
              {total
                ? `Only ${total} good-to-know note${total > 1 ? 's' : ''} below.`
                : 'Everything this report checked passed.'}
            </span>
          </span>
        </div>
      ) : (
        <ol className="surface rounded-lg border border-line">
          {r.fix_first.map((f, i) => {
            const sev = f.severity as keyof typeof SEV
            return (
              <li
                key={f.key}
                className="grid grid-cols-[28px_112px_minmax(0,1fr)_auto_auto] items-center gap-3 border-line px-4 py-[11px] [&:not(:first-child)]:border-t"
              >
                <span className="font-mono text-[0.8125rem] font-bold text-muted">{i + 1}</span>
                <span>
                  <CodeChip code={f.code} />
                </span>
                <button
                  type="button"
                  onClick={() => onJump(f.key)}
                  className="cursor-pointer truncate text-left hover:underline"
                >
                  {f.title}
                </button>
                <span className="text-[0.7812rem] text-muted">{names[f.group] ?? f.group}</span>
                <span className="inline-flex items-center gap-1.5 text-[0.7812rem] font-medium whitespace-nowrap">
                  <span className={cn('size-2 rounded-full', DOT[sev])} />
                  {SEV[sev]}
                </span>
              </li>
            )
          })}
        </ol>
      )}
    </section>
  )
}
