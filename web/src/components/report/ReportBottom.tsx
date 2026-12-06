// The lower part of the report, under a "Report summary" heading when the report has tabs (so it
// reads as the whole report, not the open tab): groups this report didn’t check (with "Run these checks", which opens
// New report), Next steps (the built-in ones every report has, each line a jump to its row), for
// a preview what it has that its parent app doesn't (report/ParentCompare),
// what changed since the previous report (report/Changes), What ran (each check,
// how it ended, its time and notes, with the run's details above it), By control (report/ByControl:
// the report by NIST SP 800-53 control, on the report page only), About the codes (each range
// links to the Issue codes docs page, with a tooltip) and the footer.
// Uses: lucide-react, react-router, ui (button, dialog, tooltip), NewScanDialog, lib/issueCodes,
// report (BuiltIn, ByControl, Changes, Codes, Outcome, ParentCompare, util), src/api/report.
// Used by: pages/reports/ReportPage, report/CompactReport.
import { Radar } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import type { ReportData } from '@/api/report'
import { NewScanDialog } from '@/components/NewScanDialog'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Tooltip } from '@/components/ui/tooltip'
import { ISSUE_CODES_PAGE, rangeLabel } from '@/lib/issueCodes'
import { BuiltInSteps } from './BuiltIn'
import { ByControl } from './ByControl'
import { Changes } from './Changes'
import { rangeHref, rangeTip } from './Codes'

import { OutcomeAction, OutcomeIcon } from './Outcome'
import { ParentCompareBlock } from './ParentCompare'
import { duration, longDate } from './util'

function Title({ id, title, note }: { id: string; title: string; note?: string }) {
  return (
    <div className="mb-2.5 flex items-baseline gap-2.5">
      <h2 id={id} className="text-base">
        {title}
      </h2>
      {note && <span className="text-[0.8125rem] text-muted">{note}</span>}
    </div>
  )
}

export function NotCheckedGroups({ r }: { r: ReportData }) {
  const [open, setOpen] = useState(false)
  const [seq, setSeq] = useState(0)
  if (r.not_checked.length === 0) return null
  const names = r.not_checked.map((g) => g.name)
  const list = names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names.at(-1)}` : names[0]
  return (
    <div className="mt-6 flex items-center gap-3 text-[0.8125rem] text-muted">
      <span>Not checked in this report: {list}.</span>
      <Button
        size="sm"
        variant="secondary"
        data-no-print
        onClick={() => {
          setSeq((s) => s + 1)
          setOpen(true)
        }}
      >
        <Radar /> Run these checks
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <NewScanDialog
          key={seq}
          appId={r.app.id}
          initialKinds={r.not_checked.flatMap((g) => g.kinds)}
          onDone={() => setOpen(false)}
        />
      </Dialog>
    </div>
  )
}

export function WhatRan({ r }: { r: ReportData }) {
  const rep = r.report
  const details = [
    `${rep.checks_count} check${rep.checks_count === 1 ? '' : 's'}`,
    rep.kind_label,
    duration(rep.duration_s),
    `started by ${rep.started_by.toLowerCase() === 'you' ? 'you' : rep.started_by}`,
    rep.attack ? 'includes attack tests' : '',
  ].filter(Boolean)
  return (
    <section aria-labelledby="ran">
      <Title id="ran" title="What ran" note={`${details.join(' · ')}, in the order they ran.`} />
      <div className="surface overflow-hidden rounded-lg border border-line">
        <table className="w-full border-collapse text-[0.8125rem]">
          <thead>
            <tr>
              {['Check', 'Result', 'Time', 'Notes'].map((h) => (
                <th
                  key={h}
                  className="border-b border-line px-4 py-2.5 text-left text-xs font-semibold tracking-[0.05em] text-muted uppercase"
                >
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {r.ran.map((line) => {
              return (
                <tr
                  key={line.kind}
                  className="[&:not(:first-child)>td]:border-t [&>td]:border-line"
                >
                  <td className="px-4 py-2.5 align-top">{line.label}</td>
                  <td className="px-4 py-2.5 align-top whitespace-nowrap">
                    <span className="inline-flex items-center gap-1.5 font-medium">
                      <OutcomeIcon outcome={line.outcome} className="size-3.5" />
                      {line.outcome.label}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 align-top font-mono text-[0.7812rem] whitespace-nowrap text-muted">
                    {duration(line.duration_s)}
                  </td>
                  <td className="px-4 py-2.5 align-top text-muted">
                    <div className="flex items-start gap-3">
                      <span className="flex-1">{line.note}</span>
                      {line.outcome.kind !== 'done' && (
                        <OutcomeAction outcome={line.outcome} appId={r.app.id} />
                      )}
                    </div>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </section>
  )
}

export function Footer({ r }: { r: ReportData }) {
  return (
    <div className="mt-7 flex gap-4 text-xs text-muted">
      <span>Generated {longDate(r.report.generated_at)}</span>
      <span>SecFlash {r.report.version}</span>
      <span className="font-mono">{r.report.id}</span>
    </div>
  )
}

export function ReportBottom({
  r,
  onJump,
  divider = false,
}: {
  r: ReportData
  onJump?: (key: string) => void
  /** Open with a "Report summary" heading, to mark where the tabs' content ends. */
  divider?: boolean
}) {
  const ch = r.changes
  return (
    <>
      {divider && (
        <div className="mt-14 border-t border-line pt-6" data-report-summary>
          <h2 className="font-heading text-xl font-extrabold">Report summary</h2>
          <p className="mt-1 text-[0.8125rem] text-muted">
            Everything from here on covers the whole report, not just the open tab.
          </p>
        </div>
      )}
      <NotCheckedGroups r={r} />
      <div className={divider ? 'mt-7 grid gap-7' : 'mt-11 grid gap-7'}>
        <section aria-labelledby="next">
          <Title id="next" title="Next steps" />
          <div className="surface rounded-lg border border-line px-[22px] py-[18px]">
            <NextSteps r={r} onJump={onJump} />
          </div>
        </section>
        {r.parent_compare && <ParentCompareBlock c={r.parent_compare} r={r} onJump={onJump} />}
        {ch && <Changes r={r} onJump={onJump} />}
        <WhatRan r={r} />
        <ByControl r={r} />
        <section aria-labelledby="codes">
          <Title
            id="codes"
            title="About the codes"
            note="Every kind of finding has a fixed SecFlash code, the same in every report, issue and MCP answer."
          />
          <Link
            to={ISSUE_CODES_PAGE}
            className="mb-2.5 inline-block text-[0.8125rem]"
            data-no-print
          >
            All issue codes, with what each means and how to fix it
          </Link>
          <div className="surface grid grid-cols-4 gap-4 rounded-lg border border-line px-[18px] py-4 text-[0.8125rem] text-muted">
            {r.codes_help.map((g) => (
              <div key={g.code}>
                <b className="mb-1 block text-fg">
                  {g.name} · <code className="text-xs">SF-{g.code}</code>
                </b>
                {g.subgroups.map((s) => (
                  <div key={s.number}>
                    <Tooltip
                      content={
                        <>
                          {rangeTip(s.name)}
                          <br />
                          <Link
                            to={rangeHref(rangeLabel(g.code, s.number))}
                            className="mt-1.5 inline-block font-medium text-fg underline underline-offset-2"
                          >
                            More about these codes
                          </Link>
                        </>
                      }
                    >
                      <Link
                        to={rangeHref(rangeLabel(g.code, s.number))}
                        className="text-muted no-underline hover:text-fg hover:underline"
                      >
                        <code className="text-xs">{s.number}s</code> {s.name}
                      </Link>
                    </Tooltip>
                  </div>
                ))}
              </div>
            ))}
          </div>
        </section>
      </div>
      <Footer r={r} />
    </>
  )
}

function NextSteps({ r, onJump }: { r: ReportData; onJump?: (key: string) => void }) {
  return r.summary ? (
    <BuiltInSteps steps={r.summary.next_steps} onJump={onJump} />
  ) : (
    <p className="text-[0.8438rem] text-muted">
      {r.fix_first.length ? 'Start with the Fix first list above.' : 'There is nothing to fix.'}
    </p>
  )
}
