// The compact report for a re-check or a scan of one check: the calm head ("Re-check: fixed",
// "Re-check: still open" or "Single check: ..."), how the check ended when that wasn't clean, the
// finding(s) as rows that open the issue panel, what passed, What ran and the footer. No tabs,
// overview or Fix first.
// Uses: report (ReportHead, FindingRow, ReportSheet, Outcome, Subgroup.Passed, ReportBottom),
// src/api/report.
// Used by: pages/reports/ReportPage.
import { CircleCheck } from 'lucide-react'
import type { ReportData } from '@/api/report'
import { FindingRow } from './FindingRow'
import { OutcomeNotice } from './Outcome'
import { Footer, WhatRan } from './ReportBottom'
import { ReportHead } from './ReportHead'
import { ReportSheet } from './ReportSheet'
import { Passed } from './Subgroup'
import { rowDomId, subsOf } from './util'

export function CompactReport({ r }: { r: ReportData }) {
  const bad = r.ran.filter((x) => x.outcome.kind !== 'done')
  const passed = [
    ...new Set(r.groups.flatMap((g) => subsOf(g).flatMap((s) => (s.ran ? s.passed : [])))),
  ]
  const recheck = r.scan.kind === 'recheck'
  return (
    <>
      <ReportHead r={r} title={r.report.title} />
      <section aria-label="Findings" className="mb-11">
        <div className="surface divide-y divide-line overflow-hidden rounded-lg border border-line">
          {bad.map((x) => (
            <OutcomeNotice key={x.kind} outcome={x.outcome} appId={r.app.id} />
          ))}
          {r.compact_rows.map((row) => (
            <FindingRow key={row.key} row={row} domId={rowDomId(row.key)} />
          ))}
          {r.compact_rows.length === 0 && bad.length === 0 && (
            <div className="flex items-center gap-2 px-4 py-3.5 text-[0.8438rem]">
              <CircleCheck className="size-4 text-ok" aria-hidden />
              {recheck ? 'The issue is gone.' : 'Nothing found.'}
            </div>
          )}
          {!recheck && passed.length > 0 && (
            <Passed items={passed} defaultOpen={r.compact_rows.length === 0} />
          )}
        </div>
      </section>
      <WhatRan r={r} />
      <Footer r={r} />
      <ReportSheet
        find={(key) => r.compact_rows.find((x) => x.key === key)}
        appUrl={r.app.url ?? r.app.repo ?? ''}
      />
    </>
  )
}
