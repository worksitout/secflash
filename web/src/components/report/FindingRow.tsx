// One finding in the report as a single line (IssueLine: ID, title, its marks with the confidence
// level as a word, location, severity) that opens
// the shared panel (report/ReportSheet) through the report store. The full body is rendered here
// only while the page prints (Download PDF, Ctrl+P), so the PDF has every finding written out. Mark
// as expected sits in the row's reserved column on hover or keyboard focus, and takes every finding
// the row stands for along, its "also found by" repeats too.
// Uses: report (FindingBody, state, util), IssueLine, MarkExpected, src/api/report.
// Used by: report/Subgroup, report/CompactReport.
import { memo } from 'react'
import type { Row } from '@/api/report'
import { IssueLine, RowTag } from '@/components/IssueLine'
import { IssueExpectedAction } from '@/components/MarkExpected'
import { confidenceLabel, isConfidence } from '@/lib/confidence'
import { cn } from '@/lib/utils'
import { FindingBody } from './FindingBody'
import { setRowGone, useGone, useIs, usePrintsBody, useReportState } from './state'
import { SEV } from './util'

/** A finding's marks, on its row and in its panel. */
export function RowTags({ row }: { row: Row }) {
  return (
    <>
      {row.is_new && <RowTag>New</RowTag>}
      {row.possible && <RowTag>Possible</RowTag>}
      {isConfidence(row.confidence) && (
        <RowTag title={[row.confidence_reason, row.confidence_hint].filter(Boolean).join(' ')}>
          {confidenceLabel(row.confidence)}
        </RowTag>
      )}
    </>
  )
}

/** One finding row. Its open state comes from the report store, so opening a row re-renders only
 * the row that opens and the one that closes. */
export const FindingRow = memo(function FindingRow({ row, domId }: { row: Row; domId?: string }) {
  const { open: store, flash, gone } = useReportState()
  const open = useIs(store, row.key)
  // Just jumped to (from Fix first, the severity list or What changed): a brief highlight.
  const flashing = useIs(flash, row.key)
  const isGone = useGone(gone, row.key)
  const printing = usePrintsBody(row.key)
  if (isGone) return null
  return (
    <div
      id={domId}
      data-open={open}
      data-finding-row
      data-flash={flashing || undefined}
      className={cn(
        'scroll-mt-20 transition-shadow duration-500',
        flashing && 'shadow-[inset_0_0_0_2px_var(--accent)]',
      )}
    >
      <IssueLine
        code={row.code}
        title={row.title}
        where={row.where}
        severity={row.severity}
        label={SEV[row.severity as keyof typeof SEV]}
        tags={
          <>
            <RowTags row={row} />
            {row.status === 'fixed' && <RowTag>Fixed</RowTag>}
          </>
        }
        open={open}
        onOpen={() => store.set(row.key)}
        className="pl-4"
        action={
          <IssueExpectedAction
            ids={[...row.finding_ids, ...(row.also_ids ?? [])]}
            status={row.status}
            onGone={(g) => setRowGone(gone, row.key, g)}
          />
        }
      />
      {printing && (
        <div data-print-show data-finding-body>
          <FindingBody row={row} />
        </div>
      )}
    </div>
  )
})
