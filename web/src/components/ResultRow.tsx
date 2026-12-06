// ResultRow: one server audit or Cloud finding as a single line (IssueLine: its SF code, title, where,
// severity) with Mark as expected; what it means and the fix are in the panel it opens (IssueSheet).
// ExpectedResults: the ones marked, folded under one line, each with Bring back. These results are
// JSON lists rebuilt on every run, so a mark goes by scope, check and location, not by row.
// Uses: api/expected, IssueLine, IssueSheet, MarkExpected, lib/utils.
// Used by: pages/servers/AuditCard, pages/cloud/ProviderDetail.
import { useRef, useState } from 'react'
import { setResultExpected } from '@/api/expected'
import { IssueLine } from '@/components/IssueLine'
import { IssueDetails, IssueSheet } from '@/components/IssueSheet'
import { bringBack, markWithUndo, RowAction } from '@/components/MarkExpected'
import { cn } from '@/lib/utils'

export interface Result {
  check_id: string
  /** Its SF code (core/codes); the API sends one with every result. */
  code?: string
  severity: string
  title: string
  location: string
  summary?: string
  fix?: string
  evidence?: Record<string, unknown>
}

export function ResultRow({
  scope,
  item,
  expected = false,
}: {
  /** "server:<id>" or "cloud:<provider>". */
  scope: string
  item: Result
  /** Already marked: offers Bring back. */
  expected?: boolean
}) {
  const [gone, setGone] = useState(false)
  const [open, setOpen] = useState(false)
  const button = useRef<HTMLButtonElement>(null)
  if (gone) return null
  const set = (on: boolean) => setResultExpected(scope, item, on)
  // The panel stays shut when Undo or a refused mark brings the row back.
  const leave = (isGone: boolean) => {
    setGone(isGone)
    if (isGone) setOpen(false)
  }
  const act = () => (expected ? bringBack(set, leave) : markWithUndo(set, leave))
  return (
    <>
      <IssueLine
        code={item.code}
        title={item.title}
        where={item.location}
        severity={item.severity}
        open={open}
        onOpen={() => setOpen(true)}
        buttonRef={button}
        className="pl-5"
        action={<RowAction back={expected} onClick={act} />}
      />
      <IssueSheet
        open={open}
        onOpenChange={setOpen}
        returnFocus={() => button.current}
        code={item.code}
        severity={item.severity}
        title={item.title}
        where={item.location}
        status={expected ? 'expected' : 'open'}
        footer={<RowAction back={expected} labelled onClick={act} />}
      >
        <IssueDetails
          code={item.code}
          summary={item.summary}
          fix={item.fix}
          evidence={
            item.evidence && {
              evidence: item.evidence,
              check_id: item.check_id,
              source: item.check_id,
              locations: [item.location],
              count: 1,
            }
          }
        />
      </IssueSheet>
    </>
  )
}

export const resultKey = (f: Result) => `${f.check_id}|${f.location}`

export function ExpectedResults({
  scope,
  items,
  className,
}: {
  scope: string
  items: Result[]
  className?: string
}) {
  if (items.length === 0) return null
  return (
    <details className={cn('mt-3 border-t border-line pt-3 text-sm', className)}>
      <summary className="cursor-pointer text-muted hover:text-fg">
        Marked as expected ({items.length})
      </summary>
      <div className="-mx-5 mt-3 divide-y divide-line">
        {items.map((f) => (
          <ResultRow key={resultKey(f)} scope={scope} item={f} expected />
        ))}
      </div>
    </details>
  )
}
