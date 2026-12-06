// The report's issue panel: one IssueSheet for the whole report, showing the row the store says is
// open. Its strip names the check and first seen; FindingBody fills it and FindingActions its footer.
// A row that the page lists on both devices
// is looked up by `find`, so the panel shows the device on screen. Closing puts focus back on the
// row's line. Marking as expected from here takes the row off the list too.
// Uses: IssueSheet, report (FindingBody, FindingRow, state, util), src/api/report.
// Used by: pages/reports/ReportPage, report/CompactReport.
import { useState, useSyncExternalStore } from 'react'
import type { Row } from '@/api/report'
import { IssueSheet } from '@/components/IssueSheet'
import { FindingActions, FindingBody } from './FindingBody'
import { RowTags } from './FindingRow'
import { setRowGone, useReportState } from './state'
import { rowDomId, seenText, SEV } from './util'

export function ReportSheet({
  find,
  appUrl,
}: {
  /** The row with this key, as the page shows it now. */
  find: (key: string) => Row | undefined
  appUrl: string
}) {
  const { open: store, gone } = useReportState()
  const key = useSyncExternalStore(store.subscribe, store.get, store.get)
  const row = key ? find(key) : undefined
  // The last row stays in the panel while it plays its closing fade.
  const [shown, setShown] = useState<Row | null>(null)
  if (row && row !== shown) setShown(row)
  const r = row ?? shown
  if (!r) return null
  return (
    <IssueSheet
      open={!!row}
      onOpenChange={(open) => {
        if (!open) store.set(null)
      }}
      returnFocus={() =>
        document.getElementById(rowDomId(r.key))?.querySelector<HTMLElement>('button[aria-expanded]')
      }
      code={r.code}
      severity={r.severity}
      label={SEV[r.severity as keyof typeof SEV]}
      title={r.title}
      where={r.where}
      status={r.status}
      tags={<RowTags row={r} />}
      meta={
        <>
          <span>{r.source_label}</span>
          <span>{seenText(r.first_seen)}</span>
        </>
      }
      footer={
        <FindingActions
          key={r.key}
          row={r}
          appUrl={appUrl}
          onGone={(isGone) => {
            setRowGone(gone, r.key, isGone)
            if (isGone) store.set(null)
          }}
        />
      }
    >
      <div data-finding-body>
        <FindingBody key={r.key} row={r} panel />
      </div>
    </IssueSheet>
  )
}
