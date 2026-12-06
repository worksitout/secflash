// ScanRow: one report as a row: status, what it covered (Full report, Custom report, Re-check,
// Code scan after a commit or the one check), who or what started it (the Started by labels), live progress line (queued:
// its place in the queue and rough wait), duration, age (exact time on hover). The whole row opens the report, which fills in live while it runs; a
// queued or running one also has a Cancel button. (A report is a scan in the API, hence the name.)
// A report a person named shows that name. The row has the shared ⋯ menu and right-click menu
// (RowMenu): Open, Rename in place, Delete (to Trash).
// ScanListHead is the matching column header. Uses: Ago, react-router, StatusBadge,
// ScanActions (Cancel), RowMenu, rowActions, lib/scanStatus, lib/scanFilters, lib/queueSpot,
// src/lib/utils.
// Used by: Reports pages, App Overview.
import { Link } from 'react-router'
import type { Scan } from '@/api/types'
import { RowMenu, RowMenuButton } from '@/components/RowMenu'
import { useReportRow } from '@/components/rowActions'
import { CancelScanButton } from '@/components/ScanActions'
import { StatusBadge } from '@/components/StatusBadge'
import { Ago } from '@/components/Ago'
import { reportKindLabel, startedByLabel } from '@/lib/scanFilters'
import { isLiveStatus } from '@/lib/scanStatus'
import { queueSpotText } from '@/lib/queueSpot'
import { duration } from '@/lib/utils'

export function ScanListHead({ showApp = true }: { showApp?: boolean }) {
  return (
    <div className="flex items-center gap-4 border-b border-line px-5 py-2 text-xs text-muted">
      <span className="w-24 shrink-0">Status</span>
      <span className="flex-1">Report</span>
      {showApp && <span className="w-40 shrink-0">App</span>}
      <span className="w-24 shrink-0 text-right">Duration</span>
      <span className="w-28 shrink-0 text-right">Started</span>
      <span className="w-32 shrink-0" />
    </div>
  )
}

export function ScanRow({ scan, showApp = true }: { scan: Scan; showApp?: boolean }) {
  const live = isLiveStatus(scan.status)
  const label = reportKindLabel(scan.kind, scan.commit_code_scan)
  const row = useReportRow(scan)
  const spot = scan.status === 'queued' ? queueSpotText(scan.queue_position, scan.eta_seconds) : ''
  // The row is one link (stretched over it with ::after); Cancel sits above it, so the two never
  // nest.
  return (
    <RowMenu actions={row.actions}>
      <div className="relative flex items-center gap-4 border-b border-line px-5 py-3 last:border-b-0 hover:bg-raised">
        <span className="w-24 shrink-0">
          <StatusBadge status={scan.status} />
        </span>
        <div className="min-w-0 flex-1">
          {row.rename ? (
            <div className="relative z-10">{row.rename}</div>
          ) : (
            <Link
              to={`/reports/${scan.id}`}
              className="block truncate font-medium text-fg no-underline after:absolute after:inset-0"
            >
              {scan.label || label}{' '}
              <span className="font-normal text-muted">({startedByLabel(scan.trigger)})</span>
            </Link>
          )}
          {spot ? (
            <div className="truncate text-xs text-muted">{spot}</div>
          ) : (
            live &&
            scan.progress && (
              <div className="truncate font-mono text-xs text-muted">{scan.progress}</div>
            )
          )}
          {scan.status === 'failed' && scan.error && (
            <div className="truncate font-mono text-xs text-critical">{scan.error}</div>
          )}
        </div>
        {showApp && (
          <div className="w-40 shrink-0 truncate text-sm text-muted">{scan.app_name}</div>
        )}
        <div className="w-24 shrink-0 text-right font-mono text-xs text-muted">
          {duration(scan.started_at, scan.finished_at)}
        </div>
        <div className="w-28 shrink-0 text-right text-xs text-muted">
          <Ago iso={scan.created_at} />
        </div>
        <div className="relative z-10 flex w-32 shrink-0 items-center justify-end gap-1">
          {live && <CancelScanButton scan={scan} small />}
          <RowMenuButton actions={row.actions} label={`More actions for ${scan.label || label}`} />
        </div>
      </div>
    </RowMenu>
  )
}
