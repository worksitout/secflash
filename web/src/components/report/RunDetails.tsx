// How a report's run went, check by check. RunDetailsButton is the report header's "Run details":
// a pop-up with the status, what the report covered, who started it, when it was queued, started
// and finished, the run's own error, each check (RunChecks), links to the Logs and the app's
// issues, and Retry and Delete. RunChecks is the per-check table: status, how long it took, what
// it found, the first line of a failed check's error (all of it on hover) and Run again for a
// failed check (a new report of that one check). The pop-up loads the run only when opened.
// Uses: hooks (useScan, useStartScan), ScanActions, StatusBadge, ui/button, ui/dialog,
// lib/scanFilters, lib/utils, api/types.
// Used by: pages/reports/ReportPage (header actions), report/RunProgress (nothing finished).
import { ListChecks, RotateCcw } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { toast } from 'sonner'
import { useScan, useStartScan } from '@/api/hooks'
import type { ScanDetail, ScanJob } from '@/api/types'
import { ScanActions } from '@/components/ScanActions'
import { StatusBadge } from '@/components/StatusBadge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { reportKindLabel, startedByLabel } from '@/lib/scanFilters'
import { dateTime, duration, errorText } from '@/lib/utils'

interface Counts {
  new: number
  fixed: number
  came_back: number
  still_open: number
}

/** "2 new, 1 fixed": what one check changed in this run ("" when nothing). */
function found(c: Counts | undefined): string {
  if (!c) return ''
  const parts = [
    c.new && `${c.new} new`,
    c.came_back && `${c.came_back} came back`,
    c.fixed && `${c.fixed} fixed`,
  ].filter(Boolean)
  return parts.length ? parts.join(', ') : c.still_open ? `${c.still_open} still open` : 'Nothing'
}

/** How long a check ran (or has been running); empty while it waits. */
function took(j: ScanJob): string {
  if (!j.started_at) return ''
  if (j.status === 'running') return duration(j.started_at, null)
  return j.finished_at ? duration(j.started_at, j.finished_at) : ''
}

function RunAgain({ appId, job }: { appId: number; job: ScanJob }) {
  const start = useStartScan()
  const navigate = useNavigate()
  return (
    <Button
      size="sm"
      variant="secondary"
      disabled={start.isPending}
      aria-label={`Run ${job.label} again`}
      onClick={() =>
        start.mutate(
          { appId, kinds: [job.kind] },
          {
            onSuccess: (s) => {
              toast.success(`${job.label} started again`)
              navigate(`/reports/${s.id}`)
            },
            onError: (e) => toast.error(errorText(e)),
          },
        )
      }
    >
      <RotateCcw /> Run again
    </Button>
  )
}

export function RunChecks({ scan }: { scan: ScanDetail }) {
  const checks = (scan.summary as { checks?: Record<string, Counts> }).checks ?? {}
  if (scan.jobs.length === 0)
    return <p className="p-4 text-[0.8438rem] text-muted">No checks were queued.</p>
  return (
    <table className="w-full text-left text-[0.8438rem]">
      <thead className="text-xs text-muted">
        <tr className="border-b border-line">
          <th className="py-2 pl-4 font-medium">Check</th>
          <th className="py-2 font-medium">Status</th>
          <th className="px-3 py-2 font-medium whitespace-nowrap">Took</th>
          <th className="px-3 py-2 font-medium">Found</th>
          <th className="py-2 pr-4" />
        </tr>
      </thead>
      <tbody>
        {scan.jobs.map((j, i) => (
          <tr key={`${j.kind}-${i}`} className="border-b border-line align-top last:border-b-0">
            <td className="py-2.5 pl-4">
              {j.label}
              {j.status === 'failed' && j.last_error && (
                <div
                  className="mt-0.5 max-w-md truncate font-mono text-xs text-critical"
                  title={j.last_error}
                >
                  {j.last_error.split('Traceback')[0].trim() || 'It stopped with an error.'}
                </div>
              )}
              {j.status === 'done' && j.attempts > 1 && (
                <div className="mt-0.5 text-xs text-muted">Took {j.attempts} tries.</div>
              )}
            </td>
            <td className="py-2.5">
              <StatusBadge status={j.status} />
            </td>
            <td className="px-3 py-2.5 font-mono text-xs whitespace-nowrap text-muted">
              {took(j) || '-'}
            </td>
            <td className="px-3 py-2.5 text-muted">{found(checks[j.kind]) || '-'}</td>
            <td className="py-2 pr-4 text-right">
              {j.status === 'failed' && <RunAgain appId={scan.app_id} job={j} />}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function When({ label, iso }: { label: string; iso: string | null | undefined }) {
  return (
    <div className="flex items-baseline gap-1.5">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="text-[0.8438rem]">{iso ? dateTime(iso) : 'not yet'}</dd>
    </div>
  )
}

function RunDetailsBody({ scanId }: { scanId: number }) {
  const scan = useScan(scanId)
  const s = scan.data
  if (scan.isLoading) return <p className="text-[0.8438rem] text-muted">Loading…</p>
  if (!s) return <p className="text-[0.8438rem] text-critical">{errorText(scan.error)}</p>
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-3 text-[0.8438rem]">
        <StatusBadge status={s.status} />
        <span>{reportKindLabel(s.kind)}</span>
        <span className="text-muted">Started by: {startedByLabel(s.trigger)}</span>
      </div>
      <dl className="flex flex-wrap gap-x-6 gap-y-1">
        <When label="Queued" iso={s.created_at} />
        <When label="Started" iso={s.started_at} />
        <When label="Finished" iso={s.finished_at} />
        <div className="flex items-baseline gap-1.5">
          <dt className="text-xs text-muted">Took</dt>
          <dd className="font-mono text-[0.8438rem]">
            {duration(s.started_at, s.finished_at) || '-'}
          </dd>
        </div>
      </dl>
      {s.error && (
        <p className="font-mono text-xs break-words text-critical" role="note">
          {s.error}
        </p>
      )}
      <div className="max-h-[50vh] overflow-auto rounded-md border border-line">
        <RunChecks scan={s} />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Link to={`/settings/logs?type=scans&app=${s.app_id}`} className="text-[0.8125rem]">
          Logs of this app
        </Link>
        <span className="text-muted" aria-hidden>
          ·
        </span>
        <Link to={`/issues?app=${s.app_id}`} className="text-[0.8125rem]">
          Issues of this app
        </Link>
        <div className="ml-auto flex gap-2">
          <ScanActions scan={s} afterDelete={`/apps/${s.app_id}/reports`} />
        </div>
      </div>
    </div>
  )
}

/** The header's "Run details" button and its pop-up. */
export function RunDetailsButton({ scanId }: { scanId: number }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button variant="secondary" onClick={() => setOpen(true)} aria-haspopup="dialog">
        <ListChecks /> Run details
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-3xl">
          <DialogTitle>Run details</DialogTitle>
          <DialogDescription className="mb-4">How each check of this report ran.</DialogDescription>
          {open && <RunDetailsBody scanId={scanId} />}
        </DialogContent>
      </Dialog>
    </>
  )
}
