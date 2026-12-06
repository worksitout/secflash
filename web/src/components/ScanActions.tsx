// ScanActions: what a person can do with one report (a scan in the API), by its status. Cancel
// (queued or running: queued checks are dropped, the running one is stopped by the worker), Retry
// (failed, partly failed or cancelled: a new report with the same checks and options, opened at
// once; if it ran attack-style checks the attack warning comes first) and Delete (finished: asks
// first; its issues and their history stay; admins only, a member sees the hint).
// CancelScanButton is the Cancel on its own (the live report's head, small for report rows).
// Uses: hooks-scans, lib/scanStatus, ui/button, ui/dialog, sonner, react-router.
// Used by: report/RunProgress, report/RunDetails, ScanRow.
import { Ban, RotateCcw, Swords, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { useCancelScan, useDeleteScan, useRetryScan } from '@/api/hooks-scans'
import type { Scan } from '@/api/types'
import { AdminOnlyHint, useIsAdmin } from '@/components/AdminOnly'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/dialog'
import { attackChecks, canCancel, canDelete, canRetry } from '@/lib/scanStatus'
import { errorText } from '@/lib/utils'

export function CancelScanButton({ scan, small = false }: { scan: Scan; small?: boolean }) {
  const cancel = useCancelScan()
  if (scan.status === 'cancelling') {
    return (
      <Button variant="secondary" size={small ? 'sm' : 'default'} disabled>
        <Ban /> Cancelling…
      </Button>
    )
  }
  if (!canCancel(scan)) return null
  return (
    <Button
      variant="secondary"
      size={small ? 'sm' : 'default'}
      disabled={cancel.isPending}
      aria-label={small ? `Cancel report #${scan.id} of ${scan.app_name}` : undefined}
      onClick={() =>
        cancel.mutate(scan.id, {
          onSuccess: (s) =>
            toast.success(s.status === 'cancelled' ? 'Report cancelled' : 'Stopping the report…'),
          onError: (e) => toast.error(errorText(e)),
        })
      }
    >
      <Ban /> Cancel
    </Button>
  )
}

function RetryButton({ scan }: { scan: Scan }) {
  const retry = useRetryScan()
  const navigate = useNavigate()
  const [warn, setWarn] = useState(false)
  const attacks = attackChecks(scan)
  const go = () =>
    retry.mutate(scan.id, {
      onSuccess: (s) => {
        setWarn(false)
        toast.success('Report started again')
        navigate(`/reports/${s.id}`)
      },
      onError: (e) => toast.error(errorText(e)),
    })
  return (
    <>
      <Button
        variant="secondary"
        disabled={retry.isPending}
        onClick={() => (attacks.length ? setWarn(true) : go())}
      >
        <RotateCcw /> Retry
      </Button>
      <Dialog open={warn} onOpenChange={setWarn}>
        <DialogContent>
          <DialogTitle className="flex items-center gap-2">
            <Swords className="size-4 text-critical" aria-hidden /> Retry includes attacks
          </DialogTitle>
          <DialogDescription>
            This report ran {attacks.join(', ')}. They send real attacks or heavy traffic. Only run
            them against systems you own or are clearly authorized to test. You are responsible for
            how they are used.
          </DialogDescription>
          <div className="mt-5 flex justify-end gap-2">
            <DialogClose asChild>
              <Button variant="ghost">Cancel</Button>
            </DialogClose>
            <Button disabled={retry.isPending} onClick={go}>
              <RotateCcw /> Retry with attacks
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}

function DeleteButton({ scan, afterDelete }: { scan: Scan; afterDelete: string }) {
  const del = useDeleteScan()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button variant="destructive" onClick={() => setOpen(true)}>
        <Trash2 /> Delete
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogTitle>Delete this report?</DialogTitle>
          <DialogDescription>
            The report moves to Trash for 30 days. The issues it found, and their history, stay.
          </DialogDescription>
          <div className="mt-5 flex justify-end gap-2">
            <DialogClose asChild>
              <Button variant="ghost">Cancel</Button>
            </DialogClose>
            <Button
              variant="destructive"
              disabled={del.isPending}
              onClick={() =>
                del.mutate(scan.id, {
                  onSuccess: () => {
                    setOpen(false)
                    toast.success('Report moved to Trash')
                    navigate(afterDelete)
                  },
                  onError: (e) => toast.error(errorText(e)),
                })
              }
            >
              <Trash2 /> Delete report
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}

/** The header's buttons for one report. `afterDelete` is where to go once it is deleted. */
export function ScanActions({ scan, afterDelete }: { scan: Scan; afterDelete: string }) {
  const admin = useIsAdmin()
  return (
    <>
      <CancelScanButton scan={scan} />
      {canRetry(scan) && <RetryButton scan={scan} />}
      {canDelete(scan) &&
        (admin ? <DeleteButton scan={scan} afterDelete={afterDelete} /> : <AdminOnlyHint />)}
    </>
  )
}
