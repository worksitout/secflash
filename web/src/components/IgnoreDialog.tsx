// IgnoreDialog: asks why before an issue (or several, one reason for all) is ignored; it stays
// hidden until reopened.
// Uses: ui/dialog, ui/button, ui/input. Used by: pages/issues/IssuePage, report/FindingRow,
// IssueBulkActions.
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/dialog'
import { Textarea } from '@/components/ui/input'

export function IgnoreDialog({
  open,
  onOpenChange,
  onSubmit,
  busy,
  count = 1,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  onSubmit: (reason: string) => void
  busy: boolean
  /** How many issues it ignores at once (one reason for all). */
  count?: number
}) {
  const [reason, setReason] = useState('')
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogTitle>{count === 1 ? 'Ignore this issue' : `Ignore ${count} issues`}</DialogTitle>
        <DialogDescription>
          {count === 1
            ? 'Say why. It stays hidden until you reopen it.'
            : 'Say why, once for all of them. They stay hidden until you reopen them.'}
        </DialogDescription>
        <Textarea
          aria-label="Reason"
          rows={3}
          className="mt-4"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
        <div className="mt-4 flex justify-end gap-2">
          <DialogClose asChild>
            <Button variant="ghost">Cancel</Button>
          </DialogClose>
          <Button disabled={busy || !reason.trim()} onClick={() => onSubmit(reason.trim())}>
            Ignore
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
