// SnoozeDialog: asks until when before an issue (or several) is snoozed: tomorrow, in a week, in a
// month or a day you pick, with a short reason if you like. A snoozed issue is hidden like an
// ignored one and opens again by itself on that day, or at once if it gets worse. Days are counted
// the way the server counts them (UTC), so "tomorrow" is never refused.
// Uses: ui/dialog, ui/button, ui/input, lib/utils (dateOnly). Used by: IssueRow, IssuePage,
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
import { Input } from '@/components/ui/input'
import { cn, dateOnly } from '@/lib/utils'

/** The day `days` from today, as YYYY-MM-DD (UTC, like the server). */
export function dayFromToday(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10)
}

const CHOICES = [
  ['Tomorrow', 1],
  ['In a week', 7],
  ['In a month', 30],
] as const

export function SnoozeDialog({
  open,
  onOpenChange,
  onSubmit,
  busy,
  count = 1,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  onSubmit: (until: string, reason: string) => void
  busy: boolean
  /** How many issues it snoozes at once. */
  count?: number
}) {
  const [until, setUntil] = useState(dayFromToday(7))
  const [reason, setReason] = useState('')
  const valid = until >= dayFromToday(1) && until <= dayFromToday(366)
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogTitle>{count === 1 ? 'Snooze this issue' : `Snooze ${count} issues`}</DialogTitle>
        <DialogDescription>
          Hidden until the day you pick, then open again. It comes back sooner if it gets worse.
        </DialogDescription>
        <div className="mt-4 flex flex-wrap gap-2">
          {CHOICES.map(([label, days]) => (
            <Button
              key={days}
              type="button"
              size="sm"
              variant="secondary"
              aria-pressed={until === dayFromToday(days)}
              className={cn(until === dayFromToday(days) && 'state-on')}
              onClick={() => setUntil(dayFromToday(days))}
            >
              {label}
            </Button>
          ))}
          <Input
            type="date"
            aria-label="Pick a date"
            className="w-44"
            min={dayFromToday(1)}
            max={dayFromToday(366)}
            value={until}
            onChange={(e) => setUntil(e.target.value)}
          />
        </div>
        <Input
          aria-label="Reason (optional)"
          placeholder="Reason (optional)"
          maxLength={500}
          className="mt-3"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
        <div className="mt-4 flex justify-end gap-2">
          <DialogClose asChild>
            <Button variant="ghost">Cancel</Button>
          </DialogClose>
          <Button disabled={busy || !valid} onClick={() => onSubmit(until, reason.trim())}>
            {valid ? `Snooze until ${dateOnly(`${until}T12:00:00Z`)}` : 'Pick a day'}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
