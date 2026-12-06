// IssueSnooze: the Snooze button of an issue panel and its dialog; on a snoozed issue the button is
// "Open now". Snoozing hides the issue until the day (the toast says so, with Undo) and the lists
// refresh behind it. Not for uptime issues, which close by themselves.
// Uses: api/snooze, SnoozeDialog, ui/button, sonner, lucide-react, lib/utils. Used by: IssueRow.
import { AlarmClock, RotateCcw } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { reopenIssues, snoozeIssues } from '@/api/snooze'
import type { Finding } from '@/api/types'
import { SnoozeDialog } from '@/components/SnoozeDialog'
import { Button } from '@/components/ui/button'
import { dateOnly, errorText } from '@/lib/utils'

export function IssueSnooze({ issue }: { issue: Finding }) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const ids = [issue.id]

  if (issue.status === 'snoozed')
    return (
      <Button
        size="sm"
        variant="secondary"
        onClick={() => void reopenIssues(ids).catch((e: unknown) => toast.error(errorText(e)))}
      >
        <RotateCcw /> Open now
      </Button>
    )
  if (issue.status !== 'open' || issue.source === 'uptime') return null

  function submit(until: string, reason: string) {
    setBusy(true)
    snoozeIssues(ids, until, reason)
      .then(() => {
        setOpen(false)
        toast.success(`Snoozed until ${dateOnly(`${until}T12:00:00Z`)}`, {
          action: {
            label: 'Undo',
            onClick: () => void reopenIssues(ids).catch((e: unknown) => toast.error(errorText(e))),
          },
        })
      })
      .catch((e: unknown) => toast.error(errorText(e)))
      .finally(() => setBusy(false))
  }

  return (
    <>
      <Button size="sm" variant="secondary" onClick={() => setOpen(true)}>
        <AlarmClock /> Snooze
      </Button>
      <SnoozeDialog key={String(open)} open={open} onOpenChange={setOpen} busy={busy} onSubmit={submit} />
    </>
  )
}
