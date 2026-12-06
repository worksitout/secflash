// IssueBulkActions: what can be done to the ticked issues, inside the BulkBar. Re-check (one
// re-check per app and check; uptime and attack-style checks are skipped by the API), Ignore…
// (one reason for all, critical issues too), Mark as expected (with an Undo on its toast), Snooze…
// (until one day, with an Undo), Assign to a person (or Nobody), Reopen and Mark as fixed. Only the actions that fit the picked issues show. A toast says what happened
// and what was skipped and why.
// Uses: hooks-issues (useBulkIssues), hooks-team (usePeople), api/expected, api/snooze, IgnoreDialog,
// SnoozeDialog, ui/button, ui/input, sonner.
// Used by: IssueList, IssuesPage.
import { AlarmClock, CheckCheck, EyeOff, RotateCcw, RefreshCw, ThumbsUp } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { setIssuesExpected } from '@/api/expected'
import { reopenIssues } from '@/api/snooze'
import type { Finding } from '@/api/types'
import { type BulkAction, type BulkExtra, type BulkResult, useBulkIssues } from '@/api/hooks-issues'
import { usePeople } from '@/api/hooks-team'
import { IgnoreDialog } from '@/components/IgnoreDialog'
import { SnoozeDialog } from '@/components/SnoozeDialog'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/select'
import { errorText } from '@/lib/utils'

const DONE: Record<BulkAction, string> = {
  recheck: 'Re-check started for',
  ignore: 'Ignored',
  expect: 'Marked as expected:',
  reopen: 'Reopened',
  fix: 'Marked fixed:',
  snooze: 'Snoozed',
  assign: 'Assigned',
  unassign: 'Unassigned',
}

/** "Ignored 3 issues. 1 skipped: already ignored." */
export function bulkMessage(action: BulkAction, r: BulkResult): string {
  const n = (k: number) => `${k} issue${k === 1 ? '' : 's'}`
  let msg = `${DONE[action]} ${n(r.changed)}`
  if (action === 'recheck' && r.scan_ids?.length) {
    msg += ` (${r.scan_ids.length} re-check${r.scan_ids.length === 1 ? '' : 's'})`
  }
  msg += '.'
  const skipped = r.skipped ?? []
  if (skipped.length) {
    const why = [...new Set(skipped.map((s) => s.reason))].slice(0, 2).join('; ')
    msg += ` ${skipped.length} skipped: ${why}.`
  }
  return msg
}

export function IssueBulkActions({
  issues,
  onDone,
}: {
  /** The ticked issues. */
  issues: Finding[]
  onDone: () => void
}) {
  const bulk = useBulkIssues()
  const [ignoring, setIgnoring] = useState(false)
  const [snoozing, setSnoozing] = useState(false)
  const people = usePeople()
  const canRecheck = issues.some((i) => i.source !== 'uptime')
  const canReopen = issues.some((i) => i.status !== 'open')
  const canFix = issues.some((i) => i.status !== 'fixed')
  const canIgnore = issues.some((i) => i.status !== 'ignored')
  const canExpect = issues.some((i) => i.status === 'open' && i.source !== 'uptime')
  const canSnooze = issues.some((i) => i.status === 'open' && i.source !== 'uptime')

  /** Puts back the ones this action changed, from the toast. */
  function undoFor(action: BulkAction, r: BulkResult) {
    const skipped = new Set((r.skipped ?? []).map((s) => s.id))
    const ids = issues.map((i) => i.id).filter((id) => !skipped.has(id))
    return {
      label: 'Undo',
      onClick: () =>
        void (action === 'snooze' ? reopenIssues(ids) : setIssuesExpected(ids, false)).catch(
          (e: unknown) => toast.error(errorText(e)),
        ),
    }
  }

  function run(action: BulkAction, reason = '', extra?: BulkExtra) {
    bulk.mutate(
      { action, ids: issues.map((i) => i.id), reason, extra },
      {
        onSuccess: (r) => {
          if (r.changed && (action === 'expect' || action === 'snooze'))
            toast.success(bulkMessage(action, r), { action: undoFor(action, r) })
          else if (r.changed) toast.success(bulkMessage(action, r))
          else toast(bulkMessage(action, r))
          setIgnoring(false)
          setSnoozing(false)
          onDone()
        },
        onError: (e) => toast.error(errorText(e)),
      },
    )
  }

  const busy = bulk.isPending
  return (
    <>
      {canRecheck && (
        <Button variant="ghost" size="sm" disabled={busy} onClick={() => run('recheck')}>
          <RefreshCw /> Re-check
        </Button>
      )}
      {canIgnore && (
        <Button variant="ghost" size="sm" disabled={busy} onClick={() => setIgnoring(true)}>
          <EyeOff /> Ignore…
        </Button>
      )}
      {canExpect && (
        <Button variant="ghost" size="sm" disabled={busy} onClick={() => run('expect')}>
          <ThumbsUp /> Mark as expected
        </Button>
      )}
      {canSnooze && (
        <Button variant="ghost" size="sm" disabled={busy} onClick={() => setSnoozing(true)}>
          <AlarmClock /> Snooze…
        </Button>
      )}
      <Select
        aria-label="Assign to"
        className="h-8 w-36"
        disabled={busy}
        value=""
        placeholder="Assign to…"
        onValueChange={(v) => {
          if (v === 'none') run('unassign')
          else if (v) run('assign', '', { assignee_id: Number(v) })
        }}
      >
        <option value="none">Nobody</option>
        {people.data?.map((p) => (
          <option key={p.id} value={p.id}>
            {p.name}
          </option>
        ))}
      </Select>
      {canReopen && (
        <Button variant="ghost" size="sm" disabled={busy} onClick={() => run('reopen')}>
          <RotateCcw /> Reopen
        </Button>
      )}
      {canFix && (
        <Button variant="ghost" size="sm" disabled={busy} onClick={() => run('fix')}>
          <CheckCheck /> Mark as fixed
        </Button>
      )}
      <SnoozeDialog
        key={`snooze-${snoozing}`}
        open={snoozing}
        onOpenChange={setSnoozing}
        busy={busy}
        count={issues.length}
        onSubmit={(until, reason) => run('snooze', reason, { until })}
      />
      <IgnoreDialog
        key={String(ignoring)}
        open={ignoring}
        onOpenChange={setIgnoring}
        busy={busy}
        count={issues.length}
        onSubmit={(reason) => run('ignore', reason)}
      />
    </>
  )
}
