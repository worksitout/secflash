// GeneralTab (Settings → General, admins only): the plan's limits when any are set
// (PlanLimitsCard), backup files (BackupsCard) and data retention: how long raw scan data is kept (30, 90 by default, 180 or 365
// days, or forever with a note that the database keeps growing; a window longer than the plan
// allows can't be picked), the worker's last cleanup (when, what) and what counts as raw, what is
// always kept and what has a fixed life (RetentionLists). A member sees the "Admins only" note.
// Uses: hooks-general, AdminOnly, EmptyState (StateNote), BackupsCard, PlanLimitsCard, RetentionLists, ui/*, lib/utils.
// Used by: SettingsPage.
import { useState } from 'react'
import { toast } from 'sonner'
import {
  type Retention,
  type RetentionDays,
  useRetention,
  useSaveRetention,
} from '@/api/hooks-general'
import { AdminOnlyNote, useIsAdmin } from '@/components/AdminOnly'
import { StateNote } from '@/components/EmptyState'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { dateTime, errorText } from '@/lib/utils'
import { BackupsCard } from './BackupsCard'
import { PlanLimitsCard } from './PlanLimitsCard'
import { RetentionLists } from './RetentionLists'

const CHOICES: [string, string][] = [
  ['30', '30 days'],
  ['90', '90 days'],
  ['180', '180 days'],
  ['365', '1 year'],
  ['forever', 'Forever'],
]

/** Names for the tables with a fixed life, which aren't in the raw rules. */
const FIXED_LABELS: Record<string, string> = {
  user_sessions: 'expired sessions',
  login_attempts: 'sign-in attempts',
  invites: 'old invite links',
  mcp_oauth_requests: 'unanswered MCP sign-ins',
  device_logins: 'editor and command-line sign-ins',
  preview_apps: 'expired previews',
  report_pdfs: 'report PDF files',
}

/** Whether the plan allows this window (max null: any). */
export const allowed = (value: string, max: number | null) =>
  max === null || (value !== 'forever' && Number(value) <= max)

const toChoice = (days: RetentionDays) => (days === null ? 'forever' : String(days))
const fromChoice = (v: string) => (v === 'forever' ? null : Number(v)) as RetentionDays

/** "Last cleanup: 17 Oct 2026, 03:12 · removed 120 check results, 40 log entries". */
export function cleanupText(r: Retention): string {
  const last = r.last_cleanup
  if (!last) return 'No cleanup yet. The worker runs one once a day.'
  const labels: Record<string, string> = {
    ...FIXED_LABELS,
    ...Object.fromEntries(r.raw.map((x) => [x.table, x.label.toLowerCase()])),
  }
  const parts = Object.entries(last.removed).map(
    ([table, n]) => `${n} ${labels[table] ?? table.replaceAll('_', ' ')}`,
  )
  const what = parts.length ? `removed ${parts.join(', ')}` : 'nothing was old enough to remove'
  return `Last cleanup: ${dateTime(last.at)} · ${what}.`
}

function RetentionCard({ data }: { data: Retention }) {
  const save = useSaveRetention()
  const [choice, setChoice] = useState(toChoice(data.days))
  const dirty = choice !== toChoice(data.days)

  return (
    <Card>
      <CardHeader>
        <CardTitle>Data retention</CardTitle>
      </CardHeader>
      <CardBody className="space-y-5">
        <form
          className="flex items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate(fromChoice(choice), {
              onSuccess: () => toast.success('Retention saved'),
              onError: (err) => toast.error(errorText(err)),
            })
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="retention">Keep raw report data</Label>
            <Select
              id="retention"
              className="w-44"
              value={choice}
              onValueChange={(v) => setChoice(v)}
            >
              {CHOICES.map(([value, label]) => (
                <option key={value} value={value} disabled={!allowed(value, data.max_days)}>
                  {label}
                  {value === String(data.default) ? ' (default)' : ''}
                  {allowed(value, data.max_days) ? '' : ' (not part of this plan)'}
                </option>
              ))}
            </Select>
          </div>
          <Button type="submit" disabled={!dirty || save.isPending}>
            Save
          </Button>
        </form>
        {choice === 'forever' && (
          <StateNote tone="attention">
            Nothing raw is removed, so the database keeps growing with every scan. Fine for a few
            apps; watch the disk on a small server.
          </StateNote>
        )}
        <p className="text-sm text-muted">{cleanupText(data)}</p>
        <RetentionLists data={data} />
      </CardBody>
    </Card>
  )
}

function RetentionLoader() {
  const r = useRetention()
  if (r.isLoading) return <CardSkeleton lines={5} />
  if (!r.data)
    return <p className="text-sm text-muted">{errorText(r.error, 'Could not load the setting')}</p>
  return <RetentionCard data={r.data} />
}

export function GeneralTab() {
  const admin = useIsAdmin()
  if (!admin) return <AdminOnlyNote>Ask an admin to change how long data is kept.</AdminOnlyNote>
  return (
    <div className="space-y-6">
      <PlanLimitsCard />
      <BackupsCard />
      <RetentionLoader />
    </div>
  )
}
