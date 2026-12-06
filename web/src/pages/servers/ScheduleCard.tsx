// ScheduleCard: how often a server's outside-in audit runs by itself (off, daily, weekly,
// monthly), saved as soon as it changes, and when the next one is due.
// Admins only: a member sees it locked with the hint.
// Uses: hooks-servers (useUpdateServer), AdminOnly, lib/schedules, lib/utils (dateTime), ui/card,
// ui/input.
// Used by: ServerPage.
import { toast } from 'sonner'
import type { components } from '@/api/schema'
import { useUpdateServer } from '@/api/hooks-servers'
import { AdminOnlyHint, useIsAdmin } from '@/components/AdminOnly'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { nextRun, scheduleOptions } from '@/lib/schedules'
import { dateTime, errorText } from '@/lib/utils'

type Server = components['schemas']['ServerOut']

function hint(server: Server): string {
  if (server.schedule_hours <= 0) return 'Audits run only when you start one.'
  const next = nextRun(server.last_audit_at, server.schedule_hours)
  if (!next) return 'Starts after the first audit you run yourself.'
  const when = dateTime(next.toISOString())
  return `Next audit: ${when}. New issues since the last audit alert you.`
}

export function ScheduleCard({ server }: { server: Server }) {
  const update = useUpdateServer()
  const admin = useIsAdmin()
  return (
    <Card className="mb-4">
      <CardHeader>
        <CardTitle>Schedule</CardTitle>
        {!admin && <AdminOnlyHint />}
      </CardHeader>
      <CardBody className="space-y-1.5">
        <Label htmlFor="server-schedule">Audit this server</Label>
        <Select
          id="server-schedule"
          className="w-48"
          value={server.schedule_hours}
          disabled={update.isPending || !admin}
          onValueChange={(v) =>
            update.mutate(
              { id: server.id, schedule_hours: Number(v) },
              {
                onSuccess: () => toast.success('Schedule saved'),
                onError: (err) => toast.error(errorText(err)),
              },
            )
          }
        >
          {scheduleOptions(server.schedule_hours).map((o) => (
            <option key={o.hours} value={o.hours}>
              {o.label}
            </option>
          ))}
        </Select>
        <p className="text-xs text-muted">{hint(server)}</p>
      </CardBody>
    </Card>
  )
}
