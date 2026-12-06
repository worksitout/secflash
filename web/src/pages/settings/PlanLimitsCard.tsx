// PlanLimitsCard (Settings → General, admins only): the plan's limits and what is used of each,
// read-only. Renders nothing on an install nothing holds back, which is every self-hosted one.
// Uses: hooks-limits, ui/card. Used by: GeneralTab.
import { type PlanLimits, useLimits } from '@/api/hooks-limits'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'

/** The rows shown: only the limits that are set. */
export function limitRows(l: PlanLimits): [string, string][] {
  const rows: [string, string][] = []
  if (l.apps !== null) rows.push(['Apps', `${l.usage.apps} of ${l.apps}`])
  if (l.reports_per_day !== null)
    rows.push(['Reports in the last 24 hours', `${l.usage.reports_today} of ${l.reports_per_day}`])
  if (l.team_size !== null)
    rows.push(['People, with unused invite links', `${l.usage.people} of ${l.team_size}`])
  if (l.retention_days !== null) rows.push(['Raw data kept', `${l.retention_days} days at most`])
  if (!l.attack_checks) rows.push(['Attack-style checks', 'Not part of this plan'])
  return rows
}

export function PlanLimitsCard() {
  const limits = useLimits()
  if (!limits.data?.limited) return null
  return (
    <Card>
      <CardHeader>
        <CardTitle>Plan limits</CardTitle>
      </CardHeader>
      <CardBody>
        <dl className="grid grid-cols-[minmax(0,18rem)_1fr] gap-x-6 gap-y-2 text-sm">
          {limitRows(limits.data).map(([label, value]) => (
            <div key={label} className="contents">
              <dt className="text-muted">{label}</dt>
              <dd className="font-medium">{value}</dd>
            </div>
          ))}
        </dl>
      </CardBody>
    </Card>
  )
}
