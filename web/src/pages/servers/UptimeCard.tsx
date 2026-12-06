// UptimeCard: whether another server answers, from Gatus's plain TCP check every minute, and its
// uptime over 24 hours, 7 days and 30 days. The box SecFlash runs on doesn't get one: when it's
// down, so is the check. Uses: hooks-servers, EmptyState (StateNote), ui/card. Used by: ServerPage.
import { useServerUptime } from '@/api/hooks-servers'
import { StateNote } from '@/components/EmptyState'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'

type Uptime = {
  available?: boolean
  known?: boolean
  healthy?: boolean
  error?: string
  uptime?: Record<string, number | null>
}

const PERIODS: [string, string][] = [
  ['24h', '24 hours'],
  ['7d', '7 days'],
  ['30d', '30 days'],
]

const percent = (v: number) => `${Number((v * 100).toFixed(2))}%`

export function UptimeCard({ serverId }: { serverId: number }) {
  const uptime = useServerUptime(serverId).data as Uptime | undefined
  return (
    <Card role="region" aria-label="Uptime" className="mb-4">
      <CardHeader>
        <CardTitle>Uptime</CardTitle>
      </CardHeader>
      <CardBody>
        {!uptime ? (
          <p className="text-sm text-muted">Loading…</p>
        ) : !uptime.available ? (
          <StateNote tone="error">
            Uptime can't be read{uptime.error ? `: ${uptime.error}` : ''}.
          </StateNote>
        ) : !uptime.known ? (
          <p className="text-sm text-muted">Waiting for the first check, which comes within a minute.</p>
        ) : (
          <div className="flex items-baseline gap-8">
            <StateNote tone={uptime.healthy ? 'good' : 'error'}>
              {uptime.healthy ? 'Answering' : 'Not answering'}
            </StateNote>
            {PERIODS.map(([key, label]) => {
              const value = uptime.uptime?.[key]
              return typeof value === 'number' ? (
                <span key={key} className="text-sm text-muted">
                  <span className="font-medium text-fg">{percent(value)}</span> over {label}
                </span>
              ) : null
            })}
          </div>
        )}
      </CardBody>
    </Card>
  )
}
