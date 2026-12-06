// MachineHealthCard: how the box SecFlash runs on is doing right now: memory, swap, each disk, load
// and the biggest containers, from the reading the worker takes on its timer (Schedules). Says so when
// there's no reading yet or the newest one failed (the last good numbers stay on screen).
// Uses: Ago, EmptyState (StateNote), ui/card, auditData. Used by: ServerPage.
import { Link } from 'react-router'
import { Ago } from '@/components/Ago'
import { StateNote } from '@/components/EmptyState'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { cn } from '@/lib/utils'
import type { HealthReading } from './auditData'

const BIGGEST = 6

function barColor(pct: number): string {
  if (pct >= 95) return 'bg-critical'
  return pct >= 90 ? 'bg-medium' : 'bg-ok'
}

function Meter({ label, pct, note }: { label: string; pct: number; note: string }) {
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3 text-sm">
        <span className="font-medium text-fg">{label}</span>
        <span className="font-medium text-fg">{`${pct}%`}</span>
      </div>
      <div
        role="progressbar"
        aria-label={label}
        aria-valuenow={pct}
        aria-valuemin={0}
        aria-valuemax={100}
        className="mt-1 h-1.5 overflow-hidden rounded-full bg-track"
      >
        <div className={cn('h-full rounded-full', barColor(pct))} style={{ width: `${pct}%` }} />
      </div>
      <p className="mt-1 text-xs text-muted">{note}</p>
    </div>
  )
}

function upFor(seconds: number): string {
  const days = Math.floor(seconds / 86400)
  if (days >= 1) return `Up ${days} day${days === 1 ? '' : 's'}`
  const hours = Math.floor(seconds / 3600)
  return hours >= 1 ? `Up ${hours} hour${hours === 1 ? '' : 's'}` : 'Up less than an hour'
}

function Reading({ health }: { health: HealthReading }) {
  const { memory, swap, load, disks = [], containers = [], oom_kills: kills } = health
  return (
    <>
      <div className="grid grid-cols-3 gap-x-8 gap-y-4">
        {memory && (
          <Meter
            label="Memory"
            pct={memory.used_pct}
            note={`${memory.available_mb} MB free of ${memory.total_mb} MB`}
          />
        )}
        {swap && swap.total_mb > 0 && (
          <Meter label="Swap" pct={swap.used_pct} note={`${swap.total_mb} MB in total`} />
        )}
        {disks.map((d) => (
          <Meter
            key={d.mount}
            label={`Disk ${d.mount}`}
            pct={d.used_pct}
            note={`${d.total_gb} GB in total`}
          />
        ))}
      </div>
      <p className="mt-4 text-sm text-muted">
        {load && `Load ${load.one.toFixed(2)} on ${load.cpus} CPUs`}
        {typeof health.uptime_seconds === 'number' && ` · ${upFor(health.uptime_seconds)}`}
      </p>
      {!!kills && (
        <p className="mt-1 text-sm text-muted">
          {kills} process{kills === 1 ? '' : 'es'} killed for lack of memory since the last boot
        </p>
      )}
      {containers.length > 0 && (
        <div className="mt-4">
          <h3 className="text-xs text-muted">Biggest containers</h3>
          <ul className="mt-1 grid grid-cols-3 gap-x-8 gap-y-1 text-sm">
            {containers.slice(0, BIGGEST).map((c) => (
              <li key={c.name} className="flex justify-between gap-3">
                <span className="truncate font-mono text-xs leading-5">{c.name}</span>
                <span className="shrink-0 text-muted">{c.memory_mb} MB</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </>
  )
}

export function MachineHealthCard({
  server,
}: {
  server: { health: Record<string, unknown>; health_at: string | null }
}) {
  const health = server.health as HealthReading
  const hasReading = !!(health.memory || health.disks?.length)
  return (
    <Card role="region" aria-label="Machine health" className="mb-4">
      <CardHeader>
        <CardTitle>Machine health</CardTitle>
        {server.health_at && (
          <span className="text-xs text-muted">
            <Ago iso={server.health_at} prefix="Read " />
          </span>
        )}
      </CardHeader>
      <CardBody>
        {health.error && (
          <div className="mb-3">
            <StateNote tone="error">The newest reading failed: {health.error}</StateNote>
          </div>
        )}
        {hasReading ? (
          <Reading health={health} />
        ) : (
          <p className="text-sm text-muted">
            No reading yet. SecFlash reads this every five minutes (you can change that under
            Monitoring, Schedules) once the inside checks are on.{' '}
            <Link to="/docs/server-inside-checks">How to turn on inside checks</Link>
          </p>
        )}
      </CardBody>
    </Card>
  )
}
