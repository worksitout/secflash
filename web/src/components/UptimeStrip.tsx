// UptimeStrip: one bar per day (up to 90; past 30 the gaps narrow to 1px so the squares keep their
// width). Green is ok, orange partial, red down; hover for day and %.
// Uses: src/lib/uptime, src/lib/utils. Used by: UptimeDaysCard, Home app cards, monitoring.
import type { UptimeDay } from '@/api/types'
import { dayPercent, dayStatus, type DayStatus } from '@/lib/uptime'
import { cn } from '@/lib/utils'

const COLOUR: Record<DayStatus, string> = { ok: 'bg-ok', partial: 'bg-medium', down: 'bg-critical' }
const WORD: Record<DayStatus, string> = { ok: 'up all day', partial: 'short outage', down: 'down' }

function dayLabel(day: UptimeDay): string {
  const date = new Date(`${day.date}T00:00:00`).toLocaleDateString(undefined, {
    day: 'numeric',
    month: 'short',
  })
  const pct = dayPercent(day.down_minutes)
  const shown = pct === 100 ? '100%' : `${pct.toFixed(2)}%`
  return `${date}: ${shown} (${WORD[dayStatus(day.down_minutes)]})`
}

export function UptimeStrip({
  days,
  className,
  barClassName = 'h-8',
}: {
  days: UptimeDay[]
  className?: string
  barClassName?: string
}) {
  if (days.length === 0) return null
  return (
    <div
      role="img"
      aria-label={`Uptime for the last ${days.length} days`}
      className={cn('flex', days.length > 30 ? 'gap-px' : 'gap-[3px]', className)}
    >
      {days.map((d) => (
        <span
          key={d.date}
          title={dayLabel(d)}
          data-status={dayStatus(d.down_minutes)}
          data-testid="uptime-bar"
          className={cn(
            'min-w-0 flex-1 rounded-sm',
            COLOUR[dayStatus(d.down_minutes)],
            barClassName,
          )}
        />
      ))}
    </div>
  )
}
