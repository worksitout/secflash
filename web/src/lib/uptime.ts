// Uptime helpers: colour class of one day (ok, partial, down), percentage formatting, and how often
// Gatus checks an app (checkEvery, the same rule as core/uptime.py, with a saved timing if any).
// Uses: nothing. Used by: UptimeStrip, Uptime page, Home app cards, tileTips, App settings,
// IssuePage, tests.
export type DayStatus = 'ok' | 'partial' | 'down'

const DAY_MINUTES = 1440

/** No downtime is ok; under 5% of the day down (72 minutes) is partial; more is down. */
export function dayStatus(downMinutes: number): DayStatus {
  if (downMinutes <= 0) return 'ok'
  return downMinutes / DAY_MINUTES < 0.05 ? 'partial' : 'down'
}

export function dayPercent(downMinutes: number): number {
  return Math.max(0, 100 - (Math.min(downMinutes, DAY_MINUTES) / DAY_MINUTES) * 100)
}

/** How often Gatus checks an app: every minute, or the timing saved on the Schedules page, kept
 * inside the limits. A saved 0 is the 30-second check. Mirrors core/uptime.py. */
export function checkEvery(saved?: number | null): string {
  const minutes = Math.min(Math.max(0, saved ?? 1), 30)
  if (minutes === 0) return 'every 30 seconds'
  return minutes === 1 ? 'every minute' : `every ${minutes} minutes`
}

/** 0.9987 -> "99.87%". Null when there is no number to show. */
export function formatUptime(fraction: number | null | undefined): string {
  if (fraction === null || fraction === undefined) return 'No data yet'
  const pct = fraction * 100
  return `${pct >= 99.995 ? '100' : pct.toFixed(2)}%`
}
