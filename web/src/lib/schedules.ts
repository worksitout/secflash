// Scan schedule presets (hours between scheduled scans or audits) and their plain names, the
// options a schedule picker shows, when the next scheduled run is due, and the words the
// Schedules page uses for a timing and a next run.
// Uses: lib/utils (ago). Used by: AppSettingsPage, ServerPage (ScheduleCard), SchedulesPage, tests.
import { ago } from './utils'

export const SCHEDULE_PRESETS = [
  { hours: 0, label: 'Off' },
  { hours: 24, label: 'Daily' },
  { hours: 168, label: 'Weekly' },
  { hours: 720, label: 'Monthly' },
] as const

export function scheduleLabel(hours: number): string {
  return SCHEDULE_PRESETS.find((p) => p.hours === hours)?.label ?? `Every ${hours} hours`
}

/** The picker's options: the presets, plus the current value when it isn't one (set before the
 * presets existed), so saving the form never changes it by accident. */
export function scheduleOptions(current: number): { hours: number; label: string }[] {
  const presets: { hours: number; label: string }[] = [...SCHEDULE_PRESETS]
  return presets.some((p) => p.hours === current)
    ? presets
    : [...presets, { hours: current, label: scheduleLabel(current) }]
}

/** A timing from the API for a row: "every 5 minutes" becomes "Every 5 minutes". */
export function everyLabel(words: string): string {
  return words.charAt(0).toUpperCase() + words.slice(1)
}

/** The next run in words: "in 3 minutes", or "Soon" once it's due (the worker looks every 30
 * seconds, and a queued job waits its turn). Empty when nothing is planned. */
export function nextText(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return ''
  return Date.parse(iso) <= now ? 'Soon' : ago(iso)
}

/** The next uptime check: Gatus keeps its own clock, so all we know is the gap. */
export function soonText(minutes: number): string {
  if (minutes === 0) return 'Within 30 seconds' // uptime's 30-second check (core/uptime.py)
  return minutes === 1 ? 'Within a minute' : `Within ${minutes} minutes`
}

/** When the next scheduled run is due, or null when the schedule is off or nothing ran yet
 * (the first scan or audit is always started by a person). */
export function nextRun(last: string | null | undefined, hours: number): Date | null {
  if (!last || hours <= 0) return null
  return new Date(new Date(last).getTime() + hours * 3600_000)
}
