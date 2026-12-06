// Tests for the schedule presets, the picker options and the next-run date.
// Uses: vitest, src/lib/schedules. Used by: pnpm test.
import { describe, expect, it } from 'vitest'
import {
  everyLabel,
  nextRun,
  nextText,
  scheduleLabel,
  scheduleOptions,
  soonText,
} from './schedules'

describe('schedules', () => {
  it('names presets and custom hours', () => {
    expect(scheduleLabel(168)).toBe('Weekly')
    expect(scheduleLabel(0)).toBe('Off')
    expect(scheduleLabel(12)).toBe('Every 12 hours')
  })

  it('keeps a custom value in the options', () => {
    expect(scheduleOptions(168)).toHaveLength(4)
    expect(scheduleOptions(12).at(-1)).toEqual({ hours: 12, label: 'Every 12 hours' })
  })

  it('capitalises a timing for a row', () => {
    expect(everyLabel('every 5 minutes')).toBe('Every 5 minutes')
    expect(everyLabel('off')).toBe('Off')
  })

  it('says when the next run is', () => {
    const now = Date.parse('2026-11-06T10:00:00Z')
    expect(nextText(null, now)).toBe('')
    expect(nextText('2026-11-06T09:59:00Z', now)).toBe('Soon')
    expect(nextText(new Date(Date.now() + 180_000).toISOString())).toBe('in 3 minutes')
  })

  it('words the uptime wait, which Gatus keeps itself', () => {
    expect(soonText(1)).toBe('Within a minute')
    expect(soonText(5)).toBe('Within 5 minutes')
  })

  it('works out the next run', () => {
    expect(nextRun(null, 168)).toBeNull()
    expect(nextRun('2026-10-14T00:00:00Z', 0)).toBeNull()
    expect(nextRun('2026-10-14T00:00:00Z', 24)?.toISOString()).toBe('2026-10-15T00:00:00.000Z')
  })
})
