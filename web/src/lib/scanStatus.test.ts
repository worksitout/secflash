// Tests that the known-exploited check counts as attack-style in the dashboard: its New report row
// carries the warning flag, is never ticked by default, and a retry warns before it runs again.
// Uses: lib/scanChecks, lib/scanStatus. Used by: vitest.
import { describe, expect, it } from 'vitest'

import { BUNDLED_KINDS, CHECK, GROUP_DEFAULT } from '@/lib/scanChecks'
import { attackChecks } from '@/lib/scanStatus'

describe('known-exploited check', () => {
  it('is an attack check in New report, never ticked by default', () => {
    expect(CHECK.kev_check.attack).toBe(true)
    expect(Object.values(GROUP_DEFAULT).flat()).not.toContain('kev_check')
    expect(BUNDLED_KINDS.has('kev_check')).toBe(false)
  })

  it('makes a retry warn', () => {
    const scan = { status: 'failed', summary: { kinds: ['headers', 'kev_check'] } }
    expect(attackChecks(scan)).toEqual(['Known-exploited holes'])
  })
})
