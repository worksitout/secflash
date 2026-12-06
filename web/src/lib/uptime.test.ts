// Tests for checkEvery and the uptime tile hint: every app is checked every minute unless a slower
// timing was saved (the rule in core/uptime.py and the Gatus config).
// Uses: vitest, lib/uptime, lib/tileTips. Used by: `pnpm test`.
import { tileTip } from './tileTips'
import { checkEvery } from './uptime'

describe('checkEvery', () => {
  it('says every minute by default, every 30 seconds for a saved 0', () => {
    expect(checkEvery()).toBe('every minute')
    expect(checkEvery(null)).toBe('every minute')
    expect(checkEvery(0)).toBe('every 30 seconds')
  })

  it('uses a saved timing, inside the limits', () => {
    expect(checkEvery(15)).toBe('every 15 minutes')
    expect(checkEvery(2)).toBe('every 2 minutes')
    expect(checkEvery(99)).toBe('every 30 minutes')
  })

  it('puts the right interval in the Uptime tile hint', () => {
    expect(tileTip('uptime', undefined)).toBe('Last 30 days · checked every minute')
    expect(tileTip('uptime', undefined, 15)).toBe('Last 30 days · checked every 15 minutes')
  })
})
