// Tests for the one-time reload after an update replaced the page files.
// Uses: vitest, lib/staleBuild. Used by: `pnpm test`.
import { shouldReload } from './staleBuild'

describe('shouldReload', () => {
  it('reloads the first time', () => {
    expect(shouldReload(1_000_000, null)).toBe(true)
  })
  it('does not reload again within a minute', () => {
    expect(shouldReload(1_030_000, '1000000')).toBe(false)
  })
  it('reloads again after a minute, and on a value it cannot read', () => {
    expect(shouldReload(1_061_000, '1000000')).toBe(true)
    expect(shouldReload(1_000_000, 'x')).toBe(true)
  })
})
