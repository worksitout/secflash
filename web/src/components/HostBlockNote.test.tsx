// Tests for hostBlocked: reading the block from a report run's summary.
// Uses: vitest, HostBlockNote. Used by: `pnpm test`.
import { hostBlocked } from './HostBlockNote'

const block = {
  vendor: 'Vercel',
  kind: 'challenge',
  evidence: 'x-vercel-mitigated: challenge',
  check: 'headers',
}

describe('hostBlocked', () => {
  it('finds the block on a summary, or nothing', () => {
    expect(hostBlocked({ host_blocked: block })).toEqual(block)
    expect(hostBlocked({ checks: {} })).toBeNull()
    expect(hostBlocked(null)).toBeNull()
  })
})
