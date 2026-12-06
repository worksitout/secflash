// Tests for the Plan limits block: hidden while nothing holds the install back, and otherwise
// one read-only row per limit that is set, with what is used.
// Uses: vitest, @testing-library/react, PlanLimitsCard. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import type { PlanLimits } from '@/api/hooks-limits'
import { PlanLimitsCard, limitRows } from './PlanLimitsCard'

const none: PlanLimits = {
  limited: false,
  apps: null,
  reports_per_day: null,
  team_size: null,
  retention_days: null,
  attack_checks: true,
  upload_mb: 200,
  usage: { apps: 7, reports_today: 3, people: 2 },
}
let data: PlanLimits | undefined = none
vi.mock('@/api/hooks-limits', () => ({ useLimits: () => ({ data }) }))

describe('PlanLimitsCard', () => {
  it('is hidden when no limit is set, and while loading', () => {
    data = none
    const { container, rerender } = render(<PlanLimitsCard />)
    expect(container).toBeEmptyDOMElement()
    data = undefined
    rerender(<PlanLimitsCard />)
    expect(container).toBeEmptyDOMElement()
  })

  it('shows each set limit with its usage and nothing to change', () => {
    data = {
      ...none,
      limited: true,
      apps: 10,
      reports_per_day: 20,
      team_size: 3,
      retention_days: 90,
      attack_checks: false,
    }
    render(<PlanLimitsCard />)
    expect(screen.getByText('Plan limits')).toBeInTheDocument()
    expect(screen.getByText('7 of 10')).toBeInTheDocument()
    expect(screen.getByText('3 of 20')).toBeInTheDocument()
    expect(screen.getByText('2 of 3')).toBeInTheDocument()
    expect(screen.getByText('90 days at most')).toBeInTheDocument()
    expect(screen.getByText('Not part of this plan')).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
  })

  it('leaves out limits that are not set', () => {
    expect(limitRows({ ...none, limited: true, apps: 1 })).toEqual([['Apps', '7 of 1']])
    expect(limitRows({ ...none, limited: true, attack_checks: false })).toEqual([
      ['Attack-style checks', 'Not part of this plan'],
    ])
  })
})
