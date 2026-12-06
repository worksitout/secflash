// Tests for the package health switch: off as installed, one click saves the other state, the last
// lookup shows only while on, and it can't be clicked again while a save is under way.
// Uses: vitest, @testing-library/react, PackageHealthCard. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { PackageHealthCard } from './PackageHealthCard'

const LABEL = "Look up each dependency's project on OpenSSF Scorecard"
let state = { on: false, last_at: '', packages: 0 }
let pending = false
const mutate = vi.fn()

vi.mock('@/api/hooks-scan-options', () => ({
  usePackageHealth: () => ({ data: state, isLoading: false }),
  useSavePackageHealth: () => ({ mutate, isPending: pending }),
}))

beforeEach(() => {
  state = { on: false, last_at: '', packages: 0 }
  pending = false
  mutate.mockReset()
})

describe('PackageHealthCard', () => {
  it('is off as installed and saves on with one click', async () => {
    render(<PackageHealthCard />)
    const box = screen.getByRole('checkbox', { name: LABEL })
    expect(box).not.toBeChecked()
    expect(screen.queryByText(/Last looked up/)).not.toBeInTheDocument()
    expect(screen.getByText(/api\.securityscorecards\.dev/)).toBeInTheDocument()
    await userEvent.click(box)
    expect(mutate.mock.calls[0][0]).toBe(true)
  })

  it('says when it last looked up scores while on', async () => {
    state = { on: true, last_at: new Date(Date.now() - 2 * 3600_000).toISOString(), packages: 412 }
    render(<PackageHealthCard />)
    expect(screen.getByText('Last looked up 2 hours ago · 412 packages')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('checkbox', { name: LABEL }))
    expect(mutate.mock.calls[0][0]).toBe(false)
  })

  it('waits for a save before taking another click', () => {
    pending = true
    render(<PackageHealthCard />)
    expect(screen.getByRole('checkbox', { name: LABEL })).toBeDisabled()
  })
})
