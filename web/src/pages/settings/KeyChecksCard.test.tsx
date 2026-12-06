// Tests for the key checks switch: unticked when off, one click saves the other state, and it
// can't be clicked again while a save is under way.
// Uses: vitest, @testing-library/react, KeyChecksCard. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { KeyChecksCard } from './KeyChecksCard'

const LABEL = 'Send found keys to the service that issued them, to see if they still work'
let live = false
let pending = false
const mutate = vi.fn()

vi.mock('@/api/hooks-scan-options', () => ({
  useKeyChecks: () => ({ data: { live }, isLoading: false }),
  useSaveKeyChecks: () => ({ mutate, isPending: pending }),
}))

beforeEach(() => {
  live = false
  pending = false
  mutate.mockReset()
})

describe('KeyChecksCard', () => {
  it('is unticked when off and saves on with one click', async () => {
    render(<KeyChecksCard />)
    const box = screen.getByRole('checkbox', { name: LABEL })
    expect(box).not.toBeChecked()
    await userEvent.click(box)
    expect(mutate).toHaveBeenCalledTimes(1)
    expect(mutate.mock.calls[0][0]).toBe(true)
  })

  it('is ticked when on and saves off', async () => {
    live = true
    render(<KeyChecksCard />)
    const box = screen.getByRole('checkbox', { name: LABEL })
    expect(box).toBeChecked()
    await userEvent.click(box)
    expect(mutate.mock.calls[0][0]).toBe(false)
  })

  it('waits for a save before taking another click', () => {
    pending = true
    render(<KeyChecksCard />)
    expect(screen.getByRole('checkbox', { name: LABEL })).toBeDisabled()
  })
})
