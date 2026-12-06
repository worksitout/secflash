// Tests for the deep image scans switch: ticked when on, one click saves the other state, and it
// can't be clicked again while a save is under way.
// Uses: vitest, @testing-library/react, ImageScansCard. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ImageScansCard } from './ImageScansCard'

let deep = true
let pending = false
const mutate = vi.fn()

vi.mock('@/api/hooks-scan-options', () => ({
  useImageScans: () => ({ data: { deep }, isLoading: false }),
  useSaveImageScans: () => ({ mutate, isPending: pending }),
}))

beforeEach(() => {
  deep = true
  pending = false
  mutate.mockReset()
})

describe('ImageScansCard', () => {
  it('is ticked when on and saves off with one click', async () => {
    render(<ImageScansCard />)
    const box = screen.getByRole('checkbox', { name: 'Deep image scans' })
    expect(box).toBeChecked()
    expect(
      screen.getByText(
        'Code scans also read the libraries, keys and settings inside your base images.',
      ),
    ).toBeInTheDocument()
    await userEvent.click(box)
    expect(mutate).toHaveBeenCalledTimes(1)
    expect(mutate.mock.calls[0][0]).toBe(false)
  })

  it('is unticked when off and saves on', async () => {
    deep = false
    render(<ImageScansCard />)
    const box = screen.getByRole('checkbox', { name: 'Deep image scans' })
    expect(box).not.toBeChecked()
    await userEvent.click(box)
    expect(mutate.mock.calls[0][0]).toBe(true)
  })

  it('waits for a save before taking another click', () => {
    pending = true
    render(<ImageScansCard />)
    expect(screen.getByRole('checkbox', { name: 'Deep image scans' })).toBeDisabled()
  })
})
