// Tests for the metrics endpoint card: Off with one button until a token exists, the new token
// shown once with the address, and Revoke only after a confirm.
// Uses: vitest, @testing-library/react, MetricsCard. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { Metrics } from '@/api/hooks-metrics'
import { MetricsCard } from './MetricsCard'

const URL = 'https://secflash.example/api/metrics'
const OFF: Metrics = { enabled: false, prefix: null, created_at: null, url: URL }
const ON: Metrics = {
  enabled: true,
  prefix: 'sfp_abcd',
  created_at: '2026-11-10T10:00:00Z',
  url: URL,
}

let data = OFF
const create = vi.fn()
const revoke = vi.fn()

vi.mock('@/api/hooks-metrics', () => ({
  useMetrics: () => ({ data, isLoading: false }),
  useCreateMetricsToken: () => ({ mutate: create, isPending: false }),
  useRevokeMetricsToken: () => ({ mutate: revoke, isPending: false }),
}))

const show = () =>
  render(
    <MemoryRouter>
      <MetricsCard />
    </MemoryRouter>,
  )

beforeEach(() => {
  data = OFF
  create.mockReset()
  revoke.mockReset()
})

describe('MetricsCard', () => {
  it('is off with one button until a token exists', () => {
    show()
    expect(screen.getByText('Off')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Make a token' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Revoke' })).toBeNull()
    expect(screen.queryByText(URL)).toBeNull()
    expect(screen.getByRole('link', { name: 'How to scrape it' })).toHaveAttribute(
      'href',
      '/docs/metrics',
    )
  })

  it('shows a new token once, with the address', async () => {
    const user = userEvent.setup()
    create.mockImplementation((_: unknown, on: { onSuccess: (made: object) => void }) => {
      data = ON
      on.onSuccess({ ...ON, token: 'sfp_abcd-the-whole-token' })
    })
    show()
    await user.click(screen.getByRole('button', { name: 'Make a token' }))
    expect(screen.getByText('sfp_abcd-the-whole-token')).toBeInTheDocument()
    expect(screen.getByText(/never shown again/)).toBeInTheDocument()
    expect(screen.getByText(URL)).toBeInTheDocument()
    expect(screen.getByText('On')).toBeInTheDocument()
  })

  it('shows only how a saved token starts', () => {
    data = ON
    show()
    expect(screen.getByText('sfp_abcd…')).toBeInTheDocument()
    expect(screen.queryByText(/never shown again/)).toBeNull()
    expect(screen.getByRole('button', { name: 'Make a new token' })).toBeInTheDocument()
  })

  it('revokes only after a confirm', async () => {
    const user = userEvent.setup()
    data = ON
    show()
    await user.click(screen.getByRole('button', { name: 'Revoke' }))
    expect(revoke).not.toHaveBeenCalled()
    const dialog = within(screen.getByRole('dialog'))
    await user.click(dialog.getByRole('button', { name: 'Revoke token' }))
    expect(revoke).toHaveBeenCalledTimes(1)
  })
})
