// Tests for App settings → Hourly checks: the switch saves at once with only its own field, and the
// block says plainly when nothing looks (off, or the app is paused).
// Uses: vitest, @testing-library/react, HourlyChecksBlock (hooks mocked). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { App } from '@/api/types'
import { HourlyChecksBlock } from './HourlyChecksBlock'

const mutate = vi.fn()
vi.mock('@/api/hooks', () => ({ useUpdateApp: () => ({ mutate, isPending: false }) }))

const app = (over: Partial<App> = {}) =>
  ({ id: 5, status: 'active', drift_checks: true, ...over }) as unknown as App

const show = (a: App) =>
  render(
    <MemoryRouter>
      <HourlyChecksBlock app={a} />
    </MemoryRouter>,
  )

beforeEach(() => mutate.mockReset())

describe('HourlyChecksBlock', () => {
  it('is on, with a link to the timing', () => {
    show(app())
    expect(screen.getByRole('group', { name: 'Hourly checks' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Schedules' })).toHaveAttribute(
      'href',
      '/monitoring/schedules',
    )
  })

  it('turns off with one click, sending only its own field', async () => {
    show(app())
    await userEvent.click(screen.getByRole('button', { name: 'Turn off' }))
    expect(mutate).toHaveBeenCalledTimes(1)
    expect(mutate.mock.calls[0][0]).toEqual({ drift_checks: false })
  })

  it('says nothing notices a change while off, and turns back on', async () => {
    show(app({ drift_checks: false }))
    expect(screen.getByText('Off: nothing notices a change between reports.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Turn on' }))
    expect(mutate.mock.calls[0][0]).toEqual({ drift_checks: true })
  })

  it('says nothing runs while the app is paused', () => {
    show(app({ status: 'paused' }))
    expect(screen.getByText('On, but nothing runs while the app is paused.')).toBeInTheDocument()
  })
})
