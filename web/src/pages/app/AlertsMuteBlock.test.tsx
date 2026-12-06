// Tests for App settings → Alerts (mute): the request body for each choice, a past time refused
// before saving, saving sends the choice with "App down too", and the Overview note shows only
// while the mute is on.
// Uses: vitest, @testing-library/react, AlertsMuteBlock (hooks mocked). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { App } from '@/api/types'
import { AlertsMuteBlock, MutedNote, muteBody, muteText } from './AlertsMuteBlock'
import { pickOption } from '@/test/select'

const mutate = vi.fn()
vi.mock('@/api/hooks', () => ({ useUpdateApp: () => ({ mutate, isPending: false }) }))
vi.mock('@/lib/unsaved', () => ({ useUnsaved: () => undefined }))

const base = {
  id: 5,
  alerts_muted: false,
  alerts_muted_until: null,
  alerts_mute_down: false,
  alerts_mute_active: false,
} as unknown as App

beforeEach(() => mutate.mockReset())

describe('muteBody', () => {
  const now = new Date('2026-07-01T12:00:00Z')
  it('builds the body for each choice', () => {
    expect(muteBody('off', '', false, now)).toEqual({ alerts_mute: 'off' })
    expect(muteBody('forever', '', true, now)).toEqual({
      alerts_mute: 'forever',
      alerts_mute_down: true,
    })
    expect(muteBody('day', '', false, now)?.alerts_muted_until).toBe('2026-07-02T12:00:00.000Z')
    expect(muteBody('week', '', false, now)?.alerts_muted_until).toBe('2026-07-08T12:00:00.000Z')
  })
  it('refuses a missing or past time', () => {
    expect(muteBody('until', '', false, now)).toBeNull()
    expect(muteBody('until', '2020-01-01T10:00', false, now)).toBeNull()
  })
})

describe('AlertsMuteBlock', () => {
  it('saves a mute with App down too', async () => {
    const user = userEvent.setup()
    render(<AlertsMuteBlock app={base} />)
    expect(screen.getByText(/Alerts on/)).toBeInTheDocument()
    await pickOption(user, screen.getByLabelText('Mute'), 'forever')
    await user.click(screen.getByLabelText('Mute App down and back up too'))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(mutate.mock.calls[0][0]).toEqual({ alerts_mute: 'forever', alerts_mute_down: true })
  })

  it('shows the mute and the Overview note while it is on', () => {
    const muted = {
      ...base,
      alerts_muted: true,
      alerts_mute_active: true,
    } as unknown as App
    expect(muteText(muted)).toBe('Alerts muted until an admin turns it off. App down still alerts.')
    render(
      <MemoryRouter>
        <MutedNote app={muted} />
        <MutedNote app={base} />
      </MemoryRouter>,
    )
    const links = screen.getAllByRole('link')
    expect(links).toHaveLength(1)
    expect(links[0]).toHaveAttribute('href', '/apps/5/settings#alerts')
  })
})
