// Tests for DevicePage: without a code it asks for one (typed loosely, sent as XXXX-XXXX); with one
// it names the tool, the computer, where it started and what the token may do, Allow then says
// it's done and Deny says nothing was given; a dead code says so and asks again; a way back always.
// Uses: vitest, @testing-library/react. Used by: `pnpm test`.
import { act, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import DevicePage, { cleanCode } from './DevicePage'

const mutate = vi.fn()
let request: { data?: unknown; isError?: boolean; error?: unknown } = {}
let asked: string[] = []

vi.mock('@/api/hooks-device', () => ({
  useDeviceRequest: (code: string) => {
    asked.push(code)
    return code ? request : {}
  },
  useAnswerDevice: () => ({ mutate, isPending: false }),
}))

const VSCODE = {
  client: 'vscode',
  client_label: 'VS Code',
  name: 'studio-laptop',
  created_at: new Date(Date.now() - 60_000).toISOString(),
  expires_at: new Date(Date.now() + 540_000).toISOString(),
  ip: '203.0.113.24',
  access: 'Editor and installs',
  access_text: 'Only the file and package checks run.',
}

function Where() {
  const loc = useLocation()
  return <div data-testid="where">{loc.search}</div>
}

function show(path: string) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route
          path="/device"
          element={
            <>
              <DevicePage />
              <Where />
            </>
          }
        />
      </Routes>
    </MemoryRouter>,
  )
}

describe('DevicePage', () => {
  beforeEach(() => {
    mutate.mockReset()
    asked = []
    request = {}
  })

  it('cleans a typed code', () => {
    expect(cleanCode('bcdf ghjk')).toBe('BCDF-GHJK')
    expect(cleanCode('BCDF-GHJK')).toBe('BCDF-GHJK')
    expect(cleanCode('bcd')).toBe('BCD')
  })

  it('asks for the code when the link has none', () => {
    show('/device')
    expect(screen.getByText('Sign in a tool')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Back to dashboard' })).toHaveAttribute('href', '/')
    const go = screen.getByRole('button', { name: 'Continue' })
    expect(go).toBeDisabled()
    fireEvent.change(screen.getByLabelText('Code'), { target: { value: 'bcdfghjk' } })
    fireEvent.click(go)
    expect(screen.getByTestId('where').textContent).toBe('?code=BCDF-GHJK')
  })

  it('shows the sign-in and allows it', () => {
    request = { data: VSCODE }
    show('/device?code=bcdf-ghjk')
    expect(asked).toContain('BCDF-GHJK')
    expect(
      screen.getByRole('heading', { name: 'Allow VS Code to check code with your SecFlash?' }),
    ).toBeInTheDocument()
    expect(screen.getByText('BCDF-GHJK')).toBeInTheDocument()
    expect(screen.getByText('studio-laptop')).toBeInTheDocument()
    expect(screen.getByText('203.0.113.24')).toBeInTheDocument()
    expect(screen.getByText(/Editor and installs: only check the files and packages/)).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Allow' }))
    expect(mutate.mock.calls[0][0]).toBe(true)
    act(() => mutate.mock.calls[0][1].onSuccess())
    expect(screen.getByText('Done. You can close this tab.')).toBeInTheDocument()
  })

  it('names the secflash command and denies', () => {
    request = { data: { ...VSCODE, client: 'cli', client_label: 'secflash CLI', name: '' } }
    show('/device?code=BCDF-GHJK')
    expect(
      screen.getByRole('heading', {
        name: 'Allow the secflash command to check code with your SecFlash?',
      }),
    ).toBeInTheDocument()
    expect(screen.getByText('No name sent')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Deny' }))
    expect(mutate.mock.calls[0][0]).toBe(false)
    act(() => mutate.mock.calls[0][1].onSuccess())
    expect(screen.getByText('Denied')).toBeInTheDocument()
  })

  it('says when the code is dead and asks again', () => {
    request = {
      isError: true,
      error: { detail: 'This code has expired, was already used, or is wrong.' },
    }
    show('/device?code=BCDF-GHJK')
    expect(screen.getByText("Can't sign in")).toBeInTheDocument()
    expect(screen.getByText(/This code has expired/)).toBeInTheDocument()
    expect(screen.getByLabelText('Code')).toBeInTheDocument()
    expect(mutate).not.toHaveBeenCalled()
  })
})
