// Tests for Settings → Logs with deleted apps: an event whose app is gone stays in the log, named
// "deleted app (name)", with no link; an existing app's event keeps its "Open app" link.
// Uses: vitest, @testing-library/react, LogsTab. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { LogsTab } from './LogsTab'

const ev = (id: number, app_id: number | null, app_name: string, message: string) => ({
  id,
  at: '2026-10-17T10:00:00Z',
  app_id,
  app_name,
  kind: 'app_added',
  message,
  actor: 'user',
  data: {},
})

vi.mock('@/api/hooks', () => ({
  // The log pages through events (an infinite query) and lists apps for its app filter.
  useActivity: () => ({
    data: {
      pages: [
        [
          ev(2, 7, 'Blog', 'Blog added'),
          ev(1, null, 'Shop', 'Shop added'),
          ev(0, null, '', 'Login'),
        ],
      ],
    },
    isLoading: false,
    hasNextPage: false,
  }),
  useApps: () => ({ data: [] }),
  usePeople: () => ({ data: [] }),
}))

describe('LogsTab', () => {
  it('names a deleted app instead of linking to it', () => {
    render(
      <MemoryRouter>
        <LogsTab />
      </MemoryRouter>,
    )
    expect(screen.getByText('deleted app (Shop)')).toBeInTheDocument()
    expect(screen.getAllByRole('link', { name: 'Open app' })).toHaveLength(1)
    expect(screen.getByText('Login')).toBeInTheDocument()
  })
})
