// Tests for NoWebsite: a repo-only app's Uptime, Speed, Exposure or Email page says there's nothing
// to check, names the repo, and offers Add website to an admin only.
// Uses: vitest, @testing-library/react, NoWebsite, AdminOnly (RoleContext). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { App } from '@/api/types'
import { RoleContext } from '@/components/AdminOnly'
import { NO_WEBSITE, NoWebsite } from './NoWebsite'

vi.mock('@/api/hooks-apps', () => ({ useChangeAddress: () => ({ mutate: vi.fn() }) }))

const app = { id: 4, name: 'postboard', url: null, host: null, repo: 'owner/postboard' } as App

function setup(admin: boolean) {
  return render(
    <MemoryRouter>
      <RoleContext.Provider value={admin}>
        <NoWebsite app={app} title="Uptime and SSL" />
      </RoleContext.Provider>
    </MemoryRouter>,
  )
}

describe('NoWebsite', () => {
  it('says there is nothing to check and offers Add website to an admin', () => {
    setup(true)
    expect(screen.getByRole('heading', { name: 'Uptime and SSL' })).toBeInTheDocument()
    expect(screen.getByText(NO_WEBSITE)).toBeInTheDocument()
    expect(screen.getByText('owner/postboard')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Add website/ })).toBeInTheDocument()
  })

  it('has no Add website for a member', () => {
    setup(false)
    expect(screen.queryByRole('button', { name: /Add website/ })).toBeNull()
  })
})
