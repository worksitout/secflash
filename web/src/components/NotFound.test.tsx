// Tests for the not-found states: an unknown address shows "Page not found" with links back (not a
// jump to Home), a missing or non-numeric ID shows "<thing> not found", another failure the error
// with Retry, unknown docs and settings pages say so, and every /docs link in the code is a real
// docs page (they used to fall back to the first page silently).
// Uses: vitest, @testing-library/react, react-router, NotFound, DocsPage, SettingsPage, docs content.
// Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { ApiError } from '@/api/client'
import { DocsPage } from '@/pages/DocsPage'
import { DOC_PAGES } from '@/pages/docs/content'
import SettingsPage from '@/pages/settings/SettingsPage'
import { DetailError, NotFoundPage } from './NotFound'

vi.mock('@/pages/settings/AccountTab', () => ({ AccountTab: () => <p>Account section</p> }))

function at(url: string, path: string, element: React.ReactNode) {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <Routes>
        <Route path={path} element={element} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('not found', () => {
  it('an unknown address says so, names it and links back', () => {
    at('/no/such/page', '*', <NotFoundPage />)
    expect(screen.getByRole('heading', { name: 'Page not found' })).toBeInTheDocument()
    expect(screen.getByText('/no/such/page')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Go to Home' })).toHaveAttribute('href', '/')
    expect(screen.getByRole('link', { name: 'Issues' })).toHaveAttribute('href', '/issues')
  })

  it('a missing or non-numeric ID is "not found", with the way back to its list', () => {
    for (const status of [404, 422]) {
      const { unmount } = at(
        '/',
        '/',
        <DetailError
          query={{ isError: true, error: new ApiError(status, 'no such scan') }}
          noun="scan"
          back={{ to: '/reports', label: 'All reports' }}
        />,
      )
      expect(screen.getByRole('heading', { name: 'Scan not found' })).toBeInTheDocument()
      expect(screen.getByRole('link', { name: 'All reports' })).toHaveAttribute('href', '/reports')
      unmount()
    }
  })

  it('any other failure is a load error with Retry', () => {
    at(
      '/',
      '/',
      <DetailError
        query={{ isError: true, error: new ApiError(500, undefined), refetch: vi.fn() }}
        noun="issue"
        back={{ to: '/issues', label: 'All issues' }}
      />,
    )
    expect(screen.getByRole('heading', { name: 'Could not load this issue' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument()
  })

  it('unknown docs and settings pages say so instead of showing another page', () => {
    const docs = at('/docs/nope', '/docs/:pageId', <DocsPage />)
    expect(screen.getByRole('heading', { name: 'Docs page not found' })).toBeInTheDocument()
    docs.unmount()
    at('/settings/nope', '/settings/:section', <SettingsPage />)
    expect(screen.getByRole('heading', { name: 'Settings page not found' })).toBeInTheDocument()
    expect(screen.queryByText('Account section')).toBeNull()
  })

  it('every /docs link in the code goes to a real docs page', () => {
    const files = import.meta.glob(['../**/*.tsx', '../**/*.ts', '!../**/*.test.*'], {
      query: '?raw',
      import: 'default',
      eager: true,
    }) as Record<string, string>
    const ids = new Set(DOC_PAGES.map((p) => p.id))
    const broken: string[] = []
    let checked = 0
    for (const [file, text] of Object.entries(files)) {
      // A quote (or backtick) right before /docs/ means a path in the app, not someone's URL.
      for (const m of text.matchAll(/['"`]\/docs\/([a-z0-9-]+)/g)) {
        checked += 1
        if (!ids.has(m[1])) broken.push(`${file}: /docs/${m[1]}`)
      }
    }
    expect(checked).toBeGreaterThan(0)
    expect(broken).toEqual([])
  })
})
