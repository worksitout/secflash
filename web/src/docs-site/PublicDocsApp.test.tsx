// Renders the public docs (PublicDocsApp) on a few page ids and checks the page title shows, no
// link points into the dashboard, links to other docs pages stay under /docs, and nothing calls
// /api/. Also checks the one switch (docs/docsSite) on a dashboard link in a link list.
// Uses: vitest, @testing-library/react, react-router, PublicDocsApp, docs content, docs/prose.
// Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { MockInstance } from 'vitest'
import { DOC_PAGES } from '@/pages/docs/content'
import { linkable, PublicDocs } from '@/pages/docs/docsSite'
import { LinkList } from '@/pages/docs/prose'
import { PublicDocsApp } from './PublicDocsApp'

let fetchSpy: MockInstance<typeof fetch>

beforeEach(() => {
  fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('no network in the docs'))
})
afterEach(() => fetchSpy.mockRestore())

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <PublicDocsApp />
    </MemoryRouter>,
  )
}

/** Every <a> in the page that leaves the docs for a dashboard path (the logo's "/" is the
    website's home, so it is left out). */
function dashboardLinks(): string[] {
  return Array.from(document.querySelectorAll('a[href]'))
    .filter((a) => a.getAttribute('aria-label') !== 'SecFlash home')
    .map((a) => a.getAttribute('href') ?? '')
    .filter((href) => href.startsWith('/') && !linkable(href, true))
}

function apiCalls(): unknown[] {
  return fetchSpy.mock.calls.filter(([input]) => String(input).includes('/api/'))
}

it.each(['introduction', 'quickstart', 'glossary'])('renders /docs/%s with no app links', (id) => {
  const page = DOC_PAGES.find((p) => p.id === id)!
  renderAt(`/docs/${id}`)
  expect(screen.getByRole('heading', { level: 1, name: page.label })).toBeInTheDocument()
  // the docs' own page list and the top bar are there; the app's sidebar is not
  expect(screen.getByRole('navigation', { name: 'Documentation' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'GitHub' })).toHaveAttribute(
    'href',
    'https://github.com/worksitout/secflash',
  )
  expect(screen.queryByRole('navigation', { name: 'Main' })).not.toBeInTheDocument()
  expect(dashboardLinks()).toEqual([])
  expect(apiCalls()).toEqual([])
})

it('opens the front page at /docs and keeps page links under /docs', () => {
  renderAt('/docs')
  expect(screen.getByRole('heading', { level: 1, name: 'Documentation' })).toBeInTheDocument()
  const first = DOC_PAGES[0]
  const links = screen.getAllByRole('link', { name: first.label })
  expect(links.every((a) => a.getAttribute('href') === `/docs/${first.id}`)).toBe(true)
  expect(dashboardLinks()).toEqual([])
  expect(apiCalls()).toEqual([])
})

it('shows a dashboard link as plain words in the public docs, and as a link in the app', () => {
  const links = [
    { label: 'Open Settings', url: '/settings/keys' },
    { label: 'Another docs page', url: '/docs/quickstart' },
  ]
  const { unmount } = render(
    <MemoryRouter>
      <PublicDocs.Provider value>
        <LinkList links={links} />
      </PublicDocs.Provider>
    </MemoryRouter>,
  )
  expect(screen.getByText('Open Settings').closest('a')).toBeNull()
  expect(screen.getByRole('link', { name: 'Another docs page' })).toHaveAttribute(
    'href',
    '/docs/quickstart',
  )
  unmount()
  render(
    <MemoryRouter>
      <LinkList links={links} />
    </MemoryRouter>,
  )
  expect(screen.getByRole('link', { name: 'Open Settings' })).toHaveAttribute(
    'href',
    '/settings/keys',
  )
})
