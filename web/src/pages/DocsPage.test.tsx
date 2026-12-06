// Renders a docs page at /docs/:pageId and checks the breadcrumb and the article content show,
// the front page at /docs, and that old addresses open where their page or section is now.
// (The page nav/search is the shell's DocsSidebar, tested separately.)
// Uses: vitest, @testing-library/react, react-router, DocsHome, content. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { DocsPage } from './DocsPage'
import { DOC_GROUPS } from './docs/content'
import { DocsHome } from './docs/DocsHome'

function renderDocs(entry: string) {
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route path="/docs" element={<DocsHome />} />
        <Route path="/docs/:pageId" element={<DocsPage />} />
      </Routes>
    </MemoryRouter>,
  )
}

it('shows the breadcrumb and the requested page', () => {
  renderDocs('/docs/introduction')
  // the breadcrumb starts with the way back to the dashboard, then Docs and the page's group
  const crumbs = screen.getByRole('navigation', { name: 'Breadcrumb' })
  expect(crumbs.querySelector('a')).toHaveTextContent('Dashboard')
  expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('href', '/')
  expect(within(crumbs).getByText('Start here')).toBeInTheDocument()
  // the article renders the page title and its first (numbered) heading
  expect(screen.getByRole('heading', { level: 1, name: 'What SecFlash is' })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: /Find, fix, verify/ })).toBeInTheDocument()
})

it('renders the host-firewall page under Scanning, with the per-host steps', () => {
  renderDocs('/docs/host-firewall-blocks')
  const crumbs = screen.getByRole('navigation', { name: 'Breadcrumb' })
  expect(within(crumbs).getByText('Scanning')).toBeInTheDocument()
  expect(
    screen.getByRole('heading', { level: 1, name: 'When a host blocks the scanner' }),
  ).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: /Vercel$/ })).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: /Cloudflare$/ })).toBeInTheDocument()
})

it('opens the front page at /docs with every category and its pages', () => {
  renderDocs('/docs')
  expect(screen.getByRole('heading', { level: 1, name: 'Documentation' })).toBeInTheDocument()
  for (const group of DOC_GROUPS) {
    expect(screen.getByRole('heading', { level: 2, name: group.label })).toBeInTheDocument()
    expect(screen.getByText(group.summary)).toBeInTheDocument()
  }
  expect(screen.getByRole('link', { name: 'Your first report' })).toHaveAttribute(
    'href',
    '/docs/quickstart',
  )
})

it('sends an old page address to the page that took it over', () => {
  renderDocs('/docs/server-file-changes')
  expect(
    screen.getByRole('heading', { level: 1, name: 'Host watch and Detections' }),
  ).toBeInTheDocument()
})

it('sends an old section address to the page it moved to', () => {
  renderDocs('/docs/issues#confidence')
  expect(screen.getByRole('heading', { level: 1, name: 'Confidence' })).toBeInTheDocument()
})

it('still shows Not found for an address that never existed', () => {
  renderDocs('/docs/no-such-page')
  expect(screen.getByText('Docs page not found')).toBeInTheDocument()
})
