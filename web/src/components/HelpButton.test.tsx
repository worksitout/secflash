// Tests for the help button in the header: it is labelled "Docs", opens the docs page that matches
// the screen (or the front page when none does), and is not shown inside the docs. The route table
// is checked against the docs pages (every id exists).
// Uses: vitest, @testing-library/react, react-router, HelpButton, lib/docsForRoute, docs content.
// Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { DOCS_FOR_ROUTE, docsHref } from '@/lib/docsForRoute'
import { DOC_GROUPS } from '@/pages/docs/content'
import { HelpButton } from './HelpButton'

const at = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <HelpButton />
    </MemoryRouter>,
  )

describe('help button', () => {
  it('opens the page for the screen, labelled Docs', () => {
    at('/settings/mcp')
    expect(screen.getByRole('link', { name: 'Docs' })).toHaveAttribute('href', '/docs/mcp')
  })

  it('opens the front page when the screen has no page of its own', () => {
    at('/')
    expect(screen.getByRole('link', { name: 'Docs' })).toHaveAttribute('href', '/docs')
  })

  it('is not shown inside the docs', () => {
    at('/docs/scope')
    expect(screen.queryByRole('link', { name: 'Docs' })).toBeNull()
  })
})

describe('docsHref', () => {
  it.each([
    ['/apps/3/reports', '/docs/reports'],
    ['/apps/3/inventory', '/docs/inventory'],
    ['/servers/2', '/docs/server-checks'],
    ['/monitoring/detections', '/docs/detections'],
    ['/reports/141', '/docs/reports'],
    ['/settings/users', '/docs/users-roles'],
    ['/settings/advanced', '/docs/settings'],
    ['/apps', '/docs'],
    ['/apps/3/speed', '/docs'],
  ])('%s -> %s', (path, href) => {
    expect(docsHref(path)).toBe(href)
  })

  it('only names docs pages that exist', () => {
    const ids = new Set(DOC_GROUPS.flatMap((g) => g.pages.map((p) => p.id)))
    for (const [, id] of DOCS_FOR_ROUTE) expect(ids.has(id), id).toBe(true)
  })
})
