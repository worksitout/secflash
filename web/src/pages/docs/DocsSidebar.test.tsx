// Tests for the docs rail: the wordmark in the header band, "Documentation" as its title
// and every page listed.
// Uses: vitest, @testing-library/react, react-router, DocsSidebar, content. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { DOC_PAGES } from './content'
import { DocsSidebar } from './DocsSidebar'

vi.mock('@/components/UserMenu', () => ({ UserMenu: () => null }))

it('shows the Documentation title and every page', () => {
  render(
    <MemoryRouter initialEntries={['/docs/introduction']}>
      <DocsSidebar />
    </MemoryRouter>,
  )
  expect(screen.queryByRole('link', { name: 'Back to dashboard' })).toBeNull()
  expect(screen.getByRole('heading', { name: 'Documentation' })).toBeInTheDocument()
  for (const page of DOC_PAGES) {
    expect(screen.getByRole('link', { name: page.label })).toBeInTheDocument()
  }
})
