// Tests for DemoBanner: it says the data is made up and links back to the site.
// Uses: vitest, testing-library. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { DemoBanner } from './DemoBanner'

describe('DemoBanner', () => {
  it('says the data is made up and links to the site', () => {
    render(<DemoBanner />)
    expect(screen.getByText(/made-up data/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Get SecFlash/ })).toHaveAttribute('href', '/')
  })

  it('marks itself as the top bar, so the sidebar starts under it', () => {
    const { container } = render(<DemoBanner />)
    expect(container.querySelector('[data-top-bar]')).not.toBeNull()
  })
})
