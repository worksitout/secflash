// Tests that a long location can't squeeze out a result's title: it's cut to its column and keeps
// the whole text on hover. jsdom has no layout, so this checks the classes that do it.
// Uses: vitest, @testing-library/react, ResultRow. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { ResultRow } from './ResultRow'

const LONG = 'hetzner:a-very-long-location-name-that-would-push-the-title-off-the-row'

describe('ResultRow', () => {
  it('cuts a long location and keeps the full text on hover', () => {
    render(
      <ResultRow
        scope="cloud:hetzner"
        item={{ check_id: 'c', severity: 'medium', title: 'A title', location: LONG }}
      />,
    )
    const where = screen.getByText(LONG)
    expect(where).toHaveClass('min-w-0', 'truncate')
    expect(where).not.toHaveClass('shrink-0')
    expect(where).toHaveAttribute('title', LONG)
  })
})
