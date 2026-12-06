// Tests for StatStrip and the row that moved onto it: a cell links only when it has a page to open,
// a missing number is a dash, scores and days left have a meter (no dot) and their caption on its
// own line, and the Uptime figures keep their words and numbers in one strip.
// Uses: vitest, @testing-library/react, react-router, StatStrip, ScoreTile, UptimePage
// (UptimeStatus). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { UptimeData } from '@/api/types'
import { UptimeStatus } from '@/pages/app/UptimePage'
import { daysFraction, ScoreTile } from './ScoreTile'
import { AreaStatCell, StatCell, StatStrip } from './StatStrip'

vi.mock('@/api/hooks', () => ({}))

describe('StatCell', () => {
  it('links to its page when it has one', () => {
    render(
      <MemoryRouter>
        <StatStrip>
          <StatCell label="Open" value={3} severity="critical" to="/issues" />
        </StatStrip>
      </MemoryRouter>,
    )
    expect(screen.getByRole('link', { name: /Open/ })).toHaveAttribute('href', '/issues')
  })

  it('is a plain figure without one', () => {
    render(<StatCell label="Live" value={19} unit="today" severity="ok" />)
    expect(screen.queryByRole('link')).toBeNull()
    expect(screen.getByText('19')).toBeInTheDocument()
    expect(screen.getByText('today')).toBeInTheDocument()
  })

  it('shows a dash with no number', () => {
    render(<StatCell label="Live" value={null} severity={null} />)
    expect(screen.getByText('No data yet')).toBeInTheDocument()
  })

  it('has no dot before the label and no meter for a count', () => {
    render(<StatCell label="Critical" value={3} severity="critical" />)
    expect(screen.queryByTestId('severity-dot')).toBeNull()
    expect(screen.queryByTestId('score-meter')).toBeNull()
  })

  it('fills a days-left meter to days out of 90, with the caption on its own line', () => {
    render(
      <StatCell
        label="SSL certificate"
        value={45}
        note="days left"
        severity="ok"
        meter={daysFraction(45)}
      />,
    )
    const fill = screen.getByTestId('score-meter-fill')
    expect(fill).toHaveClass('bg-ok')
    expect(fill).toHaveStyle({ width: '50%' })
    expect(screen.getByText('days left')).toHaveClass('block', 'truncate')
    expect(daysFraction(200)).toBe(1)
    expect(daysFraction(-3)).toBe(0)
  })
})

describe('AreaStatCell', () => {
  it('draws a meter filled to the score in its colour, and the basis under it', () => {
    render(<AreaStatCell label="Security" score={62} rests={{ ran: 11, of: 11, scan_id: 1 }} />)
    expect(screen.queryByTestId('severity-dot')).toBeNull()
    const fill = screen.getByTestId('score-meter-fill')
    expect(fill).toHaveClass('bg-medium')
    expect(fill).toHaveStyle({ width: '62%' })
    // The basis is its own line, after the meter, so it never wraps beside the number; the word
    // "checks" shows only where the cell has room for it.
    const basis = screen.getByText(
      (_, el) => el?.textContent === '11 of 11 checks' && el.classList.contains('block'),
    )
    expect(basis).toHaveClass('truncate')
    expect(screen.getByText('checks')).toHaveClass('hidden', '@[6rem]:inline')
    expect(
      screen.getByTestId('score-meter').compareDocumentPosition(basis) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
  })

  it('shows an empty track with no score', () => {
    render(<AreaStatCell label="Speed" score={null} />)
    expect(screen.getByTestId('score-meter')).toBeInTheDocument()
    expect(screen.queryByTestId('score-meter-fill')).toBeNull()
  })
})

describe('ScoreTile', () => {
  it('has no dot, and a meter only when asked for one', () => {
    const { rerender } = render(
      <ScoreTile label="Look-alike domains" value="None found" severity="ok" />,
    )
    expect(screen.queryByTestId('severity-dot')).toBeNull()
    expect(screen.queryByTestId('score-meter')).toBeNull()
    rerender(
      <ScoreTile label="Certificate" value="84 days" severity="ok" meter={daysFraction(84)} />,
    )
    expect(screen.getByTestId('score-meter-fill')).toHaveStyle({ width: '93%' })
  })
})

describe('UptimeStatus', () => {
  const up = {
    available: true,
    known: true,
    healthy: true,
    last_check: '2026-11-06T12:00:00Z',
    uptime: { '24h': 1, '7d': 0.995, '30d': null },
    days: [],
    response_time_ms: 120,
    errors: [],
  } as unknown as UptimeData

  it('keeps the status and each period, with no tile grid', () => {
    const { container } = render(
      <MemoryRouter>
        <UptimeStatus up={up} />
      </MemoryRouter>,
    )
    expect(screen.getByText('Status now')).toBeInTheDocument()
    expect(screen.getByText('Up', { selector: 'span.font-heading' })).toBeInTheDocument()
    expect(screen.getByText('100%')).toBeInTheDocument()
    expect(screen.getByText('99.50%')).toBeInTheDocument()
    expect(screen.getByText('Last 30 days', { selector: 'span' })).toBeInTheDocument()
    expect(container.querySelector('.grid-cols-4')).toBeNull()
  })
})
