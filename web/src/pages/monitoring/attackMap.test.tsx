// Tests for the ATT&CK map on Monitoring's Coverage page: Live and Planned counted apart, no Hit
// without a real detection, the panel, chips, search and the By tactic and tracked tables.
// Uses: vitest, @testing-library/react, lib/attackCoverage, monitoringTestSetup.
// Used by: `pnpm test`.
import { open, resetMonitoringData } from './monitoringTestSetup'
import { fireEvent, screen, within } from '@testing-library/react'
import { cellState, coverageCounts } from '@/lib/attackCoverage'

beforeEach(resetMonitoringData)

describe('coverage', () => {
  const region = () => screen.getByRole('region', { name: 'MITRE ATT&CK matrix' })
  const cell = (name: RegExp) => within(region()).getAllByRole('button', { name })[0]

  it('counts Live and Planned apart', () => {
    open('/monitoring/coverage')
    const c = coverageCounts()
    const live = screen.getByText(`${c.watching} watching, ${c.partly} partly`)
    expect(live.parentElement).toHaveTextContent(new RegExp(`^${c.live}`))
    expect(screen.getByText('not built yet').parentElement).toHaveTextContent(
      new RegExp(`^${c.planned}`),
    )
    expect(c.live).toBeGreaterThan(0)
    expect(c.planned).toBeGreaterThan(0)
  })

  it('never shows a planned check as Watching', () => {
    open('/monitoring/coverage')
    expect(cell(/^Defacement: Planned/)).toHaveAttribute('data-state', 'planned')
    expect(cell(/^Active Scanning: Planned/)).toHaveAttribute('data-state', 'planned')
  })

  it('shows its limits and the Hit rule as thin tinted strips, the Hit rule under the legend', () => {
    open('/monitoring/coverage')
    const limits = screen.getByText(/^SecFlash polls, so it can miss something/).closest('p')
    const hit = screen.getByText(/^A Hit mark shows only when a real detection/).closest('p')
    for (const note of [limits, hit]) {
      expect(note).toHaveAttribute('data-strip', 'true')
      expect(note).toHaveClass('bg-info-surface')
    }
    expect(limits).toHaveTextContent('not laptops, Windows or Active Directory.')
    // The Hit rule sits with the legend, before the matrix.
    const legend = screen.getByText('Planned', { selector: 'li' }).closest('ul')
    expect(legend?.parentElement?.parentElement).toContainElement(hit)
    expect(hit!.compareDocumentPosition(region()) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('scrolls the matrix sideways inside a focusable region, five columns to a width', () => {
    open('/monitoring/coverage')
    expect(region()).toHaveAttribute('tabindex', '0')
    expect(region()).toHaveClass('overflow-x-auto')
    const grid = region().firstElementChild
    expect(grid).toHaveClass('grid-flow-col')
    expect(grid?.className).toMatch(
      /auto-cols-\[max\(10\.5rem,calc\(\(100%_-_2\.5rem\)_\/_5\.33\)\)\]/,
    )
    expect(grid?.children).toHaveLength(15)
    region().focus()
    expect(region()).toHaveFocus()
  })

  it('shows all 15 tactics in the map', () => {
    open('/monitoring/coverage')
    for (const t of ['Reconnaissance', 'Defense Impairment', 'Impact']) {
      expect(within(region()).getByText(t)).toBeInTheDocument()
    }
  })

  it('opens a panel for a live cell, with its MITRE link', () => {
    open('/monitoring/coverage')
    fireEvent.click(cell(/^Service Stop/))
    const panel = screen.getByRole('dialog')
    expect(within(panel).getByRole('heading', { name: 'Service Stop' })).toBeInTheDocument()
    expect(within(panel).getByText('T1489')).toBeInTheDocument()
    expect(within(panel).getByText('How often')).toBeInTheDocument()
    expect(within(panel).getByRole('link', { name: 'View on attack.mitre.org' })).toHaveAttribute(
      'href',
      'https://attack.mitre.org/techniques/T1489/',
    )
  })

  it("says a planned check isn't built", () => {
    open('/monitoring/coverage')
    fireEvent.click(cell(/^Defacement/))
    expect(screen.getByText("Planned: this check isn't built yet.")).toBeInTheDocument()
  })

  it("links a technique we can't see to its tactic", () => {
    open('/monitoring/coverage')
    fireEvent.click(cell(/^Audio Capture/))
    expect(
      within(screen.getByRole('dialog')).getByRole('link', {
        name: 'View the tactic on attack.mitre.org',
      }),
    ).toHaveAttribute('href', 'https://attack.mitre.org/tactics/TA0009/')
  })

  it('filters the cells with the chips', () => {
    open('/monitoring/coverage')
    fireEvent.click(screen.getByRole('button', { name: 'Planned' }))
    expect(within(region()).queryByRole('button', { name: /^Service Stop/ })).toBeNull()
    expect(cell(/^Defacement/)).toBeInTheDocument()
  })

  it('shows no Hit with no real detection, and says why', () => {
    open('/monitoring/coverage')
    expect(within(region()).queryByRole('button', { name: /: Hit/ })).toBeNull()
    expect(
      screen.getByText(/host watch isn’t running, so nothing can show as hit/),
    ).toBeInTheDocument()
  })

  it('keeps a Hit to a live check', () => {
    expect(cellState('Service Stop', new Set(['Service Stop']))).toBe('hit')
    expect(cellState('Defacement', new Set(['Defacement']))).toBe('planned')
  })

  it('searches the map', () => {
    open('/monitoring/coverage?q=Brute')
    expect(within(region()).queryByRole('button', { name: /^Service Stop/ })).toBeNull()
    expect(cell(/^Brute Force/)).toBeInTheDocument()
    expect(screen.queryByText('Nothing matches this search.')).toBeNull()
  })

  it.each(['map', 'tactics', 'tracked'])('says when a search finds nothing on %s', (tab) => {
    open(`/monitoring/coverage?tab=${tab}&q=zzzz`)
    expect(screen.getByText('Nothing matches this search.')).toBeInTheDocument()
  })

  it('shows no empty table when a search finds nothing', () => {
    open('/monitoring/coverage?tab=tracked&q=zzzz')
    expect(screen.queryByRole('table')).toBeNull()
  })

  it('has the By tactic and tracked tables', () => {
    const { unmount } = open('/monitoring/coverage?tab=tactics')
    expect(screen.getByRole('rowheader', { name: 'Persistence' })).toBeInTheDocument()
    unmount()
    open('/monitoring/coverage?tab=tracked')
    expect(screen.getByRole('rowheader', { name: 'Uptime' }).closest('tr')).toHaveTextContent(
      'Live',
    )
    expect(screen.getByRole('rowheader', { name: 'Logins' }).closest('tr')).toHaveTextContent(
      'Live',
    )
    expect(
      screen.getByRole('rowheader', { name: 'Startup scripts' }).closest('tr'),
    ).toHaveTextContent('Planned')
  })
})
