// Tests for the confidence pieces: the bars (how many are filled per level, the accessible name,
// the word, reason and hint in a tooltip on keyboard focus, nothing for a row without a level),
// the note in words, the filter chips (several at once, All clears), the helpers of
// lib/confidence (order, URL value, count line), the bars on an issue line beside its severity,
// and the level word and per-level counts in a report and in the customer version.
// Uses: vitest, @testing-library/react, Confidence, IssueLine, lib/confidence, report fixtures,
// pages/reports/ReportPage (ReportBody), pages/render/CustomerReport. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { MemoryRouter } from 'react-router'
import type { CustomerReport } from '@/api/render'
import type { ReportData } from '@/api/report'
import { ConfidenceBars, ConfidenceFilter, ConfidenceNote } from '@/components/Confidence'
import { IssueLine } from '@/components/IssueLine'
import zap from '@/components/report/fixtures/zap.json'
import {
  type ConfidenceLevel,
  byIssueOrder,
  confidenceCounts,
  countConfidence,
  readConfidence,
  writeConfidence,
} from '@/lib/confidence'
import { CustomerReportPage } from '@/pages/render/CustomerReport'
import customer from '@/pages/render/fixtures/customer.json'
import { ReportBody } from '@/pages/reports/ReportPage'

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useStartScan: () => idle,
  useSpeedPages: () => ({ data: undefined }),
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useApps: () => ({ data: [] }),
}))

const strong = {
  confidence: 'strong',
  confidence_reason: 'Exact version in pnpm-lock.yaml; imported in lib/merge.ts.',
  confidence_hint: 'Not seen on the live site.',
}

describe('ConfidenceBars', () => {
  it.each([
    ['weak', 1],
    ['plausible', 2],
    ['strong', 3],
    ['proven', 4],
  ])('fills %s as %i of four bars and names the level', (level, filled) => {
    render(<ConfidenceBars of={{ confidence: level }} />)
    const word = level[0].toUpperCase() + level.slice(1)
    const mark = screen.getByRole('button', { name: `Confidence: ${word}` })
    expect(mark.querySelectorAll('i')).toHaveLength(4)
    expect(mark.querySelectorAll('i[data-filled]')).toHaveLength(filled)
    // Weak and plausible are muted, strong and proven take the text colour; the count says it too.
    const first = mark.querySelector('i[data-filled]')
    expect(first).toHaveClass(filled > 2 ? 'bg-fg' : 'bg-muted')
  })

  it('names the level on keyboard focus and says to click', async () => {
    const user = userEvent.setup()
    render(<ConfidenceBars of={strong} />)
    expect(screen.queryByRole('tooltip')).toBeNull()
    await user.tab()
    expect(screen.getByRole('button', { name: 'Confidence: Strong' })).toHaveFocus()
    const tip = await screen.findByRole('tooltip')
    expect(tip).toHaveTextContent('Strong confidence')
    expect(tip).toHaveTextContent('Click the icon to see more')
    expect(tip).not.toHaveTextContent('pnpm-lock.yaml')
  })

  it('opens a pop-up with the reason, what would raise it and the four levels', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <ConfidenceBars of={strong} />
      </MemoryRouter>,
    )
    expect(screen.queryByRole('dialog')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Confidence: Strong' }))
    const box = within(await screen.findByRole('dialog'))
    expect(box.getByRole('heading', { name: 'Strong confidence' })).toBeInTheDocument()
    expect(
      box.getByText('Exact version in pnpm-lock.yaml; imported in lib/merge.ts.'),
    ).toBeVisible()
    expect(box.getByText('Not seen on the live site.')).toBeVisible()
    expect(box.getAllByRole('listitem')).toHaveLength(4)
    expect(box.getByRole('link', { name: 'How confidence works' })).toHaveAttribute(
      'href',
      '/docs/confidence',
    )
  })

  it('draws nothing without a level', () => {
    const { container } = render(<ConfidenceBars of={{ confidence: null }} />)
    expect(container).toBeEmptyDOMElement()
    render(<ConfidenceBars of={{ confidence: 'High' }} />)
    expect(screen.queryByRole('img')).toBeNull()
  })
})

describe('ConfidenceNote', () => {
  it('gives the word, the reason and what is missing', () => {
    const { container } = render(<ConfidenceNote of={strong} />)
    expect(container).toHaveTextContent(
      'Strong. Exact version in pnpm-lock.yaml; imported in lib/merge.ts. Not seen on the live site.',
    )
  })
})

describe('ConfidenceFilter', () => {
  function Filter() {
    const [value, setValue] = useState<ConfidenceLevel[]>([])
    return <ConfidenceFilter value={value} onChange={setValue} />
  }
  const pressed = () =>
    within(screen.getByRole('group', { name: 'Confidence' }))
      .getAllByRole('button', { pressed: true })
      .map((b) => b.textContent)

  it('picks several levels and All clears them', async () => {
    const user = userEvent.setup()
    render(<Filter />)
    expect(pressed()).toEqual(['All'])
    await user.click(screen.getByRole('button', { name: 'Weak' }))
    await user.click(screen.getByRole('button', { name: 'Proven' }))
    expect(pressed()).toEqual(['Proven', 'Weak'])
    await user.click(screen.getByRole('button', { name: 'Weak' }))
    expect(pressed()).toEqual(['Proven'])
    await user.click(screen.getByRole('button', { name: 'All' }))
    expect(pressed()).toEqual(['All'])
  })
})

describe('lib/confidence', () => {
  it('orders by severity, then by confidence, and keeps equal ones in place', () => {
    const rows = [
      { id: 1, severity: 'medium', confidence: 'proven' },
      { id: 2, severity: 'critical', confidence: 'weak' },
      { id: 3, severity: 'critical', confidence: 'strong' },
      { id: 4, severity: 'medium', confidence: 'plausible' },
      { id: 5, severity: 'critical', confidence: 'strong' },
      { id: 6, severity: 'info' },
    ]
    expect([...rows].sort(byIssueOrder).map((r) => r.id)).toEqual([3, 5, 2, 1, 4, 6])
  })

  it('reads and writes the URL value', () => {
    expect(readConfidence('weak,Proven,sure')).toEqual(['proven', 'weak'])
    expect(readConfidence(null)).toEqual([])
    expect(writeConfidence(['weak', 'strong'])).toBe('strong,weak')
    expect(writeConfidence([])).toBe('')
  })

  it('writes the count line strongest first and leaves out empty levels', () => {
    expect(confidenceCounts({ plausible: 3, proven: 3, strong: 6, weak: 0 })).toBe(
      '3 proven, 6 strong, 3 plausible',
    )
    expect(confidenceCounts(undefined)).toBe('')
    expect(countConfidence([{ confidence: 'weak' }, { confidence: 'weak' }, {}])).toEqual({
      weak: 2,
    })
  })
})

describe('IssueLine', () => {
  it('puts the bars before the severity, outside the row button', () => {
    render(
      <MemoryRouter>
        <IssueLine
          code="SF-SEC-701"
          title="lodash 4.17.20 has 3 known security holes"
          where="pnpm-lock.yaml"
          severity="critical"
          confidence={strong}
          open={false}
          onOpen={() => {}}
        />
      </MemoryRouter>,
    )
    const bars = screen.getByRole('button', { name: 'Confidence: Strong' })
    expect(bars.parentElement?.closest('button')).toBeNull()
    const cell = bars.parentElement?.parentElement
    expect(cell).toHaveTextContent('Critical')
    expect(cell?.firstElementChild).toContainElement(bars)
  })

  it('keeps the slot empty on a row without a confidence', () => {
    render(
      <IssueLine
        title="Disk is 91% full"
        where="web-1"
        severity="medium"
        open={false}
        onOpen={() => {}}
      />,
    )
    expect(screen.queryByRole('img')).toBeNull()
    expect(screen.getByText('Medium')).toBeVisible()
  })
})

describe('reports', { timeout: 30000 }, () => {
  it('shows the level word on each row and the counts per level under each severity', () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <ReportBody r={zap as unknown as ReportData} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    const rows = [...document.querySelectorAll('[data-finding-row]')]
    expect(rows.length).toBeGreaterThan(0)
    for (const row of rows) expect(row.textContent).toMatch(/Proven|Strong|Plausible|Weak/)
    expect(document.querySelector('[data-confidence-counts="medium"]')).toHaveTextContent(
      '1 plausible',
    )
    expect(document.querySelector('[data-confidence-counts="info"]')).toHaveTextContent(
      '1 plausible, 1 weak',
    )
    expect(document.querySelector('[data-confidence-counts="critical"]')).toBeNull()
  })

  it('counts per level in the customer version', () => {
    render(
      <CustomerReportPage
        c={customer as unknown as CustomerReport}
        brand={{ name: '', logo: null, paper: 'a4' }}
      />,
    )
    expect(document.querySelector('[data-confidence-counts="medium"]')).toHaveTextContent(
      '5 proven, 1 strong, 1 plausible',
    )
    expect(document.querySelector('[data-confidence-counts="info"]')).toHaveTextContent(
      '10 proven, 9 strong, 7 plausible, 3 weak',
    )
  })
})
