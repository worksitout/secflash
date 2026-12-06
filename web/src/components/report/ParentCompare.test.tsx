// Tests for "Compared with <parent>" on a preview's report: both lists with their counts, the
// parent's newest report linked, a parent issue opening its issue page, and the note when the
// parent has no finished report yet.
// Uses: vitest, @testing-library/react, report/ParentCompare. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { ParentCompare, ReportData } from '@/api/report'
import { ParentCompareBlock } from './ParentCompare'

const item = (id: number, title: string) => ({
  finding_id: id,
  code: 'SF-SEC-101',
  check_id: 'headers.csp',
  title,
  severity: 'critical' as const,
  location: 'https://x/',
})
const counts = { critical: 1, medium: 0, info: 0 }
const compare: ParentCompare = {
  parent_id: 4,
  parent_name: 'Shop',
  parent_url: 'https://shop.example',
  parent_scan_id: 30,
  parent_scanned: true,
  new_vs_parent_counts: counts,
  new_vs_parent: [item(9, 'Cookie without Secure')],
  only_on_parent_counts: counts,
  only_on_parent: [item(3, 'No HSTS')],
}
const report = { groups: [] } as unknown as ReportData

describe('ParentCompareBlock', () => {
  it('lists what only the preview and only the parent have', () => {
    render(
      <MemoryRouter>
        <ParentCompareBlock c={compare} r={report} />
      </MemoryRouter>,
    )
    expect(screen.getByRole('heading', { name: 'Compared with Shop' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Its newest report' })).toHaveAttribute(
      'href',
      '/reports/30',
    )
    expect(screen.getByText('Cookie without Secure')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /No HSTS/ })).toHaveAttribute('href', '/issues/3')
  })

  it('says when the parent has no report yet', () => {
    render(
      <MemoryRouter>
        <ParentCompareBlock
          c={{ ...compare, parent_scan_id: null, parent_scanned: false, only_on_parent: [] }}
          r={report}
        />
      </MemoryRouter>,
    )
    expect(screen.getByText(/every issue here counts as new/)).toBeInTheDocument()
  })
})
