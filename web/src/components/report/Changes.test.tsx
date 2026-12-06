// Tests for What changed (report/Changes) in the full report: every line is a keyboard-reachable
// link; an open finding jumps to its row in its group tab, opens it and highlights it; a fixed one
// links to its issue; more than 10 lines get their own scroll bar.
// Uses: vitest, @testing-library/react, pages/reports/ReportPage, report/fixtures.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { ChangeItem, ReportData } from '@/api/report'
import { ReportBody } from '@/pages/reports/ReportPage'
import full from './fixtures/full.json'

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useStartScan: () => idle,
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useApps: () => ({ data: [] }),
  useSpeedPages: () => ({ data: undefined }),
}))

function show(data: ReportData) {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <ReportBody r={data} />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const changes = () => document.querySelector<HTMLElement>('[data-changes]')!

describe('What changed', { timeout: 30000 }, () => {
  it('jumps from a new item to its finding in its tab, opened and highlighted', async () => {
    show(structuredClone(full) as unknown as ReportData)
    expect(screen.getByRole('tab', { name: /Security/ })).toHaveAttribute('aria-selected', 'true')
    const code = within(changes()).getByRole('link', { name: 'SF-EXP-201' })
    const item = within(code.closest('li')!).getByRole('button')
    item.focus()
    expect(item).toHaveFocus() // keyboard reachable
    await userEvent.keyboard('{Enter}')
    const row = document.getElementById('f-SF-EXP-201')!
    expect(await screen.findByRole('dialog')).toHaveAttribute('data-issue-sheet', 'SF-EXP-201')
    expect(within(row).getAllByRole('button', { hidden: true })[0]).toHaveAttribute(
      'aria-expanded',
      'true',
    )
    expect(row).toHaveAttribute('data-flash', 'true')
    expect(screen.getByRole('tab', { name: /Exposure/, hidden: true })).toHaveAttribute(
      'aria-selected',
      'true',
    )
  })

  it('links a fixed item to its issue', () => {
    show(structuredClone(full) as unknown as ReportData)
    const code = within(changes()).getByRole('link', { name: 'SF-SEC-108' })
    const link = within(code.closest('li')!).getAllByRole('link')[1]
    expect(link).toHaveAttribute('href', '/issues/2')
  })

  it('gives a list longer than 10 its own scroll bar', () => {
    const r = structuredClone(full) as unknown as ReportData
    const base = r.changes!.new
    const many: ChangeItem[] = Array.from({ length: 12 }, (_, i) => ({
      ...base[i % base.length],
      finding_id: 100 + i,
    }))
    r.changes = { ...r.changes!, new: many }
    show(r)
    const list = changes().querySelector('[data-change-list="New"]')!
    expect(list).toHaveClass('max-h-72', 'overflow-y-auto')
    expect(list).toHaveAttribute('tabindex', '0')
    const fixed = changes().querySelector('[data-change-list="Fixed"]')!
    expect(fixed).not.toHaveClass('overflow-y-auto')
  })
})
