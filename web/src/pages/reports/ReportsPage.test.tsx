// Tests for the Reports list: its title and empty states say "report", the filters' URL round
// trip and the API query they make, the page updating the URL and the query when a filter
// changes, and old /scans links (the list with its filters, one scan, an app's Scans page)
// landing on the reports.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, ReportsPage, MovedAppPage,
// lib/scanFilters. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import { MovedAppPage, RenamedScans } from '@/components/MovedAppPage'
import { readScanFilters, scanQuery, writeScanFilters } from '@/lib/scanFilters'
import ReportsPage from './ReportsPage'
import { pickOption } from '@/test/select'

const useScans = vi.fn((..._args: unknown[]) => ({ isLoading: false, data: [] }))
vi.mock('@/api/hooks', () => ({
  useApps: () => ({ data: [{ id: 1, name: 'Shop', status: 'active' }] }),
  useScans: (...args: unknown[]) => useScans(...args),
}))
vi.mock('@/components/NewScanDialog', () => ({ NewScanButton: () => null }))

function Where() {
  const { pathname, search } = useLocation()
  return <div data-testid="where">{pathname + search}</div>
}

describe('report filters', () => {
  it('reads and writes the URL and turns into the API query', () => {
    const f = readScanFilters(new URLSearchParams('time=7d&status=running&by=people&check=tls'))
    expect(writeScanFilters(f).toString()).toBe('time=7d&status=running&by=people&check=tls')
    expect(scanQuery(f)).toEqual({
      status: ['queued', 'running', 'cancelling'],
      trigger: ['manual', 'first', 'upload'],
      check: 'tls',
      within_hours: 168,
      commit_code: false,
    })
    expect(writeScanFilters(readScanFilters(new URLSearchParams())).toString()).toBe('')
    expect(scanQuery(readScanFilters(new URLSearchParams()))).toEqual({
      status: undefined,
      trigger: undefined,
      check: undefined,
      within_hours: undefined,
      // Code scans a commit started are left out until asked for.
      commit_code: false,
    })
    const withCommits = readScanFilters(new URLSearchParams('commits=1'))
    expect(writeScanFilters(withCommits).toString()).toBe('commits=1')
    expect(scanQuery(withCommits).commit_code).toBeUndefined()
    // Asking for what commits started, or for the code scan, means wanting them too.
    expect(scanQuery(readScanFilters(new URLSearchParams('by=commit'))).commit_code).toBeUndefined()
    expect(
      scanQuery(readScanFilters(new URLSearchParams('check=code_scan'))).commit_code,
    ).toBeUndefined()
  })

  it('is called Reports, with report words when empty', () => {
    render(
      <MemoryRouter initialEntries={['/reports']}>
        <ReportsPage />
      </MemoryRouter>,
    )
    expect(screen.getByRole('heading', { level: 1, name: 'Reports' })).toBeInTheDocument()
    expect(screen.getByText('No reports yet')).toBeInTheDocument()
    expect(screen.getByText('Start a report from an app.')).toBeInTheDocument()
  })

  it('applies filters from the URL and writes changes back', async () => {
    render(
      <MemoryRouter initialEntries={['/reports?app=1&status=failed']}>
        <ReportsPage />
        <Where />
      </MemoryRouter>,
    )
    expect(useScans).toHaveBeenLastCalledWith(
      1,
      25,
      expect.objectContaining({ status: ['failed'] }),
    )
    expect(screen.getByText('No reports match')).toBeInTheDocument()

    await pickOption(userEvent, screen.getByLabelText('Time'), '24h')
    expect(screen.getByTestId('where')).toHaveTextContent('/reports?app=1&time=24h&status=failed')
    expect(useScans).toHaveBeenLastCalledWith(
      1,
      25,
      expect.objectContaining({ within_hours: 24, status: ['failed'] }),
    )

    await userEvent.click(screen.getAllByRole('button', { name: /Clear filters/ })[0])
    expect(screen.getByTestId('where')).toHaveTextContent(/^\/reports$/)
  })

  it('drops an app that does not exist, so a stale link cannot empty the list', () => {
    render(
      <MemoryRouter initialEntries={['/reports?app=999']}>
        <ReportsPage />
      </MemoryRouter>,
    )
    expect(screen.getByRole('combobox', { name: 'App' })).toHaveAttribute('data-value', '')
    expect(useScans).toHaveBeenLastCalledWith(undefined, 25, expect.anything())
    expect(screen.getByText('No reports yet')).toBeInTheDocument()
  })
})

describe('old scan links', () => {
  function at(path: string) {
    render(
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/scans/*" element={<RenamedScans />} />
          <Route path="/apps/:id/scans" element={<MovedAppPage to="reports" />} />
          <Route path="*" element={<Where />} />
        </Routes>
      </MemoryRouter>,
    )
    return screen.getByTestId('where')
  }

  it('sends one scan to its report', () => {
    expect(at('/scans/42')).toHaveTextContent(/^\/reports\/42$/)
  })

  it('sends the list, with its filters, to the reports list', () => {
    expect(at('/scans?status=failed')).toHaveTextContent(/^\/reports\?status=failed$/)
  })

  it("sends an app's Scans page to its Reports page", () => {
    expect(at('/apps/3/scans')).toHaveTextContent(/^\/apps\/3\/reports$/)
  })
})
