// Tests for ScanRow (one report in the Reports list): the whole row opens the report, finished or
// still running, and only a queued or running one has a Cancel button; what it covered and who
// started it use the report words (MCP too); the age shows the exact time on hover; and
// startedByLabel and reportKindLabel name every trigger and kind.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, ScanRow, lib/scanFilters,
// lib/utils. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { Scan } from '@/api/types'
import { reportKindLabel, startedByLabel } from '@/lib/scanFilters'
import { dateTime } from '@/lib/utils'
import { ScanRow } from './ScanRow'

const cancel = vi.fn()
vi.mock('@/api/hooks-trash', () => ({
  useMoveToTrash: () => ({ mutate: vi.fn(), isPending: false }),
  useRestoreFromTrash: () => ({ mutate: vi.fn(), isPending: false }),
  useRenameReport: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks-scans', () => ({
  useCancelScan: () => ({ mutate: cancel, isPending: false }),
}))

const scan = (id: number, status: string): Scan => ({
  id,
  app_id: 1,
  app_name: 'Shop',
  kind: 'custom',
  trigger: 'manual',
  commit_code_scan: false,
  status,
  progress: '',
  error: '',
  summary: {},
  created_at: '2026-10-01T00:00:00Z',
  started_at: '2026-10-01T00:00:00Z',
  finished_at: status === 'done' ? '2026-10-01T00:01:00Z' : null,
})

describe('report row', () => {
  it('opens a finished report in one click, with one link only', () => {
    render(
      <MemoryRouter>
        <ScanRow scan={scan(7, 'done')} />
      </MemoryRouter>,
    )
    expect(screen.getAllByRole('link')).toHaveLength(1)
    expect(screen.getByRole('link', { name: /^Custom report/ })).toHaveAttribute(
      'href',
      '/reports/7',
    )
    expect(screen.queryByRole('button', { name: /Cancel/ })).toBeNull()
  })

  it('opens a running report on the same page, and has a Cancel button', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <ScanRow scan={scan(8, 'running')} />
      </MemoryRouter>,
    )
    expect(screen.getByRole('link', { name: /^Custom report/ })).toHaveAttribute(
      'href',
      '/reports/8',
    )
    await user.click(screen.getByRole('button', { name: 'Cancel report #8 of Shop' }))
    expect(cancel).toHaveBeenCalledWith(8, expect.anything())
  })

  it('shows a report being cancelled as such, with nothing more to click', () => {
    render(
      <MemoryRouter>
        <ScanRow scan={scan(9, 'cancelling')} />
      </MemoryRouter>,
    )
    expect(screen.getByText('Cancelling')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Cancelling/ })).toBeDisabled()
  })

  it('says who started it in plain words and gives the exact time on hover', () => {
    render(
      <MemoryRouter>
        <ScanRow scan={{ ...scan(9, 'done'), trigger: 'mcp' }} />
      </MemoryRouter>,
    )
    expect(screen.getByRole('link', { name: /^Custom report/ })).toHaveTextContent('(MCP)')
    const time = document.querySelector('time')!
    expect(time).toHaveAttribute('datetime', '2026-10-01T00:00:00Z')
    expect(time).toHaveAttribute('title', dateTime('2026-10-01T00:00:00Z'))
  })

  it('calls a commit’s code scan what it is', () => {
    render(
      <MemoryRouter>
        <ScanRow scan={{ ...scan(9, 'done'), trigger: 'commit', commit_code_scan: true }} />
      </MemoryRouter>,
    )
    expect(screen.getByRole('link', { name: /^Code scan after a commit/ })).toHaveTextContent(
      '(New commit)',
    )
  })

  it('names every trigger like the Started by filter, and every kind', () => {
    expect(startedByLabel('manual')).toBe('Person')
    expect(startedByLabel('first')).toBe('Person, first report')
    expect(startedByLabel('upload')).toBe('Person, uploaded file')
    expect(startedByLabel('schedule')).toBe('Schedule')
    expect(startedByLabel('commit')).toBe('New commit')
    expect(startedByLabel('recheck')).toBe('Re-check')
    expect(startedByLabel('mcp')).toBe('MCP')
    expect(startedByLabel('something_new')).toBe('something_new')
    expect(reportKindLabel('full')).toBe('Full report')
    expect(reportKindLabel('recheck')).toBe('Re-check')
    expect(reportKindLabel('something_new')).toBe('something_new')
  })
})
