// Accessibility tests: "Skip to content" is the first Tab stop and moves focus into <main>; the App
// settings jump list moves focus to the section it jumps to; Clear in the bulk-select bar hands
// focus back to the select-all box; a running report's progress is announced; result counts are
// announced in a polite live region.
// Uses: vitest, @testing-library/react, @tanstack/react-query, LiveRegion, BulkBar, settingsLayout,
// report/RunProgress, lib/useSelection.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { ReportData } from '@/api/report'
import type { ScanDetail } from '@/api/types'
import { RunProgress } from '@/components/report/RunProgress'
import { useSelection } from '@/lib/useSelection'
import { SettingsNav, SettingsSection } from '@/pages/app/settingsLayout'
import { BulkBar, SelectBox } from './BulkBar'
import { LiveRegion, MAIN_ID, SkipLink, countText } from './LiveRegion'

vi.mock('@/api/hooks', () => ({
  // ScanActions (Cancel, Retry, Delete) refreshes every list after an action.
  useRefreshAll: () => () => undefined,
}))

const job = (kind: string, status: string) => ({
  kind,
  label: kind,
  status,
  attempts: 1,
  last_error: '',
  created_at: '2026-10-17T08:00:00Z',
  started_at: '2026-10-17T08:00:05Z',
  finished_at: null,
})
const running: ScanDetail = {
  id: 5,
  app_id: 1,
  app_name: 'Shop',
  kind: 'custom',
  trigger: 'manual',
  commit_code_scan: false,
  status: 'running',
  progress: 'Visiting pages (2 of 5)',
  error: '',
  summary: {},
  jobs: [job('headers', 'done'), job('tls', 'running')],
  created_at: '2026-10-17T08:00:00Z',
  started_at: '2026-10-17T08:00:05Z',
  finished_at: null,
}
const liveReport = {
  app: { id: 1, name: 'Shop', url: 'https://shop.test' },
  scan: running,
} as unknown as ReportData

describe('accessibility', () => {
  it('Skip to content is the first Tab stop and moves focus into main', async () => {
    const user = userEvent.setup()
    render(
      <>
        <SkipLink />
        <nav>
          <a href="/x">Sidebar link</a>
        </nav>
        <main id={MAIN_ID} tabIndex={-1}>
          <button type="button">In the page</button>
        </main>
      </>,
    )
    await user.tab()
    const skip = screen.getByRole('link', { name: 'Skip to content' })
    expect(skip).toHaveFocus()
    await user.click(skip)
    expect(document.getElementById(MAIN_ID)).toHaveFocus()
    await user.tab()
    expect(screen.getByRole('button', { name: 'In the page' })).toHaveFocus()
  })

  it('the jump list moves focus to the section it jumps to', async () => {
    const user = userEvent.setup()
    render(
      <>
        <SettingsNav
          sections={[
            ['general', 'General'],
            ['danger', 'Danger zone'],
          ]}
        />
        <SettingsSection id="general" title="General">
          <button type="button">Save name</button>
        </SettingsSection>
        <SettingsSection id="danger" title="Danger zone">
          <button type="button">Delete app</button>
        </SettingsSection>
      </>,
    )
    await user.click(screen.getByRole('link', { name: 'Danger zone' }))
    expect(screen.getByRole('region', { name: 'Danger zone' })).toHaveFocus()
    await user.tab()
    expect(screen.getByRole('button', { name: 'Delete app' })).toHaveFocus()
  })

  it('Clear in the bulk bar gives focus back to the select-all box', async () => {
    function List() {
      const selection = useSelection([1, 2])
      return (
        <BulkBar selection={selection} shown={2} noun="issue">
          <button type="button">Ignore</button>
        </BulkBar>
      )
    }
    function Rows() {
      return (
        <>
          <List />
          <SelectBox checked={false} label="other" onChange={() => {}} />
        </>
      )
    }
    const user = userEvent.setup()
    render(<Rows />)
    await user.click(screen.getByRole('checkbox', { name: 'Select all 2 issues shown' }))
    await user.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.getByRole('checkbox', { name: 'Select all 2 issues shown' })).toHaveFocus()
  })

  it('announces a running report and result counts politely', () => {
    // The live report's Cancel button uses a mutation, which needs a QueryClient.
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <RunProgress r={liveReport} scan={running} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(
      screen
        .getAllByRole('status')
        .some((el) => el.textContent?.includes('Report running. 1 of 2 checks finished.')),
    ).toBe(true)
    render(<LiveRegion text={`${countText(3, 'issue')} found`} />)
    const counts = screen.getByText('3 issues found')
    expect(counts).toHaveAttribute('aria-live', 'polite')
    expect(countText(1, 'issue')).toBe('1 issue')
    expect(countText(25, 'alert', true)).toBe('25+ alerts')
    expect(countText(2, 'entry', false, 'entries')).toBe('2 entries')
  })
})
