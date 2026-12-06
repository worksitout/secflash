// Tests for the report page with the eight scenario fixtures written by the api tests
// (tests/test_report_scenarios.py): tabs switch, the severity popover jumps to a finding (switching
// tab and device and opening its panel) and closes on Escape, the device switch, one open panel at a
// time, the pages Speed tested, the built-in summary and next steps (each a jump to its row), empty
// and clean states, the compact re-check, one group without a tab bar, and each kind of failure
// with its own words.
// Uses: vitest, @testing-library/react, pages/reports/ReportPage, report/fixtures. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { ReportData } from '@/api/report'
import { ReportBody } from '@/pages/reports/ReportPage'
import basics from './fixtures/basics.json'
import clean from './fixtures/clean.json'
import failures from './fixtures/failures.json'
import first from './fixtures/first.json'
import full from './fixtures/full.json'
import recheck from './fixtures/recheck.json'
import speed from './fixtures/speed.json'
import zap from './fixtures/zap.json'

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useStartScan: () => idle,
  useSpeedPages: () => ({ data: undefined }),
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useApps: () => ({ data: [] }),
}))

function show(data: unknown) {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <ReportBody r={data as ReportData} />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const panel = (key: string) => document.getElementById(`panel-${key}`)!

/** The row's line: the rest of the page is hidden from the accessibility tree while a panel is open. */
const rowButton = (code: string) =>
  within(document.getElementById(`f-${code}`)!).getAllByRole('button', { hidden: true })[0]

async function closePanel() {
  await userEvent.keyboard('{Escape}')
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
}

// The full report is a big DOM for jsdom; give each test room.
describe('Report', { timeout: 30000 }, () => {
  it('switches group tabs', async () => {
    show(full)
    const tabs = screen.getAllByRole('tab')
    expect(tabs.map((t) => t.textContent)).toEqual([
      expect.stringContaining('Security'),
      expect.stringContaining('Exposure'),
      expect.stringContaining('Speed'),
      expect.stringContaining('Email and domain'),
    ])
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true')
    expect(panel('exposure')).toHaveClass('hidden')
    await userEvent.click(screen.getByRole('tab', { name: /Exposure/ }))
    expect(screen.getByRole('tab', { name: /Exposure/ })).toHaveAttribute('aria-selected', 'true')
    expect(panel('exposure')).not.toHaveClass('hidden')
    expect(panel('security')).toHaveClass('hidden')
  })

  it('jumps from the severity popover to a finding on its tab and device', async () => {
    show(full)
    const sev = (k: string) => document.querySelector<HTMLButtonElement>(`[data-sev="${k}"]`)!
    await userEvent.click(sev('medium'))
    const menu = screen.getByRole('menu', { name: 'Fix soon' })
    await userEvent.click(within(menu).getByRole('menuitem', { name: /SF-SPD-104/ }))
    expect(screen.queryByRole('menu')).toBeNull()
    expect(rowButton('SF-SPD-104')).toHaveAttribute('aria-expanded', 'true')
    expect(await screen.findByRole('dialog')).toHaveAttribute('data-issue-sheet', 'SF-SPD-104')
    await closePanel()
    expect(screen.getByRole('tab', { name: /Speed/ })).toHaveAttribute('aria-selected', 'true')
    await waitFor(() => expect(rowButton('SF-SPD-104')).toHaveFocus())
    // Escape closes the popover.
    await userEvent.click(sev('info'))
    expect(screen.getByRole('menu')).toBeInTheDocument()
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByRole('menu')).toBeNull()
  })

  it('shows the built-in summary, and next steps that jump to their row', async () => {
    show(full)
    const o = screen.getByRole('region', { name: 'Overview' })
    const lines = within(within(o).getByRole('list', { name: 'Summary' })).getAllByRole('listitem')
    expect(lines[0]).toHaveTextContent(/^ScoresOverall 83 out of 100 · Security 81/)
    expect(lines.map((li) => li.firstElementChild!.textContent)).toContain('To fix')
    expect(within(o).getByText(/Load test \(Locust\) was stopped/)).toBeInTheDocument()
    const steps = within(screen.getByRole('region', { name: 'Next steps' })).getByRole('list', {
      name: 'Issues to fix first',
    })
    const items = within(steps).getAllByRole('listitem')
    expect(items.map((li) => within(li).getByText(/^SF-/).textContent)).toEqual([
      'SF-SEC-603',
      'SF-SEC-104',
      'SF-EXP-201',
      'SF-EML-103',
      'SF-SPD-203',
    ])
    await userEvent.click(within(items[4]).getByRole('button', { name: /accessible name/ }))
    expect(rowButton('SF-SPD-203')).toHaveAttribute('aria-expanded', 'true')
    expect(await screen.findByRole('dialog')).toHaveAttribute('data-issue-sheet', 'SF-SPD-203')
    await closePanel()
    expect(screen.getByRole('tab', { name: /Speed/ })).toHaveAttribute('aria-selected', 'true')
  })

  it('switches device on Speed', async () => {
    show(full)
    await userEvent.click(document.getElementById('tab-speed')!)
    const [mobile, desktop] = panel('speed').querySelectorAll<HTMLButtonElement>('[aria-pressed]')
    expect(mobile).toHaveTextContent('Mobile')
    expect(mobile).toHaveAttribute('aria-pressed', 'true')
    const mobileBox = panel('speed').querySelector('[data-device="mobile"]')!
    const desktopBox = panel('speed').querySelector('[data-device="desktop"]')!
    expect(desktopBox).toHaveClass('hidden')
    await userEvent.click(desktop)
    expect(desktop).toHaveAttribute('aria-pressed', 'true')
    expect(mobileBox).toHaveClass('hidden')
    expect(desktopBox).not.toHaveClass('hidden')
    // The contrast issue is mobile-only; the button names one is on both devices.
    expect(within(desktopBox as HTMLElement).queryByText('SF-SPD-207')).toBeNull()
    expect(within(desktopBox as HTMLElement).getByText('SF-SPD-203')).toBeInTheDocument()
  })

  it('lists the pages Speed tested, with the shown device score', async () => {
    show(full)
    await userEvent.click(document.getElementById('tab-speed')!)
    const line = within(panel('speed')).getByText(/Page tested/)
    expect(line).toHaveTextContent('Page tested: /71')
    const [, desktop] = panel('speed').querySelectorAll<HTMLButtonElement>('[aria-pressed]')
    await userEvent.click(desktop)
    expect(line).toHaveTextContent('Page tested: /94')
  })

  it('opens one finding at a time, in the one panel', async () => {
    show(full)
    await userEvent.click(rowButton('SF-SEC-104'))
    expect(rowButton('SF-SEC-104')).toHaveAttribute('aria-expanded', 'true')
    expect(await screen.findByText('SecFlash text for SF-SEC-104')).toBeInTheDocument()
    await closePanel()
    await userEvent.click(rowButton('SF-SEC-106'))
    expect((await screen.findAllByText(/Also found by ZAP/)).length).toBeGreaterThan(0)
    await closePanel()
    await userEvent.click(rowButton('SF-SEC-603'))
    expect(screen.getAllByRole('dialog')).toHaveLength(1)
    expect(rowButton('SF-SEC-603')).toHaveAttribute('aria-expanded', 'true')
    expect(rowButton('SF-SEC-104')).toHaveAttribute('aria-expanded', 'false')
    // A closed row's body isn't rendered.
    expect(screen.queryByText('SecFlash text for SF-SEC-104')).toBeNull()
  })

  it('shows calm empty states for a clean scan', () => {
    show(clean)
    expect(screen.getByText('Nothing to fix.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Fix now/ })).toBeDisabled()
    expect(screen.getByRole('button', { name: /Fix soon/ })).toBeDisabled()
    expect(screen.getAllByText(/^All \d+ checks passed$/).length).toBe(2)
    // In the summary, and above Next steps with Run them.
    expect(screen.getAllByText(/Not checked in this report: Exposure and Speed/)).toHaveLength(2)
    expect(
      within(screen.getByRole('region', { name: 'Overview' })).getByText(
        /Nothing needs fixing: everything this report checked passed/,
      ),
    ).toBeInTheDocument()
  })

  it('leaves out deltas and changes on a first scan, and shows them later', () => {
    const { unmount } = show(first)
    expect(screen.queryByText(/^What changed since report #/)).toBeNull()
    expect(screen.queryByText(/since /)).toBeNull()
    unmount()
    show(full)
    expect(screen.getByText(/^What changed since report #/)).toBeInTheDocument()
  })

  it('opens the parts below the tabs with a Report summary heading, only when there are tabs', () => {
    const { unmount } = show(full)
    expect(screen.getByRole('heading', { name: 'Report summary' })).toBeInTheDocument()
    unmount()
    show(speed)
    expect(screen.queryByRole('heading', { name: 'Report summary' })).toBeNull()
  })

  it('renders a compact re-check', () => {
    show(recheck)
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Re-check: still open')
    expect(screen.queryByRole('tablist')).toBeNull()
    expect(screen.queryByText('Fix first')).toBeNull()
    expect(screen.getByText('SF-EML-103')).toBeInTheDocument()
    expect(screen.getByText('What ran')).toBeInTheDocument()
  })

  it('has no tab bar for one group, and a device label when only one ran', () => {
    show(speed)
    expect(screen.queryByRole('tablist')).toBeNull()
    expect(screen.getByText('Mobile only')).toBeInTheDocument()
    expect(screen.queryByRole('group', { name: 'Device' })).toBeNull()
  })

  it('fills the tab row with the groups that ran', () => {
    const { unmount } = show(basics)
    expect(screen.getByRole('tablist')).toHaveClass('grid-cols-2')
    unmount()
    show(zap)
    expect(screen.queryByRole('tablist')).toBeNull()
    expect(screen.getByRole('heading', { name: 'Attack tests (ZAP)' })).toBeInTheDocument()
  })

  it('says what each score rests on, or why there is none', () => {
    const groups = (basics as unknown as ReportData).groups.map((g, i) =>
      i === 0
        ? { ...g, basis: { ran: 6, of: 9 } }
        : { ...g, score: null, basis: { ran: 0, of: 2 }, no_score: 'No score. The firewall blocked it.' },
    )
    show({ ...basics, groups })
    expect(screen.getAllByText('Based on 6 of 9 checks').length).toBeGreaterThan(0)
    expect(screen.getAllByText('No score. The firewall blocked it.').length).toBeGreaterThan(0)
  })

  it('says a commit’s code scan left the other groups out, and links the report that had them', () => {
    const report = {
      ...(basics as unknown as ReportData).report,
      title: 'Code scan after a commit',
      commit_code_scan: true,
      other_groups: { id: 7, finished_at: null },
    }
    show({ ...basics, report })
    expect(screen.getByRole('heading', { name: 'Code scan after a commit' })).toBeInTheDocument()
    expect(screen.getByText(/The other groups weren’t part of this run/)).toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Open the newest report that had them' }),
    ).toHaveAttribute('href', '/reports/7')
  })

  it('tells each kind of failure apart', () => {
    show(failures)
    const table = screen.getByRole('table')
    for (const label of [
      'Partial',
      'Needs setup',
      'Stopped',
      'Ran out of memory',
      'Crashed',
      'Not applicable',
    ])
      expect(within(table).getAllByText(label).length).toBeGreaterThan(0)
    expect(screen.getAllByRole('link', { name: 'How to let SecFlash through' })[0]).toHaveAttribute(
      'href',
      '/docs/host-firewall-blocks',
    )
    // Opens the Integrations pop-up on the Google card, on top of the report.
    expect(
      screen.getAllByRole('link', { name: 'Add your Google API key' })[0].getAttribute('href'),
    ).toMatch(/\?integrations=google$/)
    expect(screen.getAllByRole('button', { name: /Run again/ }).length).toBeGreaterThan(0)
    expect(
      screen.getByText(/378 of 379 names checked/, { selector: 'td span' }),
    ).toBeInTheDocument()
  })
})
