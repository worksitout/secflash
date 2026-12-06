// Tests for the code chip wherever an issue shows (issue row, server or Cloud result, Monitoring
// row, threat, What changed, the report's jump menu): hover or keyboard focus gives the name and one
// sentence, a click opens the code panel, or on an issue row that row's own panel and never a second
// one, an unknown code still reads sensibly; and the new groups on the Issue codes docs page.
// Uses: vitest, testing-library, those components, DocsPage, lib/issueCodes. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { CirclePlus } from 'lucide-react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import type { Finding, Threat } from '@/api/types'
import { IssueRow } from '@/components/IssueRow'
import { ChangeColumn } from '@/components/report/Changes'
import { CodeChip, CodeTip } from '@/components/report/Codes'
import { ResultRow } from '@/components/ResultRow'
import { CODE_GROUPS, codeInfo } from '@/lib/issueCodes'
import { DocsPage } from '@/pages/DocsPage'
import { MonitorRows } from '@/pages/monitoring/MonitorRows'
import { ThreatRow } from '@/pages/monitoring/ThreatRow'
import type { MonitorRow } from '@/pages/monitoring/types'

function Where() {
  const { pathname } = useLocation()
  return <output data-testid="where">{pathname}</output>
}

// An issue row's panel has the assignee picker, which reads the people list.
const inRouter = (ui: React.ReactElement) =>
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={['/start']}>
        {ui}
        <Where />
      </MemoryRouter>
    </QueryClientProvider>,
  )

const issue = (over: Partial<Finding> = {}) =>
  ({
    id: 7,
    app_id: 1,
    app_name: 'Shop',
    title: 'App is down',
    code: 'SF-UPT-101',
    location: 'https://shop.test/',
    severity: 'critical',
    status: 'open',
    source: 'headers',
    manual_fixed: false,
    evidence: {},
    first_seen: '2026-10-01T00:00:00Z',
    ...over,
  }) as unknown as Finding

const result = {
  check_id: 'cloud.hetzner.no_firewall.box',
  code: 'SF-CLD-101',
  severity: 'medium',
  title: 'Server box has no Hetzner firewall',
  location: 'hetzner:box',
}

const chip = (code: string) => screen.getByRole('link', { name: code })

async function opensThePanel(code: string) {
  const user = userEvent.setup()
  await user.click(chip(code))
  const sheet = await screen.findByRole('dialog')
  expect(sheet).toHaveAttribute('data-code-sheet', code)
  expect(sheet).toHaveTextContent(codeInfo(code)!.meaning)
  expect(screen.getByTestId('where')).toHaveTextContent('/start')
}

/** On a row the chip opens the row's own panel: one panel, with the row's issue in it. */
async function opensTheRow(code: string, title: string) {
  const user = userEvent.setup()
  await user.click(chip(code))
  const sheets = await screen.findAllByRole('dialog')
  expect(sheets).toHaveLength(1)
  expect(sheets[0]).toHaveAttribute('data-issue-sheet', code)
  expect(sheets[0]).toHaveTextContent(title)
  expect(screen.getByTestId('where')).toHaveTextContent('/start')
}

describe('Code chips in every place an issue shows', () => {
  it('explains itself on keyboard focus with the name and one sentence', async () => {
    inRouter(<CodeChip code="SF-SRV-201" />)
    act(() => chip('SF-SRV-201').focus())
    const tip = await screen.findByRole('tooltip')
    expect(tip).toHaveTextContent('SSH accepts password logins')
    expect(tip).toHaveTextContent(codeInfo('SF-SRV-201')!.meaning)
  })

  it('reads sensibly for a code the catalogue doesn’t know', async () => {
    const user = userEvent.setup()
    inRouter(<CodeChip code="SF-NEW-123" />)
    act(() => chip('SF-NEW-123').focus())
    expect(await screen.findByRole('tooltip')).toHaveTextContent('A SecFlash issue code')
    await user.click(chip('SF-NEW-123'))
    expect(await screen.findByRole('dialog')).toHaveTextContent('SecFlash code')
  })

  it('sits beside an issue row’s button, not in it, and opens the same panel', async () => {
    inRouter(<IssueRow issue={issue()} />)
    const row = screen.getByRole('button', { name: /App is down/ })
    expect(within(row).queryByText('SF-UPT-101')).toBeNull()
    await opensTheRow('SF-UPT-101', 'App is down')
  })

  it('leaves out the chip for an issue with no code', () => {
    inRouter(<IssueRow issue={issue({ code: null })} />)
    expect(document.querySelector('[data-code-chip]')).toBeNull()
  })

  it('shows on a server or Cloud result, and a stored one without a code still renders', async () => {
    const { unmount } = inRouter(<ResultRow scope="cloud:hetzner" item={result} />)
    await opensTheRow('SF-CLD-101', result.title)
    unmount()
    inRouter(<ResultRow scope="cloud:hetzner" item={{ ...result, code: undefined }} />)
    expect(screen.getByText(result.title)).toBeInTheDocument()
    expect(document.querySelector('[data-code-chip]')).toBeNull()
  })

  it('shows on a Monitoring row', async () => {
    const row: MonitorRow = {
      id: '1',
      severity: 'medium',
      title: 'A new one',
      at: '2026-10-01T00:00:00Z',
      tag: 'SF-SEC-101',
      href: '/issues/1',
      words: 'SF-SEC-101',
      source: { type: 'app', name: 'Shop', project: 'Default' },
    }
    inRouter(<MonitorRows rows={[row]} label="Changes" empty="Nothing" />)
    await opensTheRow('SF-SEC-101', 'A new one')
  })

  it('shows on a threat', async () => {
    const threat = {
      id: 1,
      title: 'A hole in left-pad',
      code: 'SF-THR-101',
      ref: 'GHSA-aaaa',
      link: 'https://osv.dev/vulnerability/GHSA-aaaa',
      severity: 'high',
      state: 'affects',
      why: '',
      matches: [],
      cves: [],
      exploited: false,
      no_fix: false,
      epss_percent: null,
      first_seen_at: '2026-10-01T00:00:00Z',
    } as unknown as Threat
    inRouter(<ThreatRow t={threat} />)
    await opensThePanel('SF-THR-101')
  })

  it('keeps a What changed line’s link apart from its chip', async () => {
    inRouter(
      <ChangeColumn
        title="New"
        items={[{ code: 'SF-SEC-108', title: 'Server version shown', finding_id: 2 }]}
        Icon={CirclePlus}
        tone="text-medium"
        empty="Nothing new."
        rows={new Set()}
      />,
    )
    expect(screen.getByRole('link', { name: 'Server version shown' })).toHaveAttribute(
      'href',
      '/issues/2',
    )
    await opensThePanel('SF-SEC-108')
  })

  it('explains a code on hover where it sits inside a button, without a link of its own', async () => {
    const user = userEvent.setup()
    const jump = vi.fn()
    render(
      <button type="button" onClick={jump}>
        <CodeTip code="SF-SEC-104" />
      </button>,
    )
    expect(screen.queryByRole('link')).toBeNull()
    await user.hover(screen.getByText('SF-SEC-104'))
    expect(await screen.findByRole('tooltip')).toHaveTextContent(codeInfo('SF-SEC-104')!.name)
    await user.click(screen.getByRole('button'))
    expect(jump).toHaveBeenCalledOnce()
  })
})

describe('The Issue codes docs page', () => {
  it('picks up the hosting, server and uptime groups on its own', () => {
    expect(CODE_GROUPS.map((g) => g.code)).toEqual(
      expect.arrayContaining(['CLD', 'SRV', 'UPT']),
    )
    render(
      <MemoryRouter initialEntries={['/docs/issue-codes']}>
        <Routes>
          <Route path="/docs/:pageId" element={<DocsPage />} />
        </Routes>
      </MemoryRouter>,
    )
    for (const id of ['group-CLD', 'group-SRV', 'group-UPT', 'range-CLD-500', 'range-SRV-200']) {
      expect(document.getElementById(id), id).not.toBeNull()
    }
    for (const code of ['SF-CLD-101', 'SF-CLD-599', 'SF-SRV-702', 'SF-UPT-101', 'SF-UPT-099']) {
      expect(document.getElementById(code), code).not.toBeNull()
    }
    expect(within(document.getElementById('SF-SRV-201')!).getByText('How to fix')).toBeInTheDocument()
  })
})
