// Tests for the one issue row and the one issue panel: a row is a single line (ID, title, location,
// severity, in that order) with the detail left out; Enter or a click opens the right-side panel with
// everything, Esc closes it and focus goes back to the row; the ID opens the same panel, never a
// second one; the row's Issue page stays reachable; and Mark as expected in the panel is a labelled
// button. Report, server and Cloud, Issues and Monitoring rows are all covered here. The panel's
// layout too: head band, strip of facts, body in sections, foot band, and no empty foot.
// Uses: vitest, @testing-library/react, IssueRow, ResultRow, MonitorRows, report (FindingRow,
// ReportSheet, state). Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { Row } from '@/api/report'
import type { Finding } from '@/api/types'
import { IssueRow } from '@/components/IssueRow'
import { IssueSheet } from '@/components/IssueSheet'
import { FindingRow } from '@/components/report/FindingRow'
import { ReportSheet } from '@/components/report/ReportSheet'
import { ReportStateProvider } from '@/components/report/state'
import { ResultRow } from '@/components/ResultRow'
import { MonitorRows } from '@/pages/monitoring/MonitorRows'
import type { MonitorRow } from '@/pages/monitoring/types'

const post = vi.fn()
vi.mock('@/api/client', async (orig) => ({
  ...(await orig<typeof import('@/api/client')>()),
  api: { POST: (...args: unknown[]) => post(...args) },
  call: (p: Promise<unknown>) => p,
}))

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useRefreshAll: () => vi.fn(),
  useIssue: () => ({
    data: {
      summary: 'The fetched summary.',
      fix: 'The fetched fix.',
      evidence: { header: 'x-frame' },
    },
  }),
}))

const row = {
  id: 7,
  key: 'SF-SEC-104',
  code: 'SF-SEC-104',
  code_name: 'No content security policy',
  severity: 'critical',
  status: 'open',
  title: 'No nosniff',
  where: 'https://shop.test/ · 2 places',
  locations: ['https://shop.test/', 'https://shop.test/a'],
  count: 2,
  finding_ids: [7, 8],
  also_ids: [9],
  also_found_by: ['ZAP'],
  source_label: 'Security headers',
  zap_confidence: null,
  possible: false,
  is_new: true,
  first_seen: '2026-10-01T00:00:00Z',
  found: 'The header is missing.',
  evidence: { header: 'x-content-type-options' },
  evidence_text: 'x-content-type-options',
  check_id: 'headers.nosniff',
  source: 'headers',
  text: 'preset',

  preset: {
    why: 'Browsers may guess the type.',
    steps: ['Add the header.', 'Deploy it.'],
    snippet: { lang: 'nginx', code: 'add_header X-Content-Type-Options nosniff;' },
    examples: [],
    false_alarm: 'A static file host may set this for you.',
    refs: [{ label: 'MDN', url: 'https://developer.mozilla.org/' }],
  },
  owasp: [],
  cwe: [],
  devices: [],
  points: 5,
  recheckable: true,
} as unknown as Row

function showReport() {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <ReportStateProvider>
          <div id="f-SF-SEC-104-wrap">
            <FindingRow row={row} domId="f-SF-SEC-104" />
          </div>
          <ReportSheet find={(k) => (k === row.key ? row : undefined)} appUrl="https://shop.test" />
        </ReportStateProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const inRouter = (ui: React.ReactElement) =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  )

const line = (name: RegExp) => screen.getByRole('button', { name })

const issue = (over: Partial<Finding> = {}) =>
  ({
    id: 12,
    app_id: 1,
    app_name: 'Shop',
    code: 'SF-SEC-104',
    title: 'Missing CSP',
    location: 'https://shop.test/',
    severity: 'critical',
    status: 'open',
    source: 'headers',
    check_id: 'headers.csp',
    summary: 'No policy set.',
    fix: 'Set one.',
    manual_fixed: false,
    evidence: {},
    first_seen: '2026-10-01T00:00:00Z',
    last_seen: '2026-10-02T00:00:00Z',
    ...over,
  }) as unknown as Finding

beforeEach(() => {
  post.mockReset()
  post.mockResolvedValue({ action: 'expect', changed: 1, skipped: [], scan_ids: [] })
})

describe('the issue row', () => {
  it('is one line: ID, title, location, severity, with the detail left out', () => {
    showReport()
    const box = document.getElementById('f-SF-SEC-104')!
    const order = ['SF-SEC-104', 'No nosniff', 'https://shop.test/ · 2 places', 'Fix now']
    const at = order.map((t) => box.textContent!.indexOf(t))
    expect(at.every((n) => n >= 0)).toBe(true)
    expect([...at].sort((a, b) => a - b)).toEqual(at)
    expect(box).not.toHaveTextContent('The header is missing.')
    expect(box).not.toHaveTextContent('Add the header.')
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('keeps a server result’s why and fix for the panel', async () => {
    const user = userEvent.setup()
    inRouter(
      <ResultRow
        scope="server:3"
        item={{
          check_id: 'server.ssh',
          code: 'SF-SRV-201',
          severity: 'medium',
          title: 'SSH takes passwords',
          location: '22',
          summary: 'Bots try passwords all day.',
          fix: 'Use keys.',
        }}
      />,
    )
    expect(screen.queryByText('Bots try passwords all day.')).toBeNull()
    expect(screen.queryByText('Use keys.')).toBeNull()
    await user.click(line(/SSH takes passwords/))
    const panel = within(screen.getByRole('dialog'))
    expect(panel.getByText('Bots try passwords all day.')).toBeInTheDocument()
    expect(panel.getByText('Use keys.')).toBeInTheDocument()
    expect(panel.getByRole('button', { name: 'Mark as expected' })).toHaveTextContent(
      'Mark as expected',
    )
  })
})

describe('the panel', () => {
  it('shows everything the accordion did, and the guide’s notes', async () => {
    const user = userEvent.setup()
    showReport()
    await user.click(line(/No nosniff/))
    const panel = within(await screen.findByRole('dialog'))
    expect(panel.getByRole('heading', { name: 'No nosniff' })).toBeInTheDocument()
    expect(panel.getByText('SF-SEC-104')).toBeInTheDocument()
    expect(panel.getByText('Fix now')).toBeInTheDocument()
    expect(panel.getByText('https://shop.test/ · 2 places')).toBeInTheDocument()
    expect(panel.getByText('open')).toBeInTheDocument()
    expect(panel.getByText('The header is missing.')).toBeInTheDocument()
    expect(panel.getByText('Browsers may guess the type.')).toBeInTheDocument()
    expect(panel.getByText('Add the header.')).toBeInTheDocument()
    expect(panel.getByRole('button', { name: 'Copy the fix steps' })).toBeInTheDocument()
    expect(panel.getByText('Evidence')).toBeInTheDocument()
    expect(panel.getByText(/A static file host may set this/)).toBeInTheDocument()
    expect(panel.getByRole('link', { name: 'MDN' })).toBeInTheDocument()
    expect(panel.getByText('ZAP')).toBeInTheDocument()
    expect(panel.getByRole('button', { name: /Copy fix prompt/ })).toBeInTheDocument()
    expect(panel.getByRole('button', { name: /Re-check/ })).toBeInTheDocument()
    expect(panel.getByRole('button', { name: /Ignore/ })).toBeInTheDocument()
    expect(panel.getByRole('button', { name: 'Mark as expected' })).toBeInTheDocument()
    expect(panel.getByRole('link', { name: /Open issue/ })).toHaveAttribute('href', '/issues/7')
  })

  it('opens with Enter, closes with Esc, and focus goes back to the row', async () => {
    const user = userEvent.setup()
    showReport()
    const button = line(/No nosniff/)
    button.focus()
    await user.keyboard('{Enter}')
    await screen.findByRole('dialog')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(button).toHaveFocus())
    expect(button).toHaveAttribute('aria-expanded', 'false')
  })

  it('opens from the ID too, and never stacks a second panel', async () => {
    const user = userEvent.setup()
    showReport()
    await user.click(screen.getByRole('link', { name: 'SF-SEC-104' }))
    expect(await screen.findAllByRole('dialog')).toHaveLength(1)
    expect(document.querySelector('[data-code-sheet]')).toBeNull()
    expect(document.querySelector('[data-issue-sheet]')).not.toBeNull()
  })

  it('takes the row away when marked as expected from the panel', async () => {
    const user = userEvent.setup()
    showReport()
    await user.click(line(/No nosniff/))
    const panel = within(await screen.findByRole('dialog'))
    await user.click(panel.getByRole('button', { name: 'Mark as expected' }))
    await waitFor(() => expect(post).toHaveBeenCalled())
    expect(post.mock.calls[0][1].body).toMatchObject({ action: 'expect', ids: [7, 8, 9] })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(document.getElementById('f-SF-SEC-104')).toBeNull()
  })

  it('stays shut when a refused mark brings the row back', async () => {
    const user = userEvent.setup()
    post.mockRejectedValue(new Error('nope'))
    inRouter(
      <ResultRow
        scope="server:3"
        item={{ check_id: 'c', severity: 'medium', title: 'SSH takes passwords', location: '22' }}
      />,
    )
    await user.click(line(/SSH takes passwords/))
    const panel = within(await screen.findByRole('dialog'))
    await user.click(panel.getByRole('button', { name: 'Mark as expected' }))
    await waitFor(() => expect(post).toHaveBeenCalled())
    expect(await screen.findByRole('button', { name: /SSH takes passwords/ })).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('keeps the Issue page reachable from an Issues row', async () => {
    const user = userEvent.setup()
    inRouter(
      <IssueRow
        issue={
          {
            id: 12,
            app_id: 1,
            app_name: 'Shop',
            code: 'SF-SEC-104',
            title: 'Missing CSP',
            location: 'https://shop.test/',
            severity: 'critical',
            status: 'open',
            source: 'headers',
            check_id: 'headers.csp',
            summary: 'No policy set.',
            fix: 'Set one.',
            manual_fixed: false,
            evidence: {},
            first_seen: '2026-10-01T00:00:00Z',
          } as unknown as Finding
        }
      />,
    )
    await user.click(line(/Missing CSP/))
    const panel = within(await screen.findByRole('dialog'))
    expect(panel.getByText('No policy set.')).toBeInTheDocument()
    expect(panel.getByRole('link', { name: /Open issue page/ })).toHaveAttribute(
      'href',
      '/issues/12',
    )
  })

  it('is a head band, a strip of facts, the body and a foot band, in that order', async () => {
    const user = userEvent.setup()
    showReport()
    await user.click(line(/No nosniff/))
    const sheet = await screen.findByRole('dialog')
    const head = sheet.querySelector<HTMLElement>('[data-issue-head]')!
    const strip = sheet.querySelector<HTMLElement>('[data-issue-meta]')!
    const body = sheet.querySelector<HTMLElement>('[data-issue-body]')!
    const foot = sheet.querySelector<HTMLElement>('[data-issue-foot]')!
    expect([...sheet.children]).toEqual([head, strip, body, foot])
    // The bands share one fill, a step off the body, each with a hairline on its inner edge.
    expect(head).toHaveClass('bg-subhead', 'border-b', 'shrink-0')
    expect(foot).toHaveClass('bg-subhead', 'border-t', 'shrink-0')
    expect(body).toHaveClass('overflow-y-auto')
    // Head: the small row (code, severity, status, marks, the X), then the title, then the place.
    const at = ['SF-SEC-104', 'Fix now', 'open', 'New', 'No nosniff', 'https://shop.test/ · 2 places']
    const found = at.map((t) => head.textContent!.indexOf(t))
    expect(found.every((n) => n >= 0)).toBe(true)
    expect([...found].sort((a, b) => a - b)).toEqual(found)
    expect(within(head).getByRole('button', { name: 'Close' })).toBeInTheDocument()
    expect(within(head).getByText('https://shop.test/ · 2 places')).toHaveClass('font-mono')
    // Strip: one small muted line with middots, and nothing of it left in the body.
    expect(strip).toHaveClass('text-muted', 'border-b')
    expect(strip.textContent).toMatch(/^Security headers·First seen /)
    expect(body).not.toHaveTextContent('First seen')
    // Foot: the actions, the main one first.
    const actions = within(foot).getAllByRole('button')
    expect(actions[0]).toHaveTextContent('Copy fix prompt')
    expect(within(foot).getByRole('link', { name: /Open issue/ })).toBeInTheDocument()
    // The body's parts are sections with a hairline between them, not cards.
    const detail = body.querySelector<HTMLElement>('[data-finding-detail]')!
    expect(detail.className).toContain('[&>*+*]:border-t')
    for (const s of detail.querySelectorAll('section')) expect(s).not.toHaveClass('border')
  })

  it('puts an Issues row’s app, dates and confidence up top and its actions in the foot', async () => {
    const user = userEvent.setup()
    inRouter(<IssueRow issue={issue({ confidence: 'strong', confidence_reason: 'Seen twice.' })} />)
    await user.click(line(/Missing CSP/))
    const sheet = await screen.findByRole('dialog')
    const head = within(sheet.querySelector<HTMLElement>('[data-issue-head]')!)
    expect(head.getByText('Strong').closest('[data-confidence-mark]')).toHaveAttribute(
      'title',
      'Seen twice.',
    )
    const strip = sheet.querySelector<HTMLElement>('[data-issue-meta]')!
    expect(within(strip).getByRole('link', { name: 'Shop' })).toHaveAttribute(
      'href',
      '/apps/1/overview',
    )
    expect(strip.textContent).toMatch(/^Shop·First seen .+·Last checked /)
    const foot = within(sheet.querySelector<HTMLElement>('[data-issue-foot]')!)
    expect(foot.getAllByRole('button')[0]).toHaveTextContent('Mark as expected')
    expect(foot.getByRole('button', { name: /Snooze/ })).toBeInTheDocument()
    expect(foot.getByRole('combobox', { name: 'Assigned to' })).toBeInTheDocument()
    expect(foot.getByRole('link', { name: /Open issue page/ })).toBeInTheDocument()
    const body = sheet.querySelector<HTMLElement>('[data-issue-body]')!
    expect(within(body).queryByRole('combobox')).toBeNull()
    expect(body.querySelector('[data-issue-details]')!.className).toContain('[&>*+*]:border-t')
  })

  it('keeps what is left in the foot of an uptime issue, which has nothing to mark or snooze', async () => {
    const user = userEvent.setup()
    inRouter(<IssueRow issue={issue({ source: 'uptime' })} />)
    await user.click(line(/Missing CSP/))
    const sheet = await screen.findByRole('dialog')
    const foot = within(sheet.querySelector<HTMLElement>('[data-issue-foot]')!)
    expect(foot.queryByRole('button', { name: /expected/i })).toBeNull()
    expect(foot.queryByRole('button', { name: /Snooze/ })).toBeNull()
    expect(foot.getByRole('link', { name: /Open issue page/ })).toBeInTheDocument()
  })

  it('has no foot band and no strip when there is nothing to put in them', () => {
    render(
      <IssueSheet open onOpenChange={() => {}} severity="info" title="Bare" footer={false}>
        <p>Body</p>
      </IssueSheet>,
    )
    const sheet = screen.getByRole('dialog')
    expect(sheet.querySelector('footer')).toBeNull()
    expect(sheet.querySelector('[data-issue-meta]')).toBeNull()
    expect([...sheet.children].map((c) => c.tagName)).toEqual(['HEADER', 'DIV'])
  })

  it('reads a Monitoring row’s issue when opened, and links to it', async () => {
    const user = userEvent.setup()
    const rowM: MonitorRow = {
      id: '1',
      severity: 'medium',
      title: 'A new one',
      at: '2026-10-01T00:00:00Z',
      tag: 'SF-SEC-104',
      href: '/issues/11',
      issueId: 11,
      findingId: 11,
      status: 'open',
      words: 'SF-SEC-104',
      source: { type: 'app', name: 'Shop', project: 'Default' },
    }
    inRouter(<MonitorRows rows={[rowM]} label="Changes" empty="Nothing" />)
    await user.click(line(/A new one/))
    const panel = within(await screen.findByRole('dialog'))
    expect(panel.getByText('The fetched summary.')).toBeInTheDocument()
    expect(panel.getByRole('link', { name: /Open issue page/ })).toHaveAttribute(
      'href',
      '/issues/11',
    )
  })
})
