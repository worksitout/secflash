// Tests for the DMARC reports section of the Email and domain page: the mailbox line, the
// figures, the senders with their logo or "Unknown sender", the share aligned and what happened
// to the rest, the mail providers line, the time range asking the API again, the DMARC issues
// list, and the one line shown when no mailbox is set.
// Uses: vitest, @testing-library/react, DmarcSection (hooks and chart mocked). Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { DmarcData, DmarcSender } from '@/api/hooks-dmarc'
import { DmarcSection } from './DmarcSection'
import { restText, share } from './DmarcSenders'

const asked: number[] = []
let issueFilter: { check?: string[] } = {}
let data: DmarcData

vi.mock('@/api/hooks-dmarc', () => ({
  DMARC_RANGES: [7, 30, 90],
  useDmarc: (_id: number, days: number) => {
    asked.push(days)
    return { isLoading: false, data }
  },
}))
vi.mock('@/api/hooks', () => ({
  useIssues: (f: typeof issueFilter) => {
    issueFilter = f
    return {
      isLoading: false,
      data: {
        items: [
          {
            id: 9,
            check_id: 'email.dmarc_report_unknown_sender',
            title: 'Unknown servers send mail as harborgoods.example',
            location: 'harborgoods.example',
          },
        ],
      },
    }
  },
}))
vi.mock('@/components/IssueList', () => ({
  IssueList: ({ items }: { items?: { title: string }[] }) => (
    <ul aria-label="DMARC issues">
      {items?.map((i) => (
        <li key={i.title}>{i.title}</li>
      ))}
    </ul>
  ),
}))
vi.mock('@/pages/monitoring/charts', () => ({
  TimeChart: ({ title, data: points }: { title: string; data: unknown[] }) => (
    <div data-testid="chart">
      {title}: {points.length} days
    </div>
  ),
}))

const sender = (over: Partial<DmarcSender>): DmarcSender => ({
  name: '',
  known: true,
  service: true,
  where: '',
  addresses: 1,
  country: '',
  messages: 100,
  passed: 100,
  spf_aligned: 100,
  dkim_aligned: 100,
  failed: 0,
  forwarded: 0,
  quarantined: 0,
  rejected: 0,
  delivered: 0,
  first_failed: null,
  last_failed: null,
  ...over,
})

const FULL: DmarcData = {
  days: 30,
  domain: 'harborgoods.example',
  mailbox: {
    host: 'imap.harborgoods.example',
    folder: 'DMARC',
    read_at: new Date().toISOString(),
    read_status: 'ok',
    read_error: '',
  },
  reports_ever: 230,
  reports: 214,
  providers: 9,
  messages: 48920,
  passed: 46842,
  failed: 2078,
  known: 2,
  unknown: 1,
  daily: [
    { day: '2026-11-19', passed: 10, failed: 0 },
    { day: '2026-11-20', passed: 10, failed: 2 },
  ],
  senders: [
    sender({
      name: 'Google Workspace',
      addresses: 38,
      messages: 30412,
      passed: 30316,
      spf_aligned: 30316,
      dkim_aligned: 30316,
      failed: 96,
      forwarded: 96,
    }),
    sender({
      name: 'Zendesk',
      addresses: 6,
      messages: 1110,
      passed: 1082,
      spf_aligned: 1082,
      dkim_aligned: 0,
      failed: 28,
      quarantined: 28,
    }),
    sender({
      known: false,
      service: false,
      where: '185.220.101.43',
      country: 'DE',
      messages: 1402,
      passed: 0,
      spf_aligned: 0,
      dkim_aligned: 0,
      failed: 1402,
      quarantined: 1402,
      first_failed: '2026-11-18',
      last_failed: '2026-11-20',
    }),
  ],
  reporters: [
    { org: 'Google', reports: 96 },
    { org: 'Microsoft', reports: 58 },
    { org: 'Yahoo', reports: 27 },
    { org: 'Comcast', reports: 11 },
    { org: 'Mail.ru', reports: 8 },
    { org: 'Orange', reports: 9 },
    { org: 'GMX', reports: 5 },
  ],
}

function show() {
  return render(
    <MemoryRouter>
      <DmarcSection appId={3} />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  asked.length = 0
  data = FULL
})

describe('DmarcSection', () => {
  it('shows the mailbox, the figures and the chart', () => {
    show()
    expect(screen.getByText('imap.harborgoods.example')).toBeInTheDocument()
    expect(screen.getByText(/214 from 9 mail providers/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Mailbox settings' })).toHaveAttribute(
      'href',
      '/apps/3/settings#dmarc-mailbox',
    )
    expect(screen.getByText('48,920')).toBeInTheDocument()
    expect(screen.getByText('95.8')).toBeInTheDocument()
    expect(screen.getByText('2,078')).toBeInTheDocument()
    expect(screen.getByTestId('chart')).toHaveTextContent('Messages per day: 2 days')
  })

  it('lists who sends mail as the domain', () => {
    show()
    const table = screen.getByRole('table', { name: 'Sending services' })
    expect(screen.getByText('Who sends mail as harborgoods.example')).toBeInTheDocument()
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows).toHaveLength(3)
    expect(rows[0]).toHaveTextContent('Google Workspace')
    expect(rows[0]).toHaveTextContent('38 addresses')
    expect(rows[0]).toHaveTextContent('96 forwarded, then failed')
    expect(rows[1]).toHaveTextContent('Zendesk')
    expect(rows[1]).toHaveTextContent('0%')
    expect(rows[1]).toHaveTextContent('28 sent to quarantine')
    expect(rows[2]).toHaveTextContent('Unknown sender')
    expect(rows[2]).toHaveTextContent('185.220.101.43 · DE')
    expect(rows[2]).toHaveTextContent('All 1,402 sent to quarantine, 18 to 20 Nov')
    expect(screen.getByText('2 others 14')).toBeInTheDocument()
  })

  it('shows the DMARC issues and asks again for another range', async () => {
    const user = userEvent.setup()
    show()
    expect(issueFilter.check).toEqual(['email.dmarc_report_'])
    expect(screen.getByRole('list', { name: 'DMARC issues' })).toHaveTextContent(
      'Unknown servers send mail as harborgoods.example',
    )
    await user.click(screen.getByRole('button', { name: 'Last 7 days' }))
    expect(asked.at(-1)).toBe(7)
  })

  it('is one line when no mailbox is set', () => {
    data = { ...FULL, mailbox: null, reports_ever: 0, senders: [], messages: 0 }
    show()
    expect(screen.getByText('No reports mailbox')).toBeInTheDocument()
    expect(screen.queryByTestId('chart')).not.toBeInTheDocument()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('says when the last read failed', () => {
    data = {
      ...FULL,
      mailbox: { ...FULL.mailbox!, read_status: 'failed', read_error: 'The folder DMARC is gone' },
    }
    show()
    expect(screen.getByRole('alert')).toHaveTextContent('The folder DMARC is gone')
  })
})

describe('share and restText', () => {
  it('round the way the table shows them', () => {
    expect(share(997, 1000)).toBe('99.7%')
    expect(share(999.99, 1000)).toBe('99.9%')
    expect(share(0, 10)).toBe('0%')
    expect(share(10, 10)).toBe('100%')
    expect(share(0, 0)).toBe('0%')
    expect(restText(sender({}))).toBe('None')
    expect(restText(sender({ passed: 50, failed: 50, quarantined: 30, rejected: 20 }))).toBe(
      '30 sent to quarantine, 20 rejected',
    )
  })
})
