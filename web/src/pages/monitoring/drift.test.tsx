// Tests for the hourly app checks on Monitoring → Changes: a change to an app itself joins the list
// with the same filters and its own tab, its panel shows the value before and now in mono with no
// issue behind it, and the page says when the checks are off or the last look couldn't read
// something.
// Uses: vitest, @testing-library/react, react-router, ChangesPage, lib/monitorFeed.
// Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import type { DriftStatus, FeedRow } from '@/api/hooks-monitoring'
import { changeRows, repoRows } from '@/lib/monitorFeed'
import ChangesPage from './ChangesPage'

const FINE: DriftStatus = { off: false, last_at: null, unread: [] }
let feed: FeedRow[] = []
let status: DriftStatus | undefined = FINE

vi.mock('@/api/hooks-monitoring', () => ({
  useMonitorFeed: () => ({ data: feed, isLoading: false }),
  useDriftStatus: () => ({ data: status }),
}))
vi.mock('@/api/hooks', () => ({ useIssue: () => ({ data: undefined, isLoading: false }) }))
vi.mock('@/api/expected', () => ({ setIssuesExpected: () => Promise.resolve() }))
vi.mock('./sources', () => ({
  useMonitorSources: () => ({
    ready: true,
    projects: ['Store'],
    apps: [
      { type: 'app', name: 'shop', project: 'Store' },
      { type: 'app', name: 'docs', project: 'Store' },
    ],
    repos: [],
    servers: [],
  }),
}))

const hourAgo = () => new Date(Date.now() - 3_600_000).toISOString()

const issue = (over: Partial<FeedRow> = {}): FeedRow => ({
  id: 1,
  source: 'issue',
  finding_id: 11,
  change: 'new',
  status: 'open',
  severity: 'critical',
  title: 'Admin panel is public',
  code: 'SF-SEC-101',
  app_id: 1,
  app_name: 'shop',
  project: 'Store',
  repo: '',
  at: hourAgo(),
  push: false,
  commit: '',
  package: false,
  old_value: '',
  new_value: '',
  ...over,
})

const drift = (over: Partial<FeedRow> = {}): FeedRow =>
  issue({
    source: 'drift',
    finding_id: null,
    change: 'changed',
    status: '',
    severity: 'medium',
    title: 'DNS MX records changed',
    code: '',
    old_value: 'mail.shop.example',
    new_value: 'mx.evil.example',
    ...over,
  })

const hosting = (over: Partial<FeedRow> = {}): FeedRow =>
  drift({
    source: 'hosting',
    title: 'Firewall web: what it lets in',
    app_id: null,
    app_name: 'Hetzner Cloud',
    project: '',
    old_value: 'tcp 22 from 1.2.3.4/32',
    new_value: 'tcp 22 from 0.0.0.0/0',
    ...over,
  })

function open(path = '/monitoring/changes') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="monitoring/changes" element={<ChangesPage />} />
      </Routes>
    </MemoryRouter>,
  )
}

const list = () => within(screen.getByRole('list', { name: 'Changes' }))

beforeEach(() => {
  feed = []
  status = FINE
})

describe('feed rows', () => {
  it('keeps a drift row apart from an issue with the same id', () => {
    const [a, b] = changeRows([issue(), drift()])
    expect(a.id).not.toBe(b.id)
    expect(b).toMatchObject({
      kind: 'Changed',
      severity: 'medium',
      change: { old: 'mail.shop.example', new: 'mx.evil.example' },
      source: { type: 'app', name: 'shop', project: 'Store' },
    })
    expect(b.issueId).toBeUndefined()
    expect(b.findingId).toBeUndefined()
    expect(b.href).toBeUndefined()
  })

  it('never counts a drift row as a repo update', () => {
    expect(repoRows([drift({ repo: 'acme/shop' })])).toEqual([])
  })

  it('names a hosting row after its provider, apart from a drift row with the same id', () => {
    const [a, b] = changeRows([drift(), hosting()])
    expect(a.id).not.toBe(b.id)
    expect(b).toMatchObject({
      kind: 'Changed',
      change: { old: 'tcp 22 from 1.2.3.4/32', new: 'tcp 22 from 0.0.0.0/0' },
      source: { type: 'cloud', name: 'Hetzner Cloud', project: '' },
    })
    expect(b.issueId).toBeUndefined()
    expect(b.href).toBeUndefined()
  })
})

describe('Changes', () => {
  it('lists a change to the app beside the issues', () => {
    feed = [issue(), drift()]
    open()
    expect(list().getByText('DNS MX records changed')).toBeInTheDocument()
    expect(list().getByText('Changed')).toBeInTheDocument()
    expect(list().getByText('Admin panel is public')).toBeInTheDocument()
  })

  it('has a Show choice for them', () => {
    feed = [issue(), drift()]
    open('/monitoring/changes?tab=app')
    expect(screen.getByRole('combobox', { name: 'Show' })).toHaveTextContent('App changes')
    expect(list().getByText('DNS MX records changed')).toBeInTheDocument()
    expect(list().queryByText('Admin panel is public')).toBeNull()
  })

  it('keeps hosting changes under their own Show choice, with the value before and now', () => {
    feed = [issue(), drift(), hosting()]
    open('/monitoring/changes?tab=hosting')
    expect(screen.getByRole('combobox', { name: 'Show' })).toHaveTextContent('Hosting changes')
    expect(list().getByText('Hetzner Cloud')).toBeInTheDocument()
    expect(list().queryByText('DNS MX records changed')).toBeNull()
    fireEvent.click(list().getByRole('button', { name: /Firewall web: what it lets in/ }))
    const panel = within(screen.getByRole('dialog'))
    expect(panel.getByText('tcp 22 from 0.0.0.0/0')).toHaveClass('font-mono')
    expect(panel.queryByRole('link', { name: /Open issue page/ })).toBeNull()
  })

  it('leaves hosting changes off the App changes tab', () => {
    feed = [drift(), hosting()]
    open('/monitoring/changes?tab=app')
    expect(list().getByText('DNS MX records changed')).toBeInTheDocument()
    expect(list().queryByText('Firewall web: what it lets in')).toBeNull()
  })

  const two = () => [
    drift(),
    drift({ id: 2, title: 'Certificate renewed', severity: 'info', app_name: 'docs' }),
  ]

  it('applies the same filters', () => {
    feed = two()
    open('/monitoring/changes?severity=info')
    expect(list().getByText('Certificate renewed')).toBeInTheDocument()
    expect(list().queryByText('DNS MX records changed')).toBeNull()
  })

  it('searches the values too', () => {
    feed = two().map((r) => (r.id === 2 ? { ...r, new_value: 'expires 2027-04-10' } : r))
    open('/monitoring/changes?q=2027-04')
    expect(list().getByText('Certificate renewed')).toBeInTheDocument()
    expect(list().queryByText('DNS MX records changed')).toBeNull()
  })

  it('shows the value before and now in mono, with no issue to open or mark', () => {
    feed = [drift({ old_value: 'a.example\nb.example' })]
    open()
    fireEvent.click(list().getByRole('button', { name: /DNS MX records changed/ }))
    const panel = within(screen.getByRole('dialog'))
    const before = panel.getByText(/a\.example/)
    expect(before.tagName).toBe('PRE')
    expect(before).toHaveClass('font-mono')
    expect(before.textContent).toBe('a.example\nb.example')
    expect(panel.getByText('mx.evil.example')).toHaveClass('font-mono')
    expect(panel.getByRole('heading', { name: 'Before' })).toBeInTheDocument()
    expect(panel.getByRole('heading', { name: 'Now' })).toBeInTheDocument()
    expect(panel.queryByRole('link', { name: /Open issue page/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /expected/i })).toBeNull()
    expect(screen.getByRole('dialog').querySelector('footer')).toBeNull()
  })
})

describe('notes', () => {
  it('says what still is not tracked, and nothing more while all is fine', () => {
    open()
    expect(screen.getByText('Changes on servers aren’t tracked here yet.')).toBeInTheDocument()
    expect(screen.queryByText(/couldn’t read/)).toBeNull()
    expect(screen.queryByText(/checks are off/)).toBeNull()
  })

  it('says so when the hourly checks are off', () => {
    status = { ...FINE, off: true }
    open()
    expect(screen.getByText(/Hourly app checks are off/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Schedules' })).toHaveAttribute(
      'href',
      '/monitoring/schedules',
    )
  })

  it('names what the last look could not read, per app', () => {
    status = {
      ...FINE,
      unread: [{ app_id: 1, app_name: 'shop', at: hourAgo(), parts: ['Certificate', 'DNS'] }],
    }
    open()
    expect(
      screen.getByText(/The last look at shop couldn’t read the certificate and DNS\./),
    ).toBeInTheDocument()
    expect(screen.getByText(/doesn’t count as a change/)).toBeInTheDocument()
  })

  it('folds a long list of apps into one more line', () => {
    const unread = [1, 2, 3, 4, 5].map((n) => ({
      app_id: n,
      app_name: `app${n}`,
      at: hourAgo(),
      parts: ['Home page'],
    }))
    status = { ...FINE, unread }
    open()
    expect(screen.getAllByText(/The last look at app\d couldn’t read the home page/)).toHaveLength(
      3,
    )
    expect(screen.getByText(/couldn’t read something on 2 more apps/)).toBeInTheDocument()
  })
})
