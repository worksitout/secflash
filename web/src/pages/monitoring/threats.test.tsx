// Tests for the Threats pieces the Monitoring area swaps in: the page's four tabs with package
// counts, a package row (the package and what kind of hole, what updating closes, the command, the
// marks with counts and what each means on focus), its advisories behind the row, paged with an
// honest "Showing x of y", the Watching tab's short rows, the plain empty states, a failed feed,
// the filter bar (severity chips and their counts, the time range, a filter that empties the
// list), Load more, and the Home line.
// Uses: vitest, @testing-library/react, react-router, ThreatsPage, ThreatsLine. Used by: `pnpm test`.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { optionTexts, pickOption } from '@/test/select'
import { ThreatsLine } from './ThreatsLine'
import { ThreatsPage } from './ThreatsPage'

type Row = Record<string, unknown>

let summary: Row | undefined
let packages: Row[] = []
let threats: Row[] = []
let advisories: Row[] = []
let packageTotal: number | undefined
let advisoryTotal: number | undefined
const views: string[] = []
const fetchNext = vi.fn()

const paged = (items: Row[], total: number | undefined, extra: Row = {}) => ({
  data: { pages: [{ total: total ?? items.length, items, ...extra }] },
  isLoading: false,
  hasNextPage: (total ?? items.length) > items.length,
  isFetchingNextPage: false,
  fetchNextPage: fetchNext,
})

vi.mock('@/api/hooks-threats', () => ({
  useThreatSummary: () => ({ data: summary, isLoading: false }),
  useThreatPackages: (view: string) => {
    views.push(view)
    const items = packages.filter((p) => p.view === view)
    return paged(items, packageTotal, { advisories: items.length * 3 })
  },
  usePackageAdvisories: () => paged(advisories, advisoryTotal),
  useThreats: () => paged(threats, undefined),
}))

vi.mock('./sources', () => ({
  useMonitorSources: () => ({ ready: true, projects: [], apps: [], repos: [], servers: [] }),
}))

const HOURS = 3600_000
const ago = (hours: number) => new Date(Date.now() - hours * HOURS).toISOString()

const baseSummary = (over: Row = {}) => ({
  affects: 12,
  may_affect: 0,
  watching: 1,
  fixed: 1,
  exploited: 1,
  no_fix: 1,
  packages: { update: 2, no_fix: 1, fixed: 1, update_advisories: 12 },
  inventory_items: 120,
  last_sync_at: ago(1),
  feeds: [],
  ...over,
})

const pkg = (over: Row = {}) => ({
  ecosystem: 'Ubuntu:24.04',
  name: 'linux',
  view: 'update',
  code: 'SF-THR-103',
  kind_title: 'Known hole in a server package',
  malicious: false,
  version: '7.0.0-30.30',
  fixed_version: '7.0.0-31.31',
  advisories: 12,
  closes: 11,
  no_fix: 1,
  exploited: 3,
  may_affect: 0,
  severity: 'critical',
  severities: { critical: 1, medium: 11 },
  epss_percent: 17,
  fix: 'sudo apt update && sudo apt full-upgrade, then reboot into the new kernel: sudo reboot',
  fixes: ['sudo apt update && sudo apt full-upgrade, then reboot into the new kernel: sudo reboot'],
  where: [
    {
      source_type: 'server_package',
      source_id: 1,
      source_name: 'web-1',
      href: '/servers/1',
      version: '7.0.0-30.30',
      exposure: 'server',
    },
  ],
  exposed_since: ago(72),
  fixed_at: null,
  ...over,
})

const advisory = (over: Row = {}) => ({
  id: 1,
  ref: 'UBUNTU-CVE-2026-0001',
  link: 'https://osv.dev/vulnerability/UBUNTU-CVE-2026-0001',
  cves: ['CVE-2026-0001'],
  kind: 'package',
  state: 'affects',
  severity: 'critical',
  exploited: true,
  exploited_on: '2026-11-01',
  epss_percent: 17,
  no_fix: false,
  fixed_version: '7.0.0-31.31',
  summary: 'Use after free in netfilter',
  text: 'Use after free in netfilter. A long paragraph follows.',
  exposed_since: ago(72),
  first_seen_at: ago(72),
  fixed_at: null,
  ...over,
})

const watched = (over: Row = {}) => ({
  id: 9,
  ref: 'GHSA-zzzz',
  code: 'SF-THR-401',
  why: '',
  kind: 'package',
  title: 'Remote code injection in Log4j. More words.',
  summary: 'Remote code injection in Log4j',
  kind_title: 'Serious threat not on your stack',
  state: 'watching',
  severity: 'critical',
  exploited: true,
  exploited_on: '2021-12-10',
  epss_percent: 100,
  link: 'https://osv.dev/vulnerability/GHSA-zzzz',
  cves: [],
  no_fix: false,
  exposed_since: null,
  first_seen_at: ago(48),
  fixed_at: null,
  matches: [],
  ...over,
})

const show = (page: React.ReactNode, at = '/monitoring/threats') =>
  render(<MemoryRouter initialEntries={[at]}>{page}</MemoryRouter>)

const names = () => screen.queryAllByRole('article').map((a) => a.getAttribute('aria-label'))

beforeEach(() => {
  summary = baseSummary()
  packages = []
  threats = []
  advisories = []
  packageTotal = undefined
  advisoryTotal = undefined
  views.length = 0
  fetchNext.mockReset()
})

describe('Threats page', () => {
  it('has four views under Show, counted by package, and says what the page answers', async () => {
    show(<ThreatsPage />)
    const view = screen.getByRole('combobox', { name: 'Show' })
    expect(view).toHaveTextContent('To update (2)')
    expect(await optionTexts(userEvent.setup(), view)).toEqual([
      'To update (2)',
      'No fix yet (1)',
      'Watching (1)',
      'Fixed (1)',
    ])
    expect(screen.getByText('Known holes in something you run.')).toBeInTheDocument()
  })

  it('shows one short row per package: what it is, what to do, the command', () => {
    packages = [pkg()]
    show(<ThreatsPage />)
    const row = screen.getByRole('article', { name: 'linux 7.0.0-30.30' })
    expect(row).toHaveTextContent('Known hole in a server package')
    expect(row).toHaveTextContent('Update to 7.0.0-31.31: closes 11 of 12 advisories.')
    expect(row).toHaveTextContent('sudo apt update && sudo apt full-upgrade')
    expect(row).toHaveTextContent('3 exploited in the wild')
    expect(row).toHaveTextContent('1 with no fix yet')
    expect(row).toHaveTextContent('EPSS up to 17%')
    expect(screen.getByText(/1 package with 3 advisories between them/)).toBeInTheDocument()
    // The advisories stay behind the row until it is opened.
    expect(screen.queryByText('UBUNTU-CVE-2026-0001')).toBeNull()
  })

  it('opens a package’s advisories as a list, worst first, with an honest count', () => {
    packages = [pkg()]
    advisories = [advisory(), advisory({ id: 2, ref: 'UBUNTU-CVE-2026-0002', exploited: false })]
    advisoryTotal = 12
    show(<ThreatsPage />)
    fireEvent.click(screen.getByRole('button', { name: /linux 7.0.0-30.30/ }))
    const list = screen.getByRole('list', { name: 'Advisories about linux' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(2)
    expect(within(list).getByRole('link', { name: 'UBUNTU-CVE-2026-0001' })).toHaveAttribute(
      'href',
      'https://osv.dev/vulnerability/UBUNTU-CVE-2026-0001',
    )
    expect(list).toHaveTextContent('Use after free in netfilter')
    expect(list).not.toHaveTextContent('A long paragraph follows')
    expect(list).toHaveTextContent('Fixed in 7.0.0-31.31')
    expect(screen.getByText('Showing 2 of 12 advisories')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'web-1' })).toHaveAttribute('href', '/servers/1')
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(fetchNext).toHaveBeenCalledTimes(1)
  })

  it('explains each mark on keyboard focus', async () => {
    packages = [pkg()]
    show(<ThreatsPage />)
    fireEvent.focus(screen.getByText('3 exploited in the wild'))
    expect(
      (await screen.findAllByText(/It does not mean this server was attacked/)).length,
    ).toBeGreaterThan(0)
    cleanup()
    show(<ThreatsPage />)
    fireEvent.focus(screen.getByText(/EPSS up to 17%/))
    expect(
      (await screen.findAllByText(/chance this hole gets used in an attack in the next 30 days/))
        .length,
    ).toBeGreaterThan(0)
    cleanup()
    show(<ThreatsPage />)
    fireEvent.focus(screen.getByText('1 with no fix yet'))
    expect((await screen.findAllByText(/nothing to update to/)).length).toBeGreaterThan(0)
    cleanup()
    show(<ThreatsPage />)
    fireEvent.focus(within(screen.getByRole('article')).getByText('Critical'))
    expect((await screen.findAllByText(/9\.0 or higher out of 10/)).length).toBeGreaterThan(0)
  })

  it('keeps packages with nothing to update to on their own tab', () => {
    packages = [
      pkg(),
      pkg({ name: 'left-pad', view: 'no_fix', fixed_version: '', closes: 0, no_fix: 1, advisories: 1 }),
    ]
    show(<ThreatsPage />, '/monitoring/threats?tab=no-fix')
    expect(views.at(-1)).toBe('no_fix')
    expect(names()).toEqual(['left-pad 7.0.0-30.30'])
    expect(screen.getByRole('article')).toHaveTextContent('No fixed version yet for 1 advisory.')
  })

  it('finds a package by its name, code or where it runs', () => {
    packages = [pkg()]
    const search = (q: string) => show(<ThreatsPage />, `/monitoring/threats?q=${q}`)
    search('linux')
    expect(names()).toEqual(['linux 7.0.0-30.30'])
    cleanup()
    search('web-1')
    expect(names()).toEqual(['linux 7.0.0-30.30'])
    cleanup()
    search('nothing-like-it')
    expect(names()).toEqual([])
  })

  it('says plainly that no match does not mean safe', () => {
    show(<ThreatsPage />)
    expect(screen.getByText('Nothing matched your inventory')).toBeInTheDocument()
    expect(screen.getByText(/not that you’re safe/)).toBeInTheDocument()
  })

  it('says when there is no inventory to compare yet', () => {
    summary = baseSummary({ inventory_items: 0 })
    show(<ThreatsPage />)
    expect(screen.getByText('Nothing to compare yet')).toBeInTheDocument()
  })

  it('opens on the tab in the address and shows fixed packages', () => {
    packages = [pkg({ view: 'fixed', fixed_at: ago(48), exposed_since: ago(24 * 20) })]
    show(<ThreatsPage />, '/monitoring/threats?tab=fixed&time=30d')
    expect(views.at(-1)).toBe('fixed')
    expect(screen.getByRole('article')).toHaveTextContent('Fixed: 12 advisories closed.')
  })

  it('lists watched threats one by one, as short rows', async () => {
    threats = [watched()]
    show(<ThreatsPage />)
    expect(screen.queryByText('GHSA-zzzz')).toBeNull()
    await pickOption(userEvent.setup(), screen.getByRole('combobox', { name: 'Show' }), 'watching')
    const row = screen.getByRole('article', { name: 'GHSA-zzzz' })
    expect(row).toHaveTextContent('Serious threat not on your stack')
    expect(row).toHaveTextContent('Remote code injection in Log4j')
    expect(row).not.toHaveTextContent('More words')
    expect(row).toHaveTextContent('Not on your stack')
    expect(row).toHaveTextContent('Exploited in the wild')
  })

  it('says when threat matching is off', () => {
    summary = baseSummary({ sync_off: true })
    show(<ThreatsPage />)
    expect(screen.getByText(/nothing is looking for new holes/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Schedules' })).toHaveAttribute(
      'href',
      '/monitoring/schedules',
    )
  })

  it('shows a failed feed and that old data stays', () => {
    summary = baseSummary({
      feeds: [{ name: 'osv:npm', label: 'OSV npm', status: 'failed', error: 'HTTP 503.' }],
    })
    show(<ThreatsPage />)
    expect(screen.getByText(/OSV npm couldn’t be read: HTTP 503/)).toBeInTheDocument()
    expect(screen.getByText(/What’s here stays/)).toBeInTheDocument()
  })
})

describe('Threats filters', () => {
  const mixed = () =>
    ['high', 'critical', 'medium', 'low', 'unknown'].map((severity) =>
      pkg({ name: severity, version: '', severity }),
    )

  it('keeps a high package under Critical, the badge it wears', () => {
    packages = mixed()
    show(<ThreatsPage />, '/monitoring/threats?severity=critical')
    expect(names()).toEqual(['high', 'critical'])
  })

  it('keeps low and unknown packages under Info', () => {
    packages = mixed()
    show(<ThreatsPage />, '/monitoring/threats?severity=info')
    expect(names()).toEqual(['low', 'unknown'])
  })

  it('counts each severity chip', () => {
    packages = mixed()
    show(<ThreatsPage />)
    const chips = within(screen.getByRole('group', { name: 'Severity' }))
    expect(chips.getByRole('button', { name: 'All 5' })).toBeInTheDocument()
    expect(chips.getByRole('button', { name: 'Critical 2' })).toBeInTheDocument()
    expect(chips.getByRole('button', { name: 'Medium 1' })).toBeInTheDocument()
    expect(chips.getByRole('button', { name: 'Info 2' })).toBeInTheDocument()
  })

  it('keeps an open package whatever the time range, however old it is', () => {
    packages = [pkg({ exposed_since: ago(24 * 60) })]
    show(<ThreatsPage />, '/monitoring/threats?time=24h')
    expect(names()).toEqual(['linux 7.0.0-30.30'])
  })

  it('goes by when a package was fixed, not when it first showed up', () => {
    const fixed = (name: string, days: number) =>
      pkg({ name, version: '', view: 'fixed', exposed_since: ago(24 * 60), fixed_at: ago(24 * days) })
    packages = [fixed('yesterday', 1), fixed('ten-days-ago', 10)]
    show(<ThreatsPage />, '/monitoring/threats?tab=fixed')
    expect(names()).toEqual(['yesterday'])
    cleanup()
    show(<ThreatsPage />, '/monitoring/threats?tab=fixed&time=30d')
    expect(names()).toEqual(['yesterday', 'ten-days-ago'])
  })

  it('says the filters emptied the list, not that nothing matched your inventory', () => {
    packages = [pkg({ severity: 'medium' })]
    show(<ThreatsPage />, '/monitoring/threats?severity=critical')
    expect(screen.getByText('No threat matches these filters')).toBeInTheDocument()
    expect(screen.queryByText('Nothing matched your inventory')).toBeNull()
    fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' }).at(-1)!)
    expect(screen.getByRole('article')).toBeInTheDocument()
  })
})

describe('Threats beyond the first page', () => {
  it('says how many are shown, and Load more asks for the next page', () => {
    packages = [pkg()]
    packageTotal = 120
    show(<ThreatsPage />)
    expect(screen.getByText('Showing 1 of 120 packages')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(fetchNext).toHaveBeenCalledTimes(1)
  })

  it('stays quiet when everything is shown', () => {
    packages = [pkg()]
    show(<ThreatsPage />)
    expect(screen.queryByText(/^Showing/)).toBeNull()
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull()
  })
})

describe('Home line', () => {
  it('counts packages to update and says what they carry', () => {
    show(<ThreatsLine />, '/')
    expect(
      screen.getByRole('link', {
        name: '2 packages to update (12 advisories), 1 exploited in the wild, 1 package with no fix yet',
      }),
    ).toHaveAttribute('href', '/monitoring/threats')
  })

  it('keeps to one package in the singular', () => {
    summary = baseSummary({
      affects: 1,
      exploited: 0,
      packages: { update: 1, no_fix: 0, fixed: 0, update_advisories: 1 },
    })
    show(<ThreatsLine />, '/')
    expect(screen.getByRole('link', { name: '1 package to update (1 advisory)' })).toBeInTheDocument()
  })

  it('says nothing matched, not that all is well', () => {
    summary = baseSummary({
      affects: 0,
      may_affect: 0,
      exploited: 0,
      packages: { update: 0, no_fix: 0, fixed: 0, update_advisories: 0 },
    })
    show(<ThreatsLine />, '/')
    expect(
      screen.getByRole('link', { name: 'No threats matched your inventory' }),
    ).toHaveAttribute('href', '/monitoring/overview')
  })

  it('says matching is off rather than that nothing matched', () => {
    summary = baseSummary({ affects: 0, may_affect: 0, exploited: 0, sync_off: true })
    show(<ThreatsLine />, '/')
    expect(screen.getByRole('link', { name: 'Threat matching is off' })).toHaveAttribute(
      'href',
      '/monitoring/schedules',
    )
  })

  it('says matching is off even with no inventory', () => {
    summary = baseSummary({ affects: 0, inventory_items: 0, sync_off: true })
    show(<ThreatsLine />, '/')
    expect(screen.getByRole('link', { name: 'Threat matching is off' })).toBeInTheDocument()
  })

  it('stays out with no inventory or no data', () => {
    summary = baseSummary({ affects: 0, inventory_items: 0 })
    const { container } = show(<ThreatsLine />, '/')
    expect(container).toBeEmptyDOMElement()
  })
})
