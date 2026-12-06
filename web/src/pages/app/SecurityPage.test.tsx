// Tests for the Security page: its five sections in the report's subgroups (each issue in the
// section its SF code or check names, open counts per section in the jump list and the headings),
// the one search box across every section, the old Privacy and scripts and Code links landing on
// their section, sectionOf / matchesSearch, and the line about the site content watch's last look.
// Uses: vitest, @testing-library/react, react-router, SecurityPage, securitySections, IssueSearch,
// MovedAppPage. Used by: `pnpm test`.
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import { matchesSearch } from '@/components/IssueSearch'
import { MovedAppPage } from '@/components/MovedAppPage'
import SecurityPage from './SecurityPage'
import { SiteWatchNote } from './SecurityParts'
import { PRIVACY_ANCHORS, sectionOf } from './securitySections'

const issue = (
  id: number,
  title: string,
  location: string,
  source: string,
  code: string | null,
  category = 'security',
) => ({
  id,
  app_id: 1,
  app_name: 'Shop',
  check_id: `${source}.x${id}`,
  category,
  code,
  title,
  location,
  severity: id === 3 ? 'critical' : 'medium',
  status: 'open',
  source,
  manual_fixed: false,
  first_seen: '2026-10-01T00:00:00Z',
})
const items = [
  issue(1, 'HSTS header missing', 'https://shop.test/', 'headers', 'SF-SEC-104'),
  issue(2, 'Weak TLS cipher', 'shop.test:443', 'tls', 'SF-SEC-203'),
  issue(3, 'Exposed .env file', 'https://shop.test/.env', 'exposed', 'SF-SEC-301'),
  issue(4, 'Cookie without Secure', 'https://shop.test/', 'page_visit', 'SF-SEC-503'),
  issue(5, 'SQL injection', 'https://shop.test/search', 'zap_full', 'SF-SEC-601'),
  issue(6, 'Vulnerable lodash', 'package-lock.json', 'code_scan', 'SF-SEC-702', 'code'),
  issue(7, 'Data goes to the US', 'https://shop.test/', 'page_visit', 'SF-SEC-505', 'privacy'),
  issue(8, 'Look-alike domain', 'shop-test.com', 'lookalike', 'SF-EML-202'),
]
items[7].check_id = 'lookalike.registered'

vi.mock('@/api/hooks', () => ({
  useIssues: (f: { category?: string[]; source?: string[] }) => ({
    isLoading: false,
    data: {
      items: items.filter(
        (i) =>
          (!f.category || f.category.includes(i.category)) &&
          (!f.source || f.source.includes(i.source)),
      ),
    },
  }),
  useAppResults: () => ({
    isLoading: false,
    data: [{ source: 'exposed', at: '2026-10-01T00:00:00Z', data: {} }],
  }),
}))
vi.mock('@/components/IssueBulkActions', () => ({ IssueBulkActions: () => null }))
vi.mock('@/components/NewScanDialog', () => ({ NewScanButton: () => null }))
vi.mock('./AppLayout', () => ({
  useAppContext: () => ({
    id: 1,
    host: 'shop.test',
    last_scan_at: null,
    status: 'active',
    repo: 'shop/web',
    repo_branch: '',
  }),
}))

function setup() {
  return render(
    <MemoryRouter>
      <SecurityPage />
    </MemoryRouter>,
  )
}

const section = (name: string) => screen.getByRole('region', { name })

describe('Security page', () => {
  it('puts each issue in its section, as in the report', () => {
    setup()
    expect(within(section('Headers and TLS')).getByText('HSTS header missing')).toBeInTheDocument()
    expect(within(section('Headers and TLS')).getByText('Weak TLS cipher')).toBeInTheDocument()
    expect(within(section('Firewall and hosting')).getByText('Exposed .env file')).toBeVisible()
    expect(within(section('Attack tests')).getByText('SQL injection')).toBeInTheDocument()
    const privacy = section('Privacy and scripts')
    expect(within(privacy).getByText('Cookie without Secure')).toBeInTheDocument()
    expect(within(privacy).getByText('Data goes to the US')).toBeInTheDocument()
    expect(within(section('Code')).getByText('Vulnerable lodash')).toBeInTheDocument()
    // Look-alike domains are on Email and domain.
    expect(screen.queryByText('Look-alike domain')).toBeNull()
  })

  it('has a jump list with every section and its open count', () => {
    setup()
    const nav = screen.getByRole('navigation', { name: 'Security sections' })
    expect(
      within(nav)
        .getAllByRole('link')
        .map((a) => [a.getAttribute('href'), a.textContent]),
    ).toEqual([
      ['#headers-tls', 'Headers and TLS2'],
      ['#firewall', 'Firewall1'],
      ['#attack-tests', 'Attack tests1'],
      ['#privacy-scripts', 'Privacy and scripts2'],
      ['#code', 'Code1'],
    ])
    expect(within(section('Firewall and hosting')).getByText('1 fix now')).toBeInTheDocument()
  })

  it('searches every section by title or location', async () => {
    setup()
    const box = screen.getByRole('searchbox', { name: 'Search issues' })
    await userEvent.type(box, '.env')
    // The box reports after a short typing pause.
    await waitFor(() => expect(screen.queryByText('HSTS header missing')).toBeNull())
    expect(screen.getByText('Exposed .env file')).toBeInTheDocument()
    expect(screen.getByText('1 of 7 issues match')).toBeInTheDocument()
    expect(within(section('Code')).getByText(/No issue matches/)).toBeInTheDocument()
  })

  it('matches every word of the search, any case, in title or location', () => {
    const f = { title: 'Weak TLS cipher', location: 'shop.test:443' }
    expect(matchesSearch(f, '')).toBe(true)
    expect(matchesSearch(f, 'tls 443')).toBe(true)
    expect(matchesSearch(f, 'WEAK shop')).toBe(true)
    expect(matchesSearch(f, 'tls hsts')).toBe(false)
    expect(matchesSearch({ title: 'No location', location: null }, 'location')).toBe(true)
  })

  it('files an issue by its SF code, else by the check that found it', () => {
    expect(sectionOf({ code: 'SF-SEC-110', source: 'zap_full' })).toBe('headers-tls')
    expect(sectionOf({ code: 'SF-SEC-302', source: 'headers' })).toBe('firewall')
    expect(sectionOf({ code: 'SF-SEC-650', source: 'headers' })).toBe('attack-tests')
    expect(sectionOf({ code: 'SF-SEC-099', source: 'api_test' })).toBe('attack-tests')
    expect(sectionOf({ code: null, source: 'waf_present' })).toBe('firewall')
    expect(sectionOf({ code: 'SF-SEC-099', source: 'something_new' })).toBe('headers-tls')
    expect(sectionOf({ code: 'SF-DET-604', source: 'site_watch' })).toBe('firewall')
  })

  it('says what the site content watch last did, and nothing about a list that is not set up', () => {
    const at = '2026-10-01T00:00:00Z'
    const line = (data: Parameters<typeof SiteWatchNote>[0]['data']) => {
      const { container, unmount } = render(<SiteWatchNote at={at} data={data} />)
      const text = container.querySelector('[data-site-watch]')!.textContent!
      unmount()
      return text
    }
    expect(line({ pages: 3, unread: 0, list: 'none' })).toMatch(
      /^Site content watch: 3 pages read .+\.$/,
    )
    expect(line({ pages: 3, unread: 0, list: 'none' })).not.toMatch(/list/)
    expect(line({ pages: 1, unread: 2, list: 'ok' })).toMatch(
      /1 page read .+\. 2 gave no answer\. Not on the list of malware addresses\.$/,
    )
    expect(line({ pages: 1, unread: 0, list: 'unread' })).toMatch(
      /Couldn’t check the list of malware addresses\.$/,
    )
    expect(line({ pages: 1, unread: 0, list: 'listed' })).not.toMatch(/list/)
  })
})

function Where() {
  const { pathname, hash } = useLocation()
  return <p data-testid="where">{pathname + hash}</p>
}

function landsOn(from: string) {
  render(
    <MemoryRouter initialEntries={[from]}>
      <Routes>
        <Route path="/apps/:id">
          <Route
            path="privacy-scripts"
            element={
              <MovedAppPage to="security" section="privacy-scripts" keep={PRIVACY_ANCHORS} />
            }
          />
          <Route
            path="privacy"
            element={<MovedAppPage to="security" section="privacy-scripts" />}
          />
          <Route path="scripts" element={<MovedAppPage to="security" section="scripts" />} />
          <Route path="code" element={<MovedAppPage to="security" section="code" />} />
          <Route path="re" element={<MovedAppPage to="exposure" />} />
          <Route path="*" element={<Where />} />
        </Route>
      </Routes>
    </MemoryRouter>,
  )
  return screen.getByTestId('where').textContent
}

describe('old app page links', () => {
  it.each([
    ['/apps/2/privacy-scripts', '/apps/2/security#privacy-scripts'],
    ['/apps/2/privacy-scripts#cookies', '/apps/2/security#cookies'],
    ['/apps/2/privacy-scripts#issues', '/apps/2/security#privacy-scripts'],
    ['/apps/2/privacy', '/apps/2/security#privacy-scripts'],
    ['/apps/2/scripts', '/apps/2/security#scripts'],
    ['/apps/2/code', '/apps/2/security#code'],
    ['/apps/2/re#plan', '/apps/2/exposure#plan'],
  ])('%s lands on %s', (from, to) => {
    expect(landsOn(from)).toBe(to)
  })
})
