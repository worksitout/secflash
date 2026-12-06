// Tests for Monitoring Overview's lines and modules while their data isn't there: loading says
// Loading, a failed call says it couldn't load and never claims something isn't set up or sends you
// to Setup, and one failed call leaves the other lines and modules alone.
// Uses: vitest, @testing-library/react, react-router, OverviewPage. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import OverviewPage from './OverviewPage'

type Result = { data?: unknown; isError?: boolean }

const failed: Result = { isError: true }
const loading: Result = {}

let threats: Result
let home: Result
let cloud: Result
let servers: Result
let feed: Result
let detections: Result
let code: Result

vi.mock('@/api/hooks', () => ({ useHome: () => home }))
vi.mock('@/api/hooks-cloud', () => ({ useCloud: () => cloud }))
vi.mock('@/api/hooks-servers', () => ({ useServers: () => servers }))
vi.mock('@/api/hooks-threats', () => ({ useThreatSummary: () => threats }))
vi.mock('@/api/hooks-monitoring', () => ({
  useMonitorFeed: () => feed,
  useCodeWatch: () => code,
}))
vi.mock('@/api/hooks-detections', () => ({ useDetections: () => detections }))
vi.mock('./sources', () => ({
  useMonitorSources: () => ({ ready: true, projects: [], apps: [], repos: [], servers: [] }),
}))

const app = {
  app: { id: 1, name: 'shop', project_id: 7, url: 'https://shop.test', host: 'shop.test' },
  open_issues: { critical: 1, medium: 2, info: 0 },
  uptime: { available: true, healthy: true, uptime_30d: 1, days: [] },
  ssl_days_left: 60,
}
const summary = {
  affects: 2,
  may_affect: 0,
  watching: 0,
  fixed: 0,
  exploited: 0,
  no_fix: 0,
  packages: { update: 2, no_fix: 0, fixed: 0, update_advisories: 2 },
  inventory_items: 5,
  last_sync_at: null,
  feeds: [],
}

const show = () =>
  render(
    <MemoryRouter>
      <OverviewPage />
    </MemoryRouter>,
  )

const line = (name: RegExp) =>
  within(screen.getByRole('list', { name: 'Where things stand' })).getByRole('link', { name })

beforeEach(() => {
  threats = { data: summary }
  home = { data: { apps: [app] } }
  cloud = { data: [] }
  servers = { data: [{ id: 3, is_local: true, health_at: null }] }
  feed = { data: [] }
  detections = { data: { state: { running: false, reason: 'not_set_up' }, items: [] } }
  code = { data: [] }
})

const MODULES = ['Sites', 'Repos', 'Servers', 'Hosting accounts']

describe('Overview while loading', () => {
  beforeEach(() => {
    threats = home = cloud = servers = feed = detections = code = loading
  })

  it('says Loading in every module, with no count or state yet', () => {
    show()
    for (const name of MODULES) {
      const module = within(screen.getByRole('region', { name }))
      expect(module.getByRole('status', { name: `Loading ${name.toLowerCase()}` })).toBeVisible()
      expect(module.queryByRole('list')).toBeNull()
    }
  })

  it('says Loading on every line that reads data', () => {
    show()
    for (const label of [
      /^Threats/,
      /^Open issues/,
      /^Uptime/,
      /^This server/,
      /^Hosting accounts/,
      /^Attack detection/,
    ]) {
      expect(line(label)).toHaveTextContent('Loading')
    }
  })

  it('claims nothing about what is set up, and links nowhere near Setup', () => {
    show()
    expect(screen.queryByText('No reading yet')).toBeNull()
    expect(screen.queryByText('None connected')).toBeNull()
    expect(screen.queryByText('Not watching any app yet')).toBeNull()
    for (const label of [/^Uptime/, /^This server/, /^Hosting accounts/, /^Attack detection/]) {
      expect(line(label)).not.toHaveAttribute('href', '/monitoring/overview?tab=setup')
    }
  })
})

describe('Overview after a failed call', () => {
  beforeEach(() => {
    threats = home = cloud = servers = feed = detections = code = failed
  })

  it('says each module could not load, with a way to try again', () => {
    show()
    for (const name of MODULES) {
      const module = within(screen.getByRole('region', { name }))
      expect(module.getByText(`Could not load ${name.toLowerCase()}`)).toBeVisible()
      expect(module.getByRole('button', { name: 'Retry' })).toBeVisible()
    }
  })

  it('says it could not load, not Loading', () => {
    show()
    for (const label of [
      /^Threats/,
      /^Open issues/,
      /^Uptime/,
      /^This server/,
      /^Hosting accounts/,
      /^Attack detection/,
    ]) {
      expect(line(label)).toHaveTextContent('Couldn’t load')
      expect(line(label)).not.toHaveTextContent('Loading')
    }
  })

  it('offers no Setup link for it', () => {
    show()
    for (const label of [/^Threats/, /^Uptime/, /^This server/, /^Attack detection/]) {
      expect(line(label)).not.toHaveAttribute('href', '/monitoring/overview?tab=setup')
    }
  })

  it('says the latest list could not load either', () => {
    show()
    expect(screen.getByText('Couldn’t load the latest issues.')).toBeInTheDocument()
  })
})

describe('one failed call', () => {
  it('leaves the other lines alone', () => {
    cloud = failed
    show()
    expect(line(/^Hosting accounts/)).toHaveTextContent('Couldn’t load')
    expect(line(/^Open issues/)).toHaveTextContent('1 critical, 2 medium')
    expect(line(/^Threats/)).toHaveTextContent('2 packages to update (2 advisories)')
  })

  it('leaves the other modules alone', () => {
    cloud = failed
    show()
    expect(
      within(screen.getByRole('region', { name: 'Hosting accounts' })).getByText(
        'Could not load hosting accounts',
      ),
    ).toBeVisible()
    expect(
      within(screen.getByRole('region', { name: 'Sites' })).getByRole('link', { name: /shop/ }),
    ).toHaveAttribute('href', '/apps/1')
  })

  it('still says none connected once the call has answered', () => {
    show()
    expect(line(/^Hosting accounts/)).toHaveTextContent('None connected')
    expect(line(/^Hosting accounts/)).toHaveAttribute('href', '/monitoring/overview?tab=setup')
  })

  it('keeps the old reading when a background refresh fails', () => {
    cloud = { data: [{ connected: true, findings: [] }], isError: true }
    show()
    expect(line(/^Hosting accounts/)).toHaveTextContent('1 connected')
  })
})
