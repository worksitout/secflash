// Tests for the Overview's modules of what is being watched: Sites, Repos, Servers and Hosting
// accounts each list their own things with a count and their worst state, grouped by project when
// every project shows, flat inside one project, one app alone (with its 30-day strip) inside one
// app, and a kind the scope doesn't have is left out instead of drawn empty.
// Uses: vitest, @testing-library/react, react-router, lib/monitorScope, WatchModules, watched.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { MonitorScopeContext, type MonitorScopeState } from '@/lib/monitorScope'
import { WatchModules } from './WatchModules'
import { byProject, reposHeadline, serversHeadline, sitesHeadline } from './watched'

const HOUR = 3_600_000
const hoursAgo = (n: number) => new Date(Date.now() - n * HOUR).toISOString()

const app = (id: number, name: string, project_id: number, over: object = {}) => ({
  app: {
    id,
    name,
    project_id,
    url: `https://${name}.test`,
    host: `${name}.test`,
    repo: null,
    last_scan_at: hoursAgo(5),
    ...over,
  },
  open_issues: { critical: 0, medium: 0, info: 0 },
  uptime: { available: true, healthy: true, uptime_30d: 0.9991, days: [] },
  ssl_days_left: 60,
})

const shop = app(1, 'shop', 7, { repo: 'acme/shop' })
const blog = {
  ...app(2, 'blog', 7),
  uptime: {
    available: true,
    healthy: false,
    uptime_30d: 0.97,
    days: [{ date: '2026-11-15', down_minutes: 30 }],
  },
  ssl_days_left: 9,
}
const admin = app(3, 'admin', 8, { repo: 'acme/admin', url: null, host: null })

let home: { data?: unknown; isError?: boolean }
let code: { data?: unknown }
let servers: { data?: unknown }
let cloud: { data?: unknown }
let detections: { data?: unknown }

vi.mock('@/api/hooks', () => ({ useHome: () => home }))
vi.mock('@/api/hooks-monitoring', () => ({ useCodeWatch: () => code }))
vi.mock('@/api/hooks-servers', () => ({ useServers: () => servers }))
vi.mock('@/api/hooks-cloud', () => ({ useCloud: () => cloud }))
vi.mock('@/api/hooks-detections', () => ({ useDetections: () => detections }))

const PROJECTS = [
  { id: 8, name: 'Tools' },
  { id: 7, name: 'Store' },
]

function show(scope: Partial<MonitorScopeState> = {}) {
  const state: MonitorScopeState = {
    projectId: null,
    appId: null,
    projects: PROJECTS,
    apps: [],
    projectName: '',
    appName: '',
    pick: () => {},
    ...scope,
  }
  return render(
    <MemoryRouter initialEntries={['/monitoring/overview?severity=critical']}>
      <MonitorScopeContext.Provider value={state}>
        <WatchModules />
      </MonitorScopeContext.Provider>
    </MemoryRouter>,
  )
}

const module = (name: string) => within(screen.getByRole('region', { name }))
const hidden = (name: string) => expect(screen.queryByRole('region', { name })).toBeNull()

beforeEach(() => {
  home = { data: { apps: [shop, blog, admin] } }
  code = {
    data: [
      {
        app_id: 1,
        last_scan_at: hoursAgo(2),
        open_issues: { critical: 2, medium: 1, info: 0 },
        advisories: 3,
      },
      {
        app_id: 3,
        last_scan_at: null,
        open_issues: { critical: 0, medium: 0, info: 0 },
        advisories: 0,
      },
    ],
  }
  servers = {
    data: [
      {
        id: 4,
        name: 'box',
        host: '203.0.113.9',
        health: {},
        health_at: hoursAgo(1),
        last_audit_at: null,
      },
    ],
  }
  cloud = {
    data: [
      {
        provider: 'hetzner',
        name: 'Hetzner Cloud',
        connected: true,
        status: 'done',
        checked_at: hoursAgo(3),
        findings: [{}, {}],
      },
      { provider: 'vercel', name: 'Vercel', connected: false, status: null, findings: [] },
      { provider: 'github', name: 'GitHub', connected: true, hosting: false, findings: [{}] },
    ],
  }
  detections = {
    data: {
      items: [
        { server_id: 4, status: 'new' },
        { server_id: 4, status: 'expected' },
      ],
    },
  }
})

describe('all projects', () => {
  it('lists sites under their project, each heading leading to that project’s scope', () => {
    show()
    const sites = module('Sites')
    expect(sites.getByRole('heading', { name: 'Sites' })).toBeVisible()
    const store = sites.getByRole('link', { name: 'Store' })
    expect(store).toHaveAttribute('href', '/monitoring/overview?severity=critical&project=7')
    expect(
      within(sites.getByRole('list', { name: 'Sites in Store' }))
        .getAllByRole('link')
        .map((a) => a.getAttribute('href')),
    ).toEqual(['/apps/1', '/apps/2'])
    // admin has code but no website: it isn't a site, and its project has none.
    expect(sites.queryByRole('link', { name: 'Tools' })).toBeNull()
  })

  it('says each site’s state now, its 30 days, its certificate and its last report', () => {
    show()
    const row = within(module('Sites').getByRole('link', { name: /blog/ }))
    expect(row.getByText('Down')).toBeVisible()
    expect(row.getByText('97.00%')).toBeVisible()
    expect(row.getByText('9 days')).toBeVisible()
    expect(row.getByText('5 hours ago')).toBeVisible()
  })

  it('carries each module’s count and its worst state in the header', () => {
    show()
    expect(module('Sites').getByText('1 of 2 down')).toBeVisible()
    // In the header and on the repo's own row.
    expect(module('Repos').getAllByText('2 critical')).toHaveLength(2)
    expect(module('Servers').getByText('1 detection to look at')).toBeVisible()
    expect(module('Hosting accounts').getByText('2 to fix')).toBeVisible()
    for (const [name, count] of [
      ['Sites', '2'],
      ['Repos', '2'],
      ['Servers', '1'],
      ['Hosting accounts', '1'],
    ])
      expect(module(name).getByRole('heading', { name }).nextSibling).toHaveTextContent(count)
  })

  it('lists repos in both projects with their scan, code issues and advisories', () => {
    show()
    const repos = module('Repos')
    const row = within(repos.getByRole('link', { name: /acme\/shop/ }))
    expect(row.getByText('2 critical')).toBeVisible()
    expect(row.getByText('1 medium')).toBeVisible()
    expect(row.getByText('3')).toBeVisible()
    expect(repos.getByRole('link', { name: /acme\/shop/ })).toHaveAttribute('href', '/apps/1/code')
    const waiting = within(
      within(repos.getByRole('list', { name: 'Repos in Tools' })).getByRole('link'),
    )
    expect(waiting.getByText('Not scanned yet')).toBeVisible()
    expect(waiting.getByText('None open')).toBeVisible()
  })

  it('lists servers and connected hosting accounts, with no word about the install', () => {
    show()
    const box = module('Servers').getByRole('link', { name: /box/ })
    expect(box).toHaveAttribute('href', '/servers/4')
    expect(within(box).getByText('No audit yet')).toBeVisible()
    const accounts = module('Hosting accounts')
    expect(accounts.getAllByRole('link')).toHaveLength(1)
    expect(accounts.getByRole('link', { name: /Hetzner Cloud/ })).toHaveAttribute(
      'href',
      '/cloud?part=accounts&account=hetzner',
    )
    expect(screen.queryByText('Whole install')).toBeNull()
  })
})

describe('one project', () => {
  beforeEach(() => {
    // Home and the code rows answer for the picked project.
    home = { data: { apps: [shop, blog] } }
    code = { data: [(code.data as unknown[])[0]] }
  })

  it('lists that project’s apps in one list, with no project heading', () => {
    show({ projectId: 7, projectName: 'Store' })
    const sites = module('Sites')
    expect(sites.queryByRole('link', { name: 'Store' })).toBeNull()
    expect(within(sites.getByRole('list', { name: 'Sites' })).getAllByRole('link')).toHaveLength(2)
    expect(module('Repos').getAllByRole('link')).toHaveLength(1)
  })

  it('says servers and hosting accounts are the whole install’s', () => {
    show({ projectId: 7, projectName: 'Store' })
    expect(module('Servers').getByText('Whole install')).toBeVisible()
    expect(module('Hosting accounts').getByText('Whole install')).toBeVisible()
    expect(module('Sites').queryByText('Whole install')).toBeNull()
  })
})

describe('one app', () => {
  it('shows that app only, with its 30-day strip', () => {
    home = { data: { apps: [shop, blog] } }
    show({ projectId: 7, appId: 2, projectName: 'Store', appName: 'blog' })
    const sites = module('Sites')
    expect(sites.getAllByRole('link')).toHaveLength(1)
    expect(sites.getByRole('link', { name: /blog/ })).toBeVisible()
    expect(sites.getByRole('img', { name: 'Uptime for the last 1 days' })).toBeVisible()
    // blog has no code: the code row of shop isn't its own.
    hidden('Repos')
  })

  it('shows the app’s repo when it has one', () => {
    home = { data: { apps: [shop, blog] } }
    show({ projectId: 7, appId: 1, projectName: 'Store', appName: 'shop' })
    expect(module('Repos').getByRole('link', { name: /acme\/shop/ })).toBeVisible()
    expect(module('Sites').queryByRole('img')).toBeNull()
  })
})

describe('a kind the scope does not have', () => {
  it('is left out, not drawn empty', () => {
    home = { data: { apps: [admin] } }
    servers = { data: [] }
    cloud = { data: [{ provider: 'vercel', name: 'Vercel', connected: false, findings: [] }] }
    show()
    hidden('Sites')
    hidden('Servers')
    hidden('Hosting accounts')
    expect(module('Repos').getAllByRole('link', { name: /admin/ })).toHaveLength(1)
  })

  it('leaves Repos out when no app has code', () => {
    code = { data: [] }
    show()
    hidden('Repos')
    expect(module('Sites').getByText('1 of 2 down')).toBeVisible()
  })
})

describe('what a module says first', () => {
  const site = { id: 1, projectId: 7, name: 'a', host: 'a', days: [], lastReport: null }
  const up = { ...site, watched: true, up: true, uptime30: 1, sslDays: 60 }

  it('puts a site that is down before a certificate, and a certificate before "up"', () => {
    expect(sitesHeadline([up, { ...up, up: false, sslDays: 3 }]).text).toBe('1 of 2 down')
    expect(sitesHeadline([up, { ...up, sslDays: 3 }])).toEqual({
      text: 'Certificate ends in 3 days',
      tone: 'medium',
    })
    expect(sitesHeadline([{ ...up, sslDays: -1 }]).text).toBe('Certificate expired')
    expect(sitesHeadline([up]).text).toBe('1 up')
    expect(sitesHeadline([{ ...up, watched: false, up: null }]).text).toBe('Uptime not watched')
  })

  it('counts open code issues before advisories, and says when nothing was scanned', () => {
    const repo = { id: 1, projectId: 7, name: 'a', repo: 'o/a', lastScan: 'x', advisories: 0 }
    const none = { critical: 0, medium: 0, info: 0 }
    expect(reposHeadline([{ ...repo, open: { ...none, medium: 2 }, advisories: 5 }]).text).toBe(
      '2 medium',
    )
    expect(reposHeadline([{ ...repo, open: none, advisories: 5 }]).text).toBe('5 advisories')
    expect(reposHeadline([{ ...repo, open: none, lastScan: null }]).text).toBe('1 not scanned yet')
    expect(reposHeadline([{ ...repo, open: none }]).text).toBe('No open code issues')
  })

  it('says nothing about servers with nothing to report, and never counts unread detections', () => {
    const box = { id: 1, name: 'b', host: 'h', healthAt: null, lastAudit: null }
    expect(serversHeadline([{ ...box, healthFailed: false, detections: null }])).toBeNull()
    expect(serversHeadline([{ ...box, healthFailed: true, detections: 4 }])?.text).toBe(
      '1 reading failed',
    )
  })

  it('groups by project name, and not at all inside a project', () => {
    const rows = [
      { id: 1, projectId: 7 },
      { id: 2, projectId: 8 },
    ]
    expect(
      byProject(rows, { projectId: null, appId: null }, PROJECTS).map((g) => g.project?.name),
    ).toEqual(['Store', 'Tools'])
    expect(byProject(rows, { projectId: 7, appId: null }, PROJECTS)).toEqual([
      { project: null, rows },
    ])
  })
})
