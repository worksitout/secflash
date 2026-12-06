// Runs the real app on the demo's fake API, page by page: each page has to render its made-up data
// with no failed read and no error on screen, and the honest parts have to stay honest (Detections
// says what a look can miss and what isn't watched yet, the wizard and first-run list stay away).
// Uses: vitest, @testing-library/react, App, demo/install, lib/queryClient. Used by: `pnpm test`.
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import App from '@/App'
import { queryClient } from '@/lib/queryClient'
import { installDemo } from '../install'

const failed: string[] = []

class Quiet {
  observe() {}
  unobserve() {}
  disconnect() {}
}

beforeAll(() => {
  vi.stubGlobal('ResizeObserver', Quiet)
  vi.stubGlobal('IntersectionObserver', Quiet)
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: query.includes('min-width'),
    media: query,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
  }))
  Object.defineProperty(window, 'innerWidth', { value: 1440, configurable: true })
  Element.prototype.scrollIntoView = () => undefined
  window.scrollTo = () => undefined
  installDemo()
  const answer = window.fetch
  window.fetch = async (input, init) => {
    const res = await answer(input, init)
    if (!res.ok) failed.push(`${res.status} ${new Request(input, init).url}`)
    return res
  }
})

afterEach(() => {
  queryClient.clear()
})

const PAGES: [string, RegExp][] = [
  ['/', /Top fixes/],
  ['/project-settings', /Open the dashboard here/],
  // The Projects list is gone: its old address opens Project settings.
  ['/projects', /Open the dashboard here/],
  ['/apps', /Harbor Shop/],
  ['/apps/1/overview', /Open issues/],
  ['/apps/1/security', /Headers seen/],
  ['/apps/1/speed', /Real visitors, whole app/],
  ['/apps/1/inventory', /Has a threat/],
  ['/apps/1/exposure', /What an attacker gets today/],
  ['/apps/1/email', /Registered look-alikes/],
  ['/apps/1/email#dmarc', /Who sends mail as harborgoods\.example/],
  ['/apps/1/settings#email-domain', /DMARC reports mailbox/],
  ['/apps/1/uptime', /Certificate details/],
  ['/apps/1/reports', /Full report/],
  ['/apps/1/settings', /GitHub/],
  ['/apps/2/security', /No repo linked/],
  ['/apps/3/overview', /Harbor API/],
  ['/apps/1/visuals', /Shell command/],
  ['/apps/1/visuals?v=folders', /Block size: files read/],
  ['/apps/1/visuals?v=issues', /reports? between/],
  ['/issues', /Issues/],
  ['/issues/1050', /next 14\.2\.20 has 1 known security hole/],
  ['/reports', /Harbor Docs/],
  ['/alerts', /New third-party script on Harbor Shop/],
  ['/servers', /harbor-prod-1/],
  ['/servers/1', /Machine health/],
  ['/cloud', /CI workflows/],
  ['/cloud?part=accounts', /Hetzner Cloud/],
  ['/cloud?part=accounts&account=hetzner', /Run check/],
  ['/cloud?part=servers', /harbor-prod-1/],
  ['/cloud?part=crons', /abandoned-carts/],
  ['/alerts?tab=topics', /Remind me about critical issues/],
  ['/settings/mcp?tab=connect&part=token', /Connections/],
  ['/monitoring/overview', /Where things stand|New in the last 7 days/],
  ['/monitoring/threats', /Update to 14\.2\.25: closes the advisory\./],
  ['/monitoring/changes', /Changes per day/],
  ['/monitoring/heartbeats', /Nightly database backup/],
  ['/monitoring/repo-updates', /harborgoods-example/],
  ['/monitoring/schedules', /Machine health/],
  ['/monitoring/setup', /Choose what to watch/],
  ['/monitoring/coverage', /Can't see/],
  ['/settings/account', /demo@harborgoods\.example/],
  ['/settings/general', /Check results/],
  ['/settings/users', /dev@harborgoods\.example/],
  ['/settings/notifications', /Where alerts go|No alert channel is connected/],
  ['/settings/advanced', /Metrics endpoint/],
  ['/settings/logs', /scan finished/],
  ['/settings/mcp', /Claude Code/],
  ['/mcp', /Claude Code/], // the old address lands on Settings, MCP
]

async function open(path: string) {
  window.history.pushState({}, '', path)
  render(<App />)
}

describe('demo pages', () => {
  it.each(PAGES)('%s shows its data', async (path, text) => {
    failed.length = 0
    const errors = vi.spyOn(console, 'error')
    await open(path)
    await waitFor(() => expect(screen.getAllByText(text).length).toBeGreaterThan(0), {
      timeout: 8000,
    })
    expect(screen.queryByText(/Could not load|couldn.t load/i)).toBeNull()
    expect(failed).toEqual([])
    expect(errors.mock.calls.map((c) => String(c[0]).slice(0, 200))).toEqual([])
    errors.mockRestore()
  })

  it('opens each app’s newest report in full', async () => {
    const scans = await (await fetch(`${location.origin}/api/scans?limit=100`)).json()
    const errors = vi.spyOn(console, 'error')
    for (const app of [1, 2, 3]) {
      const newest = scans.find((s: { app_id: number }) => s.app_id === app)
      failed.length = 0
      await open(`/reports/${newest.id}`)
      await screen.findByRole('heading', { name: 'Summary' }, { timeout: 8000 })
      await screen.findByRole('heading', { name: 'What ran' })
      expect(failed).toEqual([])
      expect(errors.mock.calls.map((c) => String(c[0]).slice(0, 200))).toEqual([])
      cleanup()
      queryClient.clear()
    }
    errors.mockRestore()
  })

  it('compares two reports', async () => {
    failed.length = 0
    const scans = await (
      await fetch(`${location.origin}/api/scans?app_id=1&status=done&limit=100`)
    ).json()
    const full = scans.filter((s: { kind: string }) => s.kind === 'full')
    await open(`/reports/${full[1].id}/compare/${full[0].id}`)
    await screen.findAllByText(/Security/, undefined, { timeout: 8000 })
    expect(failed).toEqual([])
  })

  it('shows Detections with how often it checks and what isn’t watched yet', async () => {
    await open('/monitoring/detections')
    await screen.findByText('New SSH key for deploy', undefined, { timeout: 8000 })
    expect(screen.getByTestId('watch-timing')).toHaveTextContent(/Checks: every/)
    expect(screen.getByRole('list', { name: 'Not watched yet' })).toHaveTextContent(
      'Startup scripts',
    )
    expect(failed).toEqual([])
  })

  it('never opens the setup wizard or the first-run checklist', async () => {
    await open('/monitoring/overview')
    await screen.findAllByText('Threats', undefined, { timeout: 8000 })
    expect(screen.queryByText(/Set up monitoring, step/)).toBeNull()
    expect(screen.queryByText('Get set up')).toBeNull()
  })
})
