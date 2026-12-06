// Tests for the sidebars: the app sidebar lists the app's pages (Reports among them) under the app's
// name in the report's groups, the settings sidebar lists every Settings section (in the
// order of SETTINGS_SECTIONS, MCP among them with the count of calls waiting for approval), the
// main sidebar has no MCP and ends with Resources (Protections, Agent prompts, Docs, and the Cyberwiki as a new-tab
// link only once its address is set, also on the rail), the active item has the calm "on" look (state-on, never the brand
// fill) with the brand dot, and an unpinned sidebar stays open while a dropdown opened from it is
// showing, and a level-2 sidebar keeps its way back to the dashboard on the collapsed rail and starts
// under a bar across the top of the page, which would otherwise cover its header band.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, Sidebar. Used by: `pnpm test`.
import { act, fireEvent, render, screen } from '@testing-library/react'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { MemoryRouter } from 'react-router'
import { SETTINGS_SECTIONS } from '@/pages/settings/SettingsPage'
import { AppSidebar, Frame, MainSidebar, SettingsSidebar } from './Sidebar'

vi.mock('@/api/hooks', () => ({
  useApp: () => ({ data: { id: 3, host: 'shop.test', project_id: 1 } }),
}))
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({ data: [{ id: 1, name: 'My apps' }] }),
}))
let pending: unknown[] = []
vi.mock('@/api/hooks-mcp', () => ({
  useMcpApprovals: () => ({ data: { pending } }),
}))
vi.mock('@/api/hooks-alerts', () => ({ useUnseenCount: () => ({ data: 0 }) }))
vi.mock('@/components/UserMenu', () => ({ UserMenu: () => null }))
vi.mock('@/components/ProjectSwitcher', () => ({ ProjectSwitcher: () => null }))

describe('the sidebar frame', () => {
  it('starts under the bar across the top, so that bar can’t hide its header band', () => {
    const { container } = render(
      <MemoryRouter initialEntries={['/settings/mcp']}>
        <SettingsSidebar />
      </MemoryRouter>,
    )
    expect(container.querySelector('aside')).toHaveClass('top-(--top-bars)')
    expect(container.querySelector('aside')).not.toHaveClass('top-0')
    const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8')
    expect(css).toContain(':root:has([data-top-bar])')
  })
})

describe('main sidebar', () => {
  it('has one Monitoring item, first in the Security group before Issues', () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <MainSidebar />
      </MemoryRouter>,
    )
    const nav = screen.getByRole('navigation', { name: 'Main' })
    const links = [...nav.querySelectorAll('a')].map((a) => a.getAttribute('href'))
    expect(links.indexOf('/issues')).toBe(links.indexOf('/monitoring') + 1)
    expect(links.filter((l) => l === '/monitoring')).toHaveLength(1)
    // Systems: Apps, Servers, Cloud. MCP is a Settings section.
    expect(links.slice(links.indexOf('/apps'), links.indexOf('/apps') + 4)).toEqual([
      '/apps',
      '/servers',
      '/cloud',
      '/monitoring',
    ])
    expect(links).not.toContain('/mcp')
  })

  it('has the groups Systems, Security then Resources', () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <MainSidebar wikiUrl="" />
      </MemoryRouter>,
    )
    const nav = screen.getByRole('navigation', { name: 'Main' })
    const order = [...nav.querySelectorAll('a, div.uppercase')].map((el) => el.textContent)
    expect(order).toEqual([
      'Home',
      'Systems',
      'Apps',
      'Servers',
      'Cloud',
      'Security',
      'Monitoring',
      'Issues',
      'Reports',
      'Alerts',
      'Resources',
      'Protections',
      'Agent prompts',
      'Docs',
    ])
    expect(screen.getByRole('link', { name: 'Agent prompts' })).toHaveAttribute(
      'href',
      '/agent-prompts',
    )
    expect(screen.getByRole('link', { name: 'Docs' })).toHaveAttribute('href', '/docs')
  })

  it('leaves the Cyberwiki out while its address is unset', () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <MainSidebar wikiUrl="" />
      </MemoryRouter>,
    )
    expect(screen.queryByRole('link', { name: /Cyberwiki/ })).toBeNull()
  })

  it('links the Cyberwiki in a new tab once its address is set, on the rail too', () => {
    const { unmount } = render(
      <MemoryRouter initialEntries={['/']}>
        <MainSidebar wikiUrl="https://wiki.example" />
      </MemoryRouter>,
    )
    const wiki = screen.getByRole('link', { name: /Cyberwiki/ })
    expect(wiki).toHaveAttribute('href', 'https://wiki.example')
    expect(wiki).toHaveAttribute('target', '_blank')
    expect(wiki).toHaveAttribute('rel', 'noopener noreferrer')
    // Last in Resources, after Docs.
    const nav = screen.getByRole('navigation', { name: 'Main' })
    const names = [...nav.querySelectorAll('a')].map((a) => a.textContent)
    expect(names.slice(-3)).toEqual(['Agent prompts', 'Docs', 'Cyberwiki (opens in a new tab)'])
    unmount()
    // The collapsed rail: the icon alone, the label as its tooltip.
    window.localStorage.setItem('secflash.sidebar', 'collapsed')
    render(
      <MemoryRouter initialEntries={['/']}>
        <MainSidebar wikiUrl="https://wiki.example" />
      </MemoryRouter>,
    )
    expect(screen.getByRole('link', { name: /Cyberwiki/ })).toHaveAttribute('title', 'Cyberwiki')
    expect(screen.getByRole('link', { name: 'Agent prompts' })).toHaveAttribute(
      'title',
      'Agent prompts',
    )
    window.localStorage.clear()
  })

  it('shows the count of calls waiting on Settings, MCP, and nothing at zero', () => {
    pending = []
    const { unmount } = render(
      <MemoryRouter>
        <SettingsSidebar />
      </MemoryRouter>,
    )
    expect(screen.getByRole('link', { name: 'MCP' })).toHaveTextContent(/^MCP$/)
    unmount()
    pending = [{ id: 1 }, { id: 2 }]
    render(
      <MemoryRouter>
        <SettingsSidebar />
      </MemoryRouter>,
    )
    expect(screen.getByLabelText('2 waiting')).toHaveTextContent('2')
    pending = []
  })
})

describe('settings sidebar', () => {
  it('lists every Settings section in order', () => {
    render(
      <MemoryRouter initialEntries={['/settings/account']}>
        <SettingsSidebar />
      </MemoryRouter>,
    )
    const nav = screen.getByRole('navigation', { name: 'Settings' })
    const links = [...nav.querySelectorAll('a')].map((a) => a.getAttribute('href'))
    expect(links).toEqual(SETTINGS_SECTIONS.map((s) => `/settings/${s.id}`))
    // The way back to the dashboard is the breadcrumb's, not a sidebar link.
    expect(screen.queryByRole('link', { name: 'Back to dashboard' })).toBeNull()
    expect(links.indexOf('/settings/mcp')).toBe(links.indexOf('/settings/general') + 1)
  })
})

describe('app sidebar', () => {
  it("has a Reports item for the app's own reports, and no Scans", () => {
    render(
      <MemoryRouter initialEntries={['/apps/3/reports']}>
        <AppSidebar appId={3} />
      </MemoryRouter>,
    )
    const reports = screen.getByRole('link', { name: 'Reports' })
    expect(reports).toHaveAttribute('href', '/apps/3/reports')
    expect(reports).toHaveAttribute('aria-current', 'page')
    // The calm "on" look with the brand dot; brand yellow stays for primary buttons.
    expect(reports).toHaveClass('state-on')
    expect(reports).not.toHaveClass('bg-brand')
    expect(reports.querySelector('[data-active-mark]')).not.toBeNull()
    const overview = screen.getByRole('link', { name: 'Overview' })
    expect(overview).not.toHaveClass('state-on')
    expect(overview.querySelector('[data-active-mark]')).toBeNull()
    expect(screen.queryByRole('link', { name: 'Scans' })).toBeNull()
    expect(screen.getByText('shop.test')).toBeInTheDocument()
  })

  it('has eleven pages, grouped like the report: Results, then Monitoring', () => {
    render(
      <MemoryRouter initialEntries={['/apps/3/overview']}>
        <AppSidebar appId={3} />
      </MemoryRouter>,
    )
    const nav = screen.getByRole('navigation', { name: 'App' })
    const order = [...nav.querySelectorAll('a, div.uppercase')].map((el) => el.textContent)
    expect(order).toEqual([
      'Overview',
      'Issues',
      'Reports',
      'Visuals',
      'Results',
      'Security',
      'Exposure',
      'Speed',
      'Email and domain',
      'Monitoring',
      'Uptime and SSL',
      'Inventory',
      'App settings',
    ])
    expect(nav.querySelectorAll('a')).toHaveLength(11)
    // Issues is the Issues list kept to this app, with the app's sidebar.
    expect(screen.getByRole('link', { name: 'Issues' })).toHaveAttribute(
      'href',
      '/issues?app=3&from=app',
    )
    expect(screen.getByRole('link', { name: 'Exposure' })).toHaveAttribute(
      'href',
      '/apps/3/exposure',
    )
  })
})

describe('unpinned sidebar', () => {
  beforeEach(() => localStorage.setItem('secflash.sidebar', 'collapsed'))
  afterEach(() => localStorage.removeItem('secflash.sidebar'))

  it('shows the mark on the rail of an app, with no Back to dashboard link', () => {
    const { container } = render(
      <MemoryRouter initialEntries={['/apps/3/overview']}>
        <AppSidebar appId={3} />
      </MemoryRouter>,
    )
    expect(container.querySelector('aside')).toHaveAttribute('data-narrow')
    expect(screen.getByLabelText('SecFlash')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Back to dashboard' })).toBeNull()
  })

  it('shows the mark on the main sidebar’s rail, which has Home', () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <MainSidebar />
      </MemoryRouter>,
    )
    expect(screen.getByLabelText('SecFlash')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Back to dashboard' })).toBeNull()
  })

  function setup() {
    const { container } = render(
      <MemoryRouter>
        <Frame
          header={
            <button aria-haspopup="menu" aria-expanded="false">
              Projects
            </button>
          }
        >
          <div />
        </Frame>
      </MemoryRouter>,
    )
    const aside = container.querySelector('aside')!
    fireEvent.mouseEnter(aside)
    return { aside, trigger: screen.getByRole('button', { name: 'Projects' }) }
  }

  it('stays open while its dropdown is open, then closes', async () => {
    const { aside, trigger } = setup()
    expect(aside).not.toHaveAttribute('data-narrow')

    // The menu opens outside the sidebar: leaving the sidebar for it must not close it.
    trigger.setAttribute('aria-expanded', 'true')
    fireEvent.mouseLeave(aside)
    fireEvent.blur(aside, { relatedTarget: document.body })
    expect(aside).not.toHaveAttribute('data-narrow')

    // The menu closes with the pointer elsewhere: the sidebar folds back to the rail.
    await act(async () => {
      trigger.setAttribute('aria-expanded', 'false')
      await Promise.resolve()
    })
    expect(aside).toHaveAttribute('data-narrow')
  })

  it('still closes on leave when no menu is open', () => {
    const { aside } = setup()
    fireEvent.mouseLeave(aside)
    expect(aside).toHaveAttribute('data-narrow')
  })
})
