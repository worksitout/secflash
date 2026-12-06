// Tests for the breadcrumb rules: a step before the last with no page behind it (a sidebar group
// name such as "Monitor") is not shown, the last step is the current page, and on a level-2
// sidebar's pages the trail starts with a "Dashboard" link to "/", once.
// Uses: vitest, @testing-library/react, react-router, Breadcrumb, TopStrip, ShellContext.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { Breadcrumb } from '@/components/Breadcrumb'
import { PageHeader } from '@/components/PageHeader'
import { ShellContext } from '@/components/ShellContext'
import { AppBreadcrumb, StripCrumbs } from '@/components/TopStrip'

const trail = () => screen.getByRole('navigation', { name: 'Breadcrumb' })

describe('Breadcrumb', () => {
  it('drops a step with no page behind it, keeps the links and the current page', () => {
    render(
      <MemoryRouter>
        <Breadcrumb items={[{ label: 'Monitor' }, { label: 'Home', to: '/' }, { label: 'Apps' }]} />
      </MemoryRouter>,
    )
    expect(within(trail()).queryByText('Monitor')).toBeNull()
    expect(within(trail()).getByRole('link', { name: 'Home' })).toHaveAttribute('href', '/')
    expect(within(trail()).getByText('Apps')).toHaveAttribute('aria-current', 'page')
  })

  it('shows a page with no links as just its own title', () => {
    render(
      <MemoryRouter>
        <PageHeader title="Apps" />
      </MemoryRouter>,
    )
    expect(trail()).toHaveTextContent(/^Apps$/)
    expect(within(trail()).queryByRole('link')).toBeNull()
  })
})

describe('Dashboard step', () => {
  const inside = (level2: boolean, children: React.ReactNode) =>
    render(
      <MemoryRouter>
        <ShellContext.Provider value={{ appId: null, level2 }}>{children}</ShellContext.Provider>
      </MemoryRouter>,
    )

  it('starts the trail on a level-2 sidebar page', () => {
    inside(true, <AppBreadcrumb appId={3} appName="Shop" page="Uptime" />)
    expect(trail()).toHaveTextContent('DashboardShopOverviewUptime')
    expect(within(trail()).getByRole('link', { name: 'Dashboard' })).toHaveAttribute('href', '/')
  })

  it('is not added on the main sidebar, and not twice', () => {
    inside(false, <StripCrumbs items={[{ label: 'Apps' }]} />)
    expect(trail()).toHaveTextContent(/^Apps$/)
  })

  it('is not doubled when the page already starts with it', () => {
    inside(
      true,
      <StripCrumbs items={[{ label: 'Dashboard', to: '/' }, { label: 'Docs', to: '/docs' }, { label: 'Guide' }]} />,
    )
    expect(within(trail()).getAllByRole('link', { name: 'Dashboard' })).toHaveLength(1)
  })
})
