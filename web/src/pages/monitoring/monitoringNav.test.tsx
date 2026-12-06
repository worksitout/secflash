// Tests for the Monitoring area's frame: the sidebar and routes, the open page's places under it
// in the sidebar and a feed's views as its Show filter (no tabs), no made-up rows on any page, and
// the scope picker and filters kept in the URL with the real sources.
// Uses: vitest, @testing-library/react, monitoringTestSetup, lib/monitoringPages.
// Used by: `pnpm test`.
import { data, open, where, main, rowList, row, resetMonitoringData } from './monitoringTestSetup'
import { cleanup, fireEvent, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MONITORING_PAGES, monitoringPath } from '@/lib/monitoringPages'
import { optionTexts } from '@/test/select'

beforeEach(resetMonitoringData)

describe('sidebar and routes', () => {
  it('sends /monitoring to Overview and keeps its filters', () => {
    open('/monitoring?severity=critical')
    expect(where()).toBe('/monitoring/overview?severity=critical')
    expect(main()).toHaveTextContent('Overview')
  })

  it('lists every page in its group, in order, and no Back to dashboard', () => {
    open('/monitoring/changes')
    const nav = screen.getByRole('navigation', { name: 'Monitoring' })
    const links = [...nav.querySelectorAll('a')].map((a) => a.getAttribute('href'))
    expect(links).toEqual(MONITORING_PAGES.map((p) => monitoringPath(p.id)))
    for (const group of ['Live', 'Risk', 'Setup'])
      expect(within(nav).getByText(group)).toBeVisible()
    expect(screen.queryByRole('link', { name: 'Back to dashboard' })).toBeNull()
  })

  it('puts the open page’s places under it in the sidebar, and no tabs on the page', () => {
    open('/monitoring/schedules?tab=uptime&severity=critical')
    const nav = within(screen.getByRole('navigation', { name: 'Monitoring' }))
    const places = within(nav.getByRole('list', { name: 'Schedules' }))
    const links = places.getAllByRole('link')
    expect(links.map((l) => l.textContent)).toEqual(['Checks', 'Uptime', 'Reports and audits'])
    expect(links[1]).toHaveAttribute('aria-current', 'page')
    expect(links[0]).not.toHaveAttribute('aria-current')
    // The filters come along; the first place is the page's own address.
    expect(links[0]).toHaveAttribute('href', '/monitoring/schedules?severity=critical')
    expect(links[2]).toHaveAttribute(
      'href',
      '/monitoring/schedules?severity=critical&tab=reports',
    )
    // Only the open page's places are listed.
    expect(nav.queryByRole('list', { name: 'Overview' })).toBeNull()
    expect(nav.queryByRole('list', { name: 'Coverage' })).toBeNull()
    expect(screen.queryByRole('tab')).toBeNull()
    fireEvent.click(links[2])
    expect(where()).toBe('/monitoring/schedules?severity=critical&tab=reports')
  })

  it('makes the views that only narrow a feed its Show filter, not sidebar entries', async () => {
    const user = userEvent.setup()
    open('/monitoring/changes?tab=fixed')
    const nav = within(screen.getByRole('navigation', { name: 'Monitoring' }))
    expect(nav.queryByRole('list', { name: 'Changes' })).toBeNull()
    expect(screen.queryByRole('tab')).toBeNull()
    const show = screen.getByRole('combobox', { name: 'Show' })
    expect(show).toHaveTextContent('Fixed')
    expect(await optionTexts(user, show)).toEqual([
      'All',
      'New',
      'Fixed',
      'Came back',
      'App changes',
      'Hosting changes',
    ])
    await user.click(screen.getByRole('option', { name: 'Came back' }))
    expect(where()).toBe('/monitoring/changes?tab=back')
  })

  it('shows the breadcrumb "Dashboard › Monitoring › page"', () => {
    open('/monitoring/changes')
    const crumb = screen.getByRole('navigation', { name: 'Breadcrumb' })
    expect(within(crumb).getByRole('link', { name: 'Dashboard' })).toHaveAttribute('href', '/')
    expect(within(crumb).getByRole('link', { name: 'Monitoring' })).toHaveAttribute(
      'href',
      '/monitoring/overview',
    )
    expect(within(crumb).getByText('Changes')).toHaveAttribute('aria-current', 'page')
  })

  it.each(MONITORING_PAGES.map((p) => [p.id, p.label]))('opens %s', (id, label) => {
    open(`/monitoring/${id}`)
    expect(main()).toHaveTextContent(label)
  })
})

describe('no made-up data', () => {
  it.each(MONITORING_PAGES.map((p) => [p.id]))('shows no sample rows on %s', (id) => {
    open(`/monitoring/${id}`)
    expect(document.body.textContent).not.toMatch(/sample|\.example|me\/shop|web-1/i)
  })
})

describe('filters', () => {
  it('lists the real projects with their apps in the scope picker', async () => {
    open('/monitoring/changes')
    const scope = await optionTexts(userEvent, screen.getByRole('combobox', { name: 'Scope' }))
    expect(scope).toEqual(['All projects', 'Store', 'shop', 'Tools', 'admin'])
  })

  it('drops an unknown app, so a stale link cannot empty the list', () => {
    data.feed = [row({})]
    open('/monitoring/changes?app=999')
    expect(where()).toBe('/monitoring/changes')
    expect(screen.getByRole('combobox', { name: 'Scope' })).toHaveAttribute('data-value', '')
    expect(within(rowList('Changes')).getByText('Admin panel is public')).toBeInTheDocument()
  })

  it('keeps the scope and the filters when moving to another page', () => {
    open('/monitoring/changes?project=7&app=1&severity=critical')
    fireEvent.click(screen.getByRole('link', { name: 'Repo updates' }))
    expect(where()).toBe('/monitoring/repo-updates?project=7&app=1&severity=critical')
  })

  it.each(['detections', 'coverage', 'schedules'])(
    'says %s shows the whole install while a project is picked',
    (page) => {
      open(`/monitoring/${page}?project=7`)
      expect(screen.getByText(/Whole install, not only Store/)).toBeInTheDocument()
    },
  )

  it('names the app when one is picked, and says nothing with all projects', () => {
    open('/monitoring/schedules?project=7&app=1')
    expect(screen.getByText('Whole install, not only shop')).toBeInTheDocument()
    cleanup()
    open('/monitoring/schedules')
    expect(screen.queryByText(/Whole install/)).toBeNull()
  })

  it.each(['overview', 'changes', 'threats', 'repo-updates'])(
    'does not say so on %s, which the scope narrows',
    (page) => {
      open(`/monitoring/${page}?project=7`)
      expect(screen.queryByText(/Whole install, not only/)).toBeNull()
    },
  )

  it('leaves the scope alone when the filters are cleared', () => {
    open('/monitoring/changes?project=7&severity=critical')
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(where()).toBe('/monitoring/changes?project=7')
    expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull()
  })

  it('offers Clear filters only when something is set, and it clears', () => {
    open('/monitoring/changes?severity=critical')
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(where()).toBe('/monitoring/changes')
    expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull()
  })
})
