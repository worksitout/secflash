// Tests for the Monitoring page list: the plan's sidebar groups, pages and tabs, the dropdowns each
// page shows, and the Ctrl+K command bar finding every page.
// Uses: vitest, lib/monitoringPages, lib/commandItems. Used by: `pnpm test`.
import { mainCommands, monitoringCommands } from './commandItems'
import { MONITORING_GROUPS, MONITORING_PAGES, monitoringPage } from './monitoringPages'

describe('the page list', () => {
  it('follows the plan', () => {
    expect(MONITORING_GROUPS.map((g) => [g.label, g.pages.map((p) => p.label)])).toEqual([
      ['Live', ['Overview', 'Detections', 'Changes', 'Heartbeats']],
      ['Risk', ['Threats', 'Repo updates']],
      ['Setup', ['Coverage', 'Schedules']],
    ])
  })

  it('gives each page the plan tabs', () => {
    const tabs = (id: string) => monitoringPage(id)?.tabs.map((t) => t.label)
    expect(tabs('overview')).toEqual(['Status', 'Setup steps'])
    expect(tabs('detections')).toEqual(['New', 'Expected'])
    expect(tabs('changes')).toEqual([
      'All',
      'New',
      'Fixed',
      'Came back',
      'App changes',
      'Hosting changes',
    ])
    expect(tabs('threats')).toEqual(['To update', 'No fix yet', 'Watching', 'Fixed'])
    expect(tabs('repo-updates')).toEqual(['Flagged', 'Packages'])
    expect(tabs('coverage')).toEqual(['Map', 'By tactic', "What's tracked"])
    expect(tabs('schedules')).toEqual(['Checks', 'Uptime', 'Reports and audits'])
    expect(monitoringPage('setup')).toBeUndefined() // a tab of Overview now
  })

  it('shows the Repo dropdown on Repo updates only', () => {
    const withRepo = MONITORING_PAGES.filter((p) => p.filters.includes('repo'))
    expect(withRepo.map((p) => p.id).sort()).toEqual(['repo-updates'])
  })

  it('says nothing about an unknown page', () => {
    expect(monitoringPage('nope')).toBeUndefined()
  })
})

describe('the command bar', () => {
  it('finds Monitoring and every page in it', () => {
    expect(mainCommands().map((c) => c.to)).toContain('/monitoring')
    expect(monitoringCommands().map((c) => c.to)).toEqual([
      ...MONITORING_PAGES.map((p) => `/monitoring/${p.id}`),
      '/monitoring/overview?tab=setup',
    ])
  })
})
